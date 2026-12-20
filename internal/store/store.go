// Package store writes events and alerts to ClickHouse (or memory, in tests).
package store

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/honestke/sentinellite/internal/event"
	"github.com/honestke/sentinellite/internal/rules"
)

// Store persists events and alerts.
type Store interface {
	InsertEvents(ctx context.Context, events []event.Event) error
	InsertAlert(ctx context.Context, a rules.Alert) error
	RecentAlerts(ctx context.Context, limit int) ([]rules.Alert, error)
	Ping(ctx context.Context) error
}

//go:embed schema.sql
var schemaSQL string

// ClickHouse talks to the ClickHouse HTTP interface. Credentials travel in headers,
// never in the URL, so they cannot leak into proxy or access logs.
type ClickHouse struct {
	base     *url.URL
	user     string
	password string
	database string
	client   *http.Client
}

// NewClickHouse validates the URL and returns a store; call Migrate before use.
func NewClickHouse(rawURL, user, password, database string, client *http.Client) (*ClickHouse, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("clickhouse url must be http(s)://host:port")
	}
	if u.User != nil {
		return nil, errors.New("put clickhouse credentials in the user and password settings, not the url")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &ClickHouse{base: u, user: user, password: password, database: database, client: client}, nil
}

func (c *ClickHouse) do(ctx context.Context, query string, body io.Reader) ([]byte, error) {
	u := *c.base
	q := u.Query()
	q.Set("database", c.database)
	if body != nil {
		q.Set("query", query)
	}
	u.RawQuery = q.Encode()
	if body == nil {
		body = strings.NewReader(query)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ClickHouse-User", c.user)
	req.Header.Set("X-ClickHouse-Key", c.password)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("clickhouse: %w", err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("clickhouse: %s: %s", resp.Status, msg)
	}
	return out, nil
}

// Migrate creates the tables. Statements are idempotent.
func (c *ClickHouse) Migrate(ctx context.Context, retentionDays int) error {
	if retentionDays < 1 || retentionDays > 3650 {
		return errors.New("retention must be between 1 and 3650 days")
	}
	for _, stmt := range strings.Split(schemaSQL, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		stmt = strings.ReplaceAll(stmt, "{retention_days}", fmt.Sprint(retentionDays))
		if _, err := c.do(ctx, stmt, nil); err != nil {
			return err
		}
	}
	return nil
}

type eventRow struct {
	Time     string            `json:"time"`
	Received string            `json:"received"`
	Source   string            `json:"source"`
	Host     string            `json:"host"`
	App      string            `json:"app"`
	Severity uint8             `json:"severity"`
	Kind     string            `json:"kind"`
	Message  string            `json:"message"`
	Fields   map[string]string `json:"fields"`
}

const chTime = "2006-01-02 15:04:05.000"

// InsertEvents writes a batch with JSONEachRow: values are data, never SQL.
func (c *ClickHouse) InsertEvents(ctx context.Context, events []event.Event) error {
	if len(events) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range events {
		e := &events[i]
		if err := enc.Encode(eventRow{
			Time: e.Time.UTC().Format(chTime), Received: e.Received.UTC().Format(chTime),
			Source: e.Source, Host: e.Host, App: e.App, Severity: uint8(e.Severity),
			Kind: e.Kind, Message: e.Message, Fields: e.Fields,
		}); err != nil {
			return err
		}
	}
	_, err := c.do(ctx, "INSERT INTO events FORMAT JSONEachRow", &buf)
	return err
}

type alertRow struct {
	ID       string   `json:"id"`
	RuleID   string   `json:"rule_id"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Group    string   `json:"group_key"`
	Count    uint32   `json:"count"`
	First    string   `json:"first_seen"`
	Last     string   `json:"last_seen"`
	Fired    string   `json:"fired"`
	Hosts    []string `json:"hosts"`
	Samples  []string `json:"samples"`
	MITRE    []string `json:"mitre"`
}

func toRow(a rules.Alert) alertRow {
	nz := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	return alertRow{
		ID: a.ID, RuleID: a.RuleID, Title: a.Title, Severity: a.Severity, Group: a.Group,
		Count: uint32(a.Count), First: a.First.UTC().Format(chTime), Last: a.Last.UTC().Format(chTime),
		Fired: a.Fired.UTC().Format(chTime), Hosts: nz(a.Hosts), Samples: nz(a.Samples), MITRE: nz(a.MITRE),
	}
}

func (c *ClickHouse) InsertAlert(ctx context.Context, a rules.Alert) error {
	b, err := json.Marshal(toRow(a))
	if err != nil {
		return err
	}
	_, err = c.do(ctx, "INSERT INTO alerts FORMAT JSONEachRow", bytes.NewReader(b))
	return err
}

func (c *ClickHouse) RecentAlerts(ctx context.Context, limit int) ([]rules.Alert, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	out, err := c.do(ctx, fmt.Sprintf("SELECT * FROM alerts ORDER BY fired DESC LIMIT %d FORMAT JSONEachRow", limit), nil)
	if err != nil {
		return nil, err
	}
	var alerts []rules.Alert
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var r alertRow
		if err := dec.Decode(&r); err != nil {
			return nil, err
		}
		parse := func(s string) time.Time { t, _ := time.Parse(chTime, s); return t }
		alerts = append(alerts, rules.Alert{
			ID: r.ID, RuleID: r.RuleID, Title: r.Title, Severity: r.Severity, Group: r.Group,
			Count: int(r.Count), First: parse(r.First), Last: parse(r.Last), Fired: parse(r.Fired),
			Hosts: r.Hosts, Samples: r.Samples, MITRE: r.MITRE,
		})
	}
	return alerts, nil
}

func (c *ClickHouse) Ping(ctx context.Context) error {
	_, err := c.do(ctx, "SELECT 1", nil)
	return err
}

// Memory keeps everything in memory (tests and trying it out).
type Memory struct {
	mu     sync.Mutex
	Events []event.Event
	Alerts []rules.Alert
	Fail   error
}

func (m *Memory) InsertEvents(_ context.Context, events []event.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		return m.Fail
	}
	m.Events = append(m.Events, events...)
	return nil
}

func (m *Memory) InsertAlert(_ context.Context, a rules.Alert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Alerts = append(m.Alerts, a)
	return nil
}

func (m *Memory) RecentAlerts(_ context.Context, limit int) ([]rules.Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]rules.Alert, 0, len(m.Alerts))
	for i := len(m.Alerts) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, m.Alerts[i])
	}
	return out, nil
}

func (m *Memory) Ping(context.Context) error { return nil }

// Snapshot returns a copy of the stored events.
func (m *Memory) Snapshot() []event.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]event.Event(nil), m.Events...)
}
