package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/honestke/sentinellite/internal/event"
	"github.com/honestke/sentinellite/internal/rules"
)

// Runs against a real ClickHouse when SENTINEL_TEST_CLICKHOUSE_URL is set (CI does).
func TestClickHouse(t *testing.T) {
	url := os.Getenv("SENTINEL_TEST_CLICKHOUSE_URL")
	if url == "" {
		t.Skip("set SENTINEL_TEST_CLICKHOUSE_URL to run against ClickHouse")
	}
	ctx := context.Background()
	ch, err := NewClickHouse(url, os.Getenv("SENTINEL_TEST_CLICKHOUSE_USER"), os.Getenv("SENTINEL_TEST_CLICKHOUSE_PASSWORD"), "default", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.do(ctx, "DROP TABLE IF EXISTS events", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.do(ctx, "DROP TABLE IF EXISTS alerts", nil); err != nil {
		t.Fatal(err)
	}
	if err := ch.Migrate(ctx, 30); err != nil {
		t.Fatal(err)
	}
	if err := ch.Migrate(ctx, 30); err != nil {
		t.Fatal("migrations must be idempotent:", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	// A message full of SQL and JSON metacharacters goes in as data, untouched.
	hostile := `'); DROP TABLE events; -- "quoted" \ backslash` + "\n" + `{"json":true}`
	err = ch.InsertEvents(ctx, []event.Event{
		{Time: now, Received: now, Source: "web", Host: "web-01", App: "sshd", Severity: event.Warning, Kind: "ssh.auth_failure",
			Message: hostile, Fields: map[string]string{"src_ip": "203.0.113.45", "user": "root"}},
		{Time: now, Received: now, Source: "web", Host: "web-02", App: "nginx", Kind: "http.request", Message: "GET / 200", Fields: map[string]string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := ch.do(ctx, "SELECT message, fields['src_ip'] FROM events WHERE kind = 'ssh.auth_failure' FORMAT TSVRaw", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "DROP TABLE events") || !strings.Contains(string(out), "203.0.113.45") {
		t.Fatalf("round trip: %q", out)
	}
	a := rules.Alert{ID: "a1", RuleID: "ssh-brute-force", Title: "t", Severity: "high", Group: "src_ip=203.0.113.45",
		Count: 10, First: now, Last: now, Fired: now, Hosts: []string{"web-01"}, MITRE: []string{"T1110.001"}}
	if err := ch.InsertAlert(ctx, a); err != nil {
		t.Fatal(err)
	}
	got, err := ch.RecentAlerts(ctx, 10)
	if err != nil || len(got) != 1 || got[0].Group != a.Group || got[0].Count != 10 || !got[0].First.Equal(now) {
		t.Fatalf("alerts: %+v %v", got, err)
	}
	if err := ch.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestClickHouseConfigChecks(t *testing.T) {
	for _, u := range []string{"ftp://x", "not a url", "http://user:pass@host:8123"} {
		if _, err := NewClickHouse(u, "u", "p", "db", nil); err == nil {
			t.Errorf("%q should be refused", u)
		}
	}
	ch, _ := NewClickHouse("http://127.0.0.1:1", "u", "p", "db", nil)
	if err := ch.Migrate(context.Background(), 0); err == nil {
		t.Error("retention 0 must be refused")
	}
}
