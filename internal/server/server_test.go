package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/honestke/sentinellite/internal/pipeline"
	"github.com/honestke/sentinellite/internal/rules"
	"github.com/honestke/sentinellite/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type fixture struct {
	srv   *httptest.Server
	mem   *store.Memory
	pipe  *pipeline.Pipeline
	token string
	admin string
	stop  context.CancelFunc
	done  chan struct{}
}

func setup(t *testing.T, mutate func(*Config)) *fixture {
	t.Helper()
	token, hash := NewToken()
	admin, adminHash := NewToken()
	cfg := &Config{AdminTokenSHA256: adminHash, Sources: []Source{{Name: "web-servers", TokenSHA256: hash}}}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	mem := &store.Memory{}
	pipe := pipeline.New(mem, rules.NewEngine(rs, nil), nil, cfg.QueueSize, quiet)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { pipe.Run(ctx); close(done) }()
	srv := httptest.NewServer(New(cfg, pipe, mem, quiet, nil).Handler())
	f := &fixture{srv: srv, mem: mem, pipe: pipe, token: token, admin: admin, stop: stop, done: done}
	t.Cleanup(func() { srv.Close(); f.drain() })
	return f
}

// drain stops the pipeline, flushing everything queued into the store.
func (f *fixture) drain() {
	select {
	case <-f.done:
	default:
		f.stop()
		<-f.done
	}
}

func (f *fixture) post(t *testing.T, token, ctype string, body io.Reader, gz bool) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/v1/ingest", body)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", ctype)
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func ndjson(lines ...map[string]string) *bytes.Buffer {
	var b bytes.Buffer
	for _, l := range lines {
		_ = json.NewEncoder(&b).Encode(l)
	}
	return &b
}

func TestIngestRequiresAValidSourceToken(t *testing.T) {
	f := setup(t, nil)
	for _, tok := range []string{"", "slk_wrong", "not-a-token", f.admin} {
		if r := f.post(t, tok, "text/plain", strings.NewReader("x\n"), false); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("token %q: got %d", tok, r.StatusCode)
		}
	}
	if r := f.post(t, f.token, "text/plain", strings.NewReader("hello\n"), false); r.StatusCode != http.StatusAccepted {
		t.Fatalf("valid token: %d", r.StatusCode)
	}
}

func TestIngestEndToEndRaisesAlertsAndMasks(t *testing.T) {
	f := setup(t, nil)
	var lines []map[string]string
	for i := range 12 {
		lines = append(lines, map[string]string{
			"line":   "Dec 21 09:58:0" + string(rune('0'+i%10)) + " web-01 sshd[1]: Failed password for root from 203.0.113.45 port 1 ssh2",
			"format": "syslog", "host": "web-01",
		})
	}
	lines = append(lines, map[string]string{"line": `{"level":"error","msg":"db login failed password=hunter2 for 0712345678"}`, "format": "json", "host": "web-01"})
	var gzBody bytes.Buffer
	gz := gzip.NewWriter(&gzBody)
	_, _ = io.Copy(gz, ndjson(lines...))
	_ = gz.Close()
	if r := f.post(t, f.token, "application/x-ndjson", &gzBody, true); r.StatusCode != http.StatusAccepted {
		b, _ := io.ReadAll(r.Body)
		t.Fatalf("ingest: %d %s", r.StatusCode, b)
	}
	f.drain()
	events := f.mem.Snapshot()
	if len(events) != 13 {
		t.Fatalf("stored %d events", len(events))
	}
	for _, e := range events {
		if e.Source != "web-servers" {
			t.Fatalf("source must be the authenticated one, got %q", e.Source)
		}
		if strings.Contains(e.Message, "hunter2") || strings.Contains(e.Message, "0712345678") {
			t.Fatalf("secret stored: %q", e.Message)
		}
	}
	if len(f.mem.Alerts) != 1 || f.mem.Alerts[0].RuleID != "ssh-brute-force" {
		t.Fatalf("alerts: %+v", f.mem.Alerts)
	}
}

func TestIngestLimits(t *testing.T) {
	f := setup(t, nil)
	// A gzip bomb: tiny compressed, far over the limit decompressed.
	var bomb bytes.Buffer
	gz := gzip.NewWriter(&bomb)
	line := bytes.Repeat([]byte("A"), 1000)
	line = append(line, '\n')
	for range (MaxBody / len(line)) + 100 {
		_, _ = gz.Write(line)
	}
	_ = gz.Close()
	if bomb.Len() > 200<<10 {
		t.Fatalf("test bomb too big: %d", bomb.Len())
	}
	if r := f.post(t, f.token, "text/plain", &bomb, true); r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("gzip bomb: got %d", r.StatusCode)
	}
	if r := f.post(t, f.token, "text/plain", strings.NewReader(strings.Repeat("B", 100<<10)+"\n"), false); r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("overlong line: got %d", r.StatusCode)
	}
	if r := f.post(t, f.token, "text/plain", strings.NewReader(strings.Repeat("x\n", MaxLinesPerRequest+1)), false); r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("too many lines: got %d", r.StatusCode)
	}
	if r := f.post(t, f.token, "application/x-ndjson", strings.NewReader("not json\n"), false); r.StatusCode != http.StatusBadRequest {
		t.Errorf("bad ndjson: got %d", r.StatusCode)
	}
	if r := f.post(t, f.token, "text/plain", strings.NewReader("not gzip"), true); r.StatusCode != http.StatusBadRequest {
		t.Errorf("bad gzip: got %d", r.StatusCode)
	}
}

func TestRateLimitPerSource(t *testing.T) {
	f := setup(t, func(c *Config) { c.Sources[0].RatePerSecond = 1 })
	body := strings.Repeat("line\n", MaxLinesPerRequest)
	if r := f.post(t, f.token, "text/plain", strings.NewReader(body), false); r.StatusCode != http.StatusAccepted {
		t.Fatalf("first batch: %d", r.StatusCode)
	}
	r := f.post(t, f.token, "text/plain", strings.NewReader(body), false)
	if r.StatusCode != http.StatusTooManyRequests || r.Header.Get("Retry-After") == "" {
		t.Fatalf("second batch: %d", r.StatusCode)
	}
}

func TestBackpressureWhenQueueIsFull(t *testing.T) {
	f := setup(t, func(c *Config) { c.QueueSize = 10 })
	r := f.post(t, f.token, "text/plain", strings.NewReader(strings.Repeat("x\n", 50)), false)
	if r.StatusCode != http.StatusServiceUnavailable || r.Header.Get("Retry-After") == "" {
		t.Fatalf("got %d", r.StatusCode)
	}
}

func TestAlertsAPIAndServiceEndpoints(t *testing.T) {
	f := setup(t, nil)
	_ = f.mem.InsertAlert(context.Background(), rules.Alert{ID: "a1", RuleID: "ssh-root-login"})
	get := func(path, token string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, f.srv.URL+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	if r := get("/v1/alerts", f.token); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("a source token must not read alerts: %d", r.StatusCode)
	}
	r := get("/v1/alerts?limit=5", f.admin)
	var out struct{ Alerts []rules.Alert }
	_ = json.NewDecoder(r.Body).Decode(&out)
	if r.StatusCode != 200 || len(out.Alerts) != 1 {
		t.Errorf("admin alerts: %d %+v", r.StatusCode, out)
	}
	for _, p := range []string{"/healthz", "/readyz", "/metrics"} {
		if r := get(p, ""); r.StatusCode != 200 || r.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	b, _ := io.ReadAll(get("/metrics", "").Body)
	if !strings.Contains(string(b), "sentinel_events_received_total") {
		t.Error("metrics missing")
	}
}

func TestConfigValidation(t *testing.T) {
	_, h := NewToken()
	bad := []func(*Config){
		func(c *Config) { c.Sources = nil },
		func(c *Config) { c.Sources[0].Name = "Bad Name" },
		func(c *Config) { c.Sources[0].TokenSHA256 = "plaintext-token" },
		func(c *Config) { c.Sources = append(c.Sources, c.Sources[0]) },
		func(c *Config) { c.TLSCert = "cert.pem" },
		func(c *Config) { c.Syslog.Listen = ":6514"; c.Syslog.Source = "network" },
		func(c *Config) {
			c.Syslog.Listen = ":6514"
			c.Syslog.Source = "network"
			c.Syslog.AllowCIDRs = []string{"nope"}
		},
		func(c *Config) { c.AdminTokenSHA256 = "short" },
	}
	for i, mutate := range bad {
		c := &Config{Sources: []Source{{Name: "web", TokenSHA256: h}}}
		mutate(c)
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
}

func TestSyslogListenerOnlyAcceptsAllowedNetworks(t *testing.T) {
	rs, _ := rules.Load("")
	mem := &store.Memory{}
	pipe := pipeline.New(mem, rules.NewEngine(rs, nil), nil, 1000, quiet)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { pipe.Run(ctx); close(done) }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	send := func(allowed string) {
		l := &SyslogListener{Allowed: []netip.Prefix{netip.MustParsePrefix(allowed)}, Source: "network", Pipe: pipe, Log: quiet}
		served := make(chan struct{})
		inner, _ := net.Listen("tcp", "127.0.0.1:0")
		go func() { _ = l.Serve(inner); close(served) }()
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("<34>1 2026-12-21T09:00:00Z fw-01 pfsense 1 - - blocked 45.155.205.99\n"))
		_ = c.Close()
		time.Sleep(300 * time.Millisecond)
		_ = inner.Close()
		<-served
	}
	_ = ln.Close()
	send("192.0.2.0/24") // not allowed: dropped
	send("127.0.0.0/8")  // allowed
	stop()
	<-done
	events := mem.Snapshot()
	if len(events) != 1 || events[0].Host != "fw-01" || events[0].Source != "network" {
		t.Fatalf("events: %+v", events)
	}
}
