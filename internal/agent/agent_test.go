package agent

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// receiver is a fake server that records lines and can be told to fail.
type receiver struct {
	mu    sync.Mutex
	lines []string
	fail  int // fail this many requests before succeeding
	calls int
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if req.Header.Get("Authorization") != "Bearer slk_test" || req.Header.Get("Content-Encoding") != "gzip" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.fail > 0 {
		r.fail--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	gz, err := gzip.NewReader(req.Body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	dec := json.NewDecoder(gz)
	for dec.More() {
		var l line
		if err := dec.Decode(&l); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.lines = append(r.lines, l.Line)
	}
	w.WriteHeader(http.StatusAccepted)
}

func (r *receiver) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.lines...)
}

func newAgent(t *testing.T, srv *httptest.Server, dir string, fromStart bool) *Agent {
	t.Helper()
	a, err := New(Config{
		Server: srv.URL, StateFile: filepath.Join(dir, "state.json"), Host: "web-01", FromStart: fromStart,
		Files: []FileSpec{{Path: filepath.Join(dir, "app.log"), Format: "json"}},
	}, "slk_test", quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(s)
	_ = f.Close()
}

func TestShipsNewLinesAndResumesAfterRestart(t *testing.T) {
	rec := &receiver{}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	dir := t.TempDir()
	log := filepath.Join(dir, "app.log")
	appendTo(t, log, "old 1\nold 2\n")

	a := newAgent(t, srv, dir, false) // starts at the end: old lines are not replayed
	ctx := context.Background()
	if err := a.Once(ctx); err != nil {
		t.Fatal(err)
	}
	appendTo(t, log, "new 1\nnew 2\npartial")
	if err := a.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rec.got(); len(got) != 2 || got[0] != "new 1" || got[1] != "new 2" {
		t.Fatalf("got %q", got)
	}
	a.Close()

	// Restart: the partial line is completed and nothing is sent twice.
	appendTo(t, log, " line\nnew 3\n")
	b := newAgent(t, srv, dir, false)
	if err := b.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rec.got(); len(got) != 4 || got[2] != "partial line" || got[3] != "new 3" {
		t.Fatalf("after restart got %q", got)
	}
}

func TestRetriesUntilAcceptedWithoutLosingLines(t *testing.T) {
	rec := &receiver{fail: 2}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	dir := t.TempDir()
	appendTo(t, filepath.Join(dir, "app.log"), "a\nb\n")
	a := newAgent(t, srv, dir, true)
	if err := a.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := rec.got(); len(got) != 2 || rec.calls != 3 {
		t.Fatalf("got %q after %d calls", got, rec.calls)
	}
}

func TestFollowsRotationAndTruncation(t *testing.T) {
	rec := &receiver{}
	srv := httptest.NewServer(rec)
	defer srv.Close()
	dir := t.TempDir()
	log := filepath.Join(dir, "app.log")
	appendTo(t, log, "one\n")
	a := newAgent(t, srv, dir, true)
	ctx := context.Background()
	_ = a.Once(ctx)

	// copytruncate
	if err := os.Truncate(log, 0); err != nil {
		t.Fatal(err)
	}
	_ = a.Once(ctx) // notices the truncation
	appendTo(t, log, "two\n")
	_ = a.Once(ctx)

	// rename-and-recreate (logrotate's default). Windows cannot rename an open
	// file, so close our handle first, as a rotation-aware writer would.
	appendTo(t, log, "three\n")
	_ = a.Once(ctx)
	a.tails[0].f.Close()
	a.tails[0].f = nil
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, log, "four\n")
	_ = a.Once(ctx)

	got := rec.got()
	want := []string{"one", "two", "three", "four"}
	if len(got) != len(want) {
		t.Fatalf("got %q want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %q want %q", got, want)
		}
	}
}

func TestRefusesUnsafeConfig(t *testing.T) {
	cases := []struct {
		cfg   Config
		token string
	}{
		{Config{Server: "http://logs.example.com", StateFile: "s", Files: []FileSpec{{Path: "x"}}}, "slk_x"},
		{Config{Server: "https://logs.example.com", StateFile: "s", Files: []FileSpec{{Path: "x"}}}, "wrong"},
		{Config{Server: "https://logs.example.com", StateFile: "s"}, "slk_x"},
		{Config{Server: "https://logs.example.com", Files: []FileSpec{{Path: "x"}}}, "slk_x"},
		{Config{Server: "::bad::", StateFile: "s", Files: []FileSpec{{Path: "x"}}}, "slk_x"},
	}
	for i, c := range cases {
		if _, err := New(c.cfg, c.token, quiet); err == nil {
			t.Errorf("case %d: expected an error", i)
		}
	}
}

func TestStopsOnPermanentRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	dir := t.TempDir()
	appendTo(t, filepath.Join(dir, "app.log"), "a\n")
	a := newAgent(t, srv, dir, true)
	if err := a.Once(context.Background()); err == nil {
		t.Fatal("a revoked token must stop the agent, not retry forever")
	}
}
