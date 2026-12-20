// Package server is the HTTP ingest API, the syslog listener and the alerts API.
package server

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/honestke/sentinellite/internal/event"
	"github.com/honestke/sentinellite/internal/parse"
	"github.com/honestke/sentinellite/internal/pipeline"
	"github.com/honestke/sentinellite/internal/store"
)

const (
	// MaxBody is the most a single ingest request may carry after decompression.
	// Checking the decompressed size defeats gzip bombs.
	MaxBody = 10 << 20
	// MaxLinesPerRequest bounds a batch.
	MaxLinesPerRequest = 20000
)

// Server wires the HTTP handlers.
type Server struct {
	cfg      *Config
	pipe     *pipeline.Pipeline
	store    store.Store
	log      *slog.Logger
	now      func() time.Time
	sources  map[string]*sourceState // by token hash
	adminSum []byte
}

type sourceState struct {
	name    string
	limiter *rate.Limiter
}

// New builds the server.
func New(cfg *Config, pipe *pipeline.Pipeline, st store.Store, log *slog.Logger, now func() time.Time) *Server {
	if now == nil {
		now = time.Now
	}
	s := &Server{cfg: cfg, pipe: pipe, store: st, log: log, now: now, sources: map[string]*sourceState{}}
	for _, src := range cfg.Sources {
		burst := int(src.RatePerSecond * 5)
		s.sources[src.TokenSHA256] = &sourceState{name: src.Name, limiter: rate.NewLimiter(rate.Limit(src.RatePerSecond), max(burst, MaxLinesPerRequest))}
	}
	if cfg.AdminTokenSHA256 != "" {
		s.adminSum = []byte(cfg.AdminTokenSHA256)
	}
	return s
}

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/ingest", s.ingest)
	mux.HandleFunc("GET /v1/alerts", s.alerts)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /metrics", s.metrics)
	return securityHeaders(mux)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=63072000")
		}
		h.ServeHTTP(w, r)
	})
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// source authenticates the bearer token. Lookup is by hash, so comparison time does
// not depend on how much of a guessed token is right.
func (s *Server) source(r *http.Request) *sourceState {
	auth := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || !strings.HasPrefix(token, "slk_") {
		return nil
	}
	return s.sources[HashToken(token)]
}

// envelope is one NDJSON line from the agent.
type envelope struct {
	Line   string `json:"line"`
	Format string `json:"format"`
	Host   string `json:"host"`
	File   string `json:"file"`
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	src := s.source(r)
	if src == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sentinel"`)
		jsonError(w, http.StatusUnauthorized, "missing or unknown source token")
		return
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, MaxBody)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(body)
		if err != nil {
			jsonError(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		defer gz.Close()
		body = io.LimitReader(gz, MaxBody+1)
	}
	ndjson := strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-ndjson")
	defaultFormat := parse.Format(r.URL.Query().Get("format"))
	if defaultFormat == "" {
		defaultFormat = parse.Auto
	}
	now := s.now()
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), parse.MaxLine*2)
	var events []event.Event
	var read int
	for sc.Scan() {
		raw := sc.Bytes()
		read += len(raw) + 1
		if read > MaxBody {
			jsonError(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		if len(raw) == 0 {
			continue
		}
		if len(events) >= MaxLinesPerRequest {
			jsonError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("at most %d lines per request", MaxLinesPerRequest))
			return
		}
		line, format, host := string(raw), defaultFormat, ""
		if ndjson {
			var env envelope
			if err := json.Unmarshal(raw, &env); err != nil {
				jsonError(w, http.StatusBadRequest, "each line must be a JSON object with a \"line\" field")
				return
			}
			line, host = env.Line, env.Host
			if env.Format != "" {
				format = parse.Format(env.Format)
			}
		}
		e := parse.Line(line, format, now)
		e.Source = src.name // the authenticated source, whatever the line says
		if host != "" && len(host) <= 255 {
			e.Host = host
		}
		if len(e.Host) > 255 {
			e.Host = e.Host[:255]
		}
		events = append(events, e)
	}
	if err := sc.Err(); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) || errors.Is(err, bufio.ErrTooLong) {
			jsonError(w, http.StatusRequestEntityTooLarge, "body or line too large")
			return
		}
		jsonError(w, http.StatusBadRequest, "could not read body")
		return
	}
	if !src.limiter.AllowN(now, max(len(events), 1)) {
		w.Header().Set("Retry-After", "5")
		jsonError(w, http.StatusTooManyRequests, "rate limit exceeded for this source")
		return
	}
	if err := s.pipe.Submit(events); err != nil {
		w.Header().Set("Retry-After", "2")
		jsonError(w, http.StatusServiceUnavailable, "server busy, retry")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]int{"accepted": len(events)})
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if s.adminSum == nil || token == "" || subtle.ConstantTimeCompare([]byte(HashToken(token)), s.adminSum) != 1 {
		jsonError(w, http.StatusUnauthorized, "admin token required")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	list, err := s.store.RecentAlerts(r.Context(), limit)
	if err != nil {
		s.log.Error("listing alerts", "err", err)
		jsonError(w, http.StatusBadGateway, "could not read alerts")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"alerts": list})
}

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		jsonError(w, http.StatusServiceUnavailable, "storage unavailable")
		return
	}
	_, _ = io.WriteString(w, "ready\n")
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	st := &s.pipe.Stats
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	for _, m := range []struct {
		name, help string
		v          int64
	}{
		{"sentinel_events_received_total", "Events accepted for processing.", st.Received.Load()},
		{"sentinel_events_stored_total", "Events written to storage.", st.Stored.Load()},
		{"sentinel_events_rejected_total", "Events refused because the queue was full.", st.Rejected.Load()},
		{"sentinel_store_errors_total", "Failed storage writes.", st.StoreErrors.Load()},
		{"sentinel_alerts_fired_total", "Alerts raised by detection rules.", st.AlertsFired.Load()},
		{"sentinel_notify_errors_total", "Failed alert notifications.", st.NotifyErrors.Load()},
	} {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", m.name, m.help, m.name, m.name, m.v)
	}
}

// --- syslog over TCP (RFC 6587 newline framing), for firewalls, routers and switches ---------

// SyslogListener accepts syslog from allowed networks only.
type SyslogListener struct {
	Allowed []netip.Prefix
	Source  string
	Pipe    *pipeline.Pipeline
	Log     *slog.Logger
	Now     func() time.Time
	// MaxConns bounds concurrent device connections.
	MaxConns int
}

// Serve accepts connections until the listener closes.
func (l *SyslogListener) Serve(ln net.Listener) error {
	if l.Now == nil {
		l.Now = time.Now
	}
	if l.MaxConns == 0 {
		l.MaxConns = 256
	}
	slots := make(chan struct{}, l.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if !l.allowed(conn.RemoteAddr()) {
			l.Log.Warn("syslog connection refused", "remote", conn.RemoteAddr().String())
			conn.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			l.handle(conn)
		}()
	}
}

func (l *SyslogListener) allowed(addr net.Addr) bool {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, p := range l.Allowed {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (l *SyslogListener) handle(conn net.Conn) {
	defer conn.Close()
	lines := make(chan string, 256)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(conn)
		sc.Buffer(make([]byte, 16<<10), parse.MaxLine*2)
		for {
			// Idle devices are disconnected; they reconnect when they have something to say.
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
			if !sc.Scan() {
				return
			}
			lines <- sc.Text()
		}
	}()
	batch := make([]event.Event, 0, 256)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		for l.Pipe.Submit(batch) != nil {
			// Backpressure: while we wait, the reader stops and TCP slows the device down.
			time.Sleep(200 * time.Millisecond)
		}
		batch = batch[:0]
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				flush()
				return
			}
			e := parse.Line(line, parse.Syslog, l.Now())
			e.Source = l.Source
			batch = append(batch, e)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}
