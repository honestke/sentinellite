// Package agent follows log files and ships new lines to the SentinelLite server.
//
// Delivery is at least once: a file position is saved only after the server has
// accepted the lines before it, so a crash or network outage never loses logs (at
// worst a batch is sent twice). Log rotation (rename and recreate, or copy-truncate)
// is handled: the old file is read to the end before switching to the new one.
package agent

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileSpec is one file to follow.
type FileSpec struct {
	Path   string `yaml:"path" json:"path"`
	Format string `yaml:"format" json:"format"`
}

// Config configures the agent.
type Config struct {
	Server    string     `yaml:"server"`
	TokenFile string     `yaml:"token_file"` // or SENTINEL_AGENT_TOKEN
	CAFile    string     `yaml:"ca_file"`
	CertFile  string     `yaml:"cert_file"` // client certificate for mutual TLS
	KeyFile   string     `yaml:"key_file"`
	StateFile string     `yaml:"state_file"`
	Host      string     `yaml:"host"`
	Files     []FileSpec `yaml:"files"`
	// FromStart reads existing content of files seen for the first time; by default
	// the agent starts at the end, so installing it does not replay years of logs.
	FromStart bool `yaml:"from_start"`
}

type line struct {
	Line   string `json:"line"`
	Format string `json:"format,omitempty"`
	Host   string `json:"host,omitempty"`
	File   string `json:"file,omitempty"`
}

type tail struct {
	spec   FileSpec
	f      *os.File
	info   os.FileInfo
	offset int64
	r      *bufio.Reader
	// pending is a partial last line: written without its newline yet.
	pending []byte
}

// Agent ships files.
type Agent struct {
	cfg      Config
	token    string
	client   *http.Client
	endpoint string
	log      *slog.Logger
	tails    []*tail
	state    map[string]int64
	// BatchLines and FlushEvery tune batching.
	BatchLines int
	FlushEvery time.Duration
	Poll       time.Duration
}

// New validates the config and prepares the HTTP client.
func New(cfg Config, token string, log *slog.Logger) (*Agent, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Host == "" {
		return nil, errors.New("server must be a URL like https://sentinel.example.com:8443")
	}
	if u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		return nil, errors.New("server must use https (logs and the token would travel in clear text)")
	}
	if !strings.HasPrefix(token, "slk_") {
		return nil, errors.New("token must start with slk_")
	}
	if len(cfg.Files) == 0 {
		return nil, errors.New("no files to follow")
	}
	if cfg.StateFile == "" {
		return nil, errors.New("state_file is required")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ca_file holds no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if cfg.Host == "" {
		cfg.Host, _ = os.Hostname()
	}
	a := &Agent{
		cfg: cfg, token: token, log: log,
		endpoint: strings.TrimRight(cfg.Server, "/") + "/v1/ingest",
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true},
		},
		state:      map[string]int64{},
		BatchLines: 2000, FlushEvery: time.Second, Poll: 500 * time.Millisecond,
	}
	a.loadState()
	for _, spec := range cfg.Files {
		if spec.Format == "" {
			spec.Format = "auto"
		}
		a.tails = append(a.tails, &tail{spec: spec})
	}
	return a, nil
}

func (a *Agent) loadState() {
	data, err := os.ReadFile(a.cfg.StateFile)
	if err == nil {
		_ = json.Unmarshal(data, &a.state)
	}
}

func (a *Agent) saveState() error {
	data, _ := json.Marshal(a.state)
	tmp := a.cfg.StateFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.cfg.StateFile) // atomic: a crash never leaves a half-written state
}

// open (re)opens a tail's file and seeks to the right place.
func (a *Agent) open(t *tail, rotated bool) error {
	f, err := os.Open(t.spec.Path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	offset := int64(0)
	if !rotated {
		if saved, ok := a.state[t.spec.Path]; ok && saved <= info.Size() {
			offset = saved
		} else if !ok && !a.cfg.FromStart {
			offset = info.Size()
		}
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	t.f, t.info, t.offset, t.r, t.pending = f, info, offset, bufio.NewReaderSize(f, 64<<10), nil
	a.state[t.spec.Path] = offset
	return nil
}

// read collects complete lines from a tail, up to max. It returns the offset just
// after the last complete line, to save once those lines are accepted.
func (a *Agent) read(t *tail, max int) ([]line, int64) {
	var out []line
	for len(out) < max {
		chunk, err := t.r.ReadSlice('\n')
		if len(chunk) > 0 {
			t.offset += int64(len(chunk))
			if chunk[len(chunk)-1] == '\n' {
				full := append(t.pending, chunk...)
				t.pending = nil
				text := strings.TrimRight(string(full), "\r\n")
				if text != "" {
					out = append(out, line{Line: text, Format: t.spec.Format, Host: a.cfg.Host, File: t.spec.Path})
				}
				continue
			}
			t.pending = append(t.pending, chunk...)
			if len(t.pending) > 64<<10 {
				// A runaway line with no newline: ship what we have rather than grow forever.
				out = append(out, line{Line: string(t.pending), Format: t.spec.Format, Host: a.cfg.Host, File: t.spec.Path})
				t.pending = nil
			}
		}
		if err != nil {
			break // io.EOF or bufio.ErrBufferFull handled by the next call
		}
	}
	return out, t.offset - int64(len(t.pending))
}

// checkRotation switches to a new file at the path once the old one is drained.
func (a *Agent) checkRotation(t *tail) {
	info, err := os.Stat(t.spec.Path)
	if err != nil {
		return // file moved away and not yet recreated: keep reading the old handle
	}
	if !os.SameFile(info, t.info) {
		t.f.Close()
		if err := a.open(t, true); err != nil {
			a.log.Warn("reopen after rotation failed", "file", t.spec.Path, "err", err)
			t.f = nil
		} else {
			a.log.Info("file rotated, following the new one", "file", t.spec.Path)
		}
		return
	}
	if info.Size() < t.offset {
		// copytruncate: same file, now shorter. Start again from the top.
		a.log.Info("file truncated, reading from the start", "file", t.spec.Path)
		_, _ = t.f.Seek(0, io.SeekStart)
		t.offset, t.r, t.pending = 0, bufio.NewReaderSize(t.f, 64<<10), nil
		a.state[t.spec.Path] = 0
	}
}

// send posts a batch, retrying with backoff until it is accepted or ctx ends.
func (a *Agent) send(ctx context.Context, batch []line) error {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	enc := json.NewEncoder(gz)
	for _, l := range batch {
		if err := enc.Encode(l); err != nil {
			return err
		}
	}
	if err := gz.Close(); err != nil {
		return err
	}
	body := buf.Bytes()
	backoff := time.Second
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+a.token)
		req.Header.Set("Content-Type", "application/x-ndjson")
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := a.client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusAccepted:
				return nil
			case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusBadRequest ||
				resp.StatusCode == http.StatusRequestEntityTooLarge:
				// Retrying cannot help; stop loudly instead of looping forever.
				return fmt.Errorf("server refused the batch: %s", resp.Status)
			}
			err = fmt.Errorf("server answered %s", resp.Status)
		}
		a.log.Warn("send failed, will retry", "err", err, "in", backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// Run follows the files until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	if dir := filepath.Dir(a.cfg.StateFile); dir != "" {
		_ = os.MkdirAll(dir, 0o700)
	}
	ticker := time.NewTicker(a.Poll)
	defer ticker.Stop()
	for {
		if err := a.Once(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Once reads everything new from every file and ships it.
func (a *Agent) Once(ctx context.Context) error {
	for _, t := range a.tails {
		if t.f == nil {
			if err := a.open(t, false); err != nil {
				continue // not there yet; try again next poll
			}
		}
		for {
			batch, upTo := a.read(t, a.BatchLines)
			if len(batch) == 0 {
				a.checkRotation(t)
				break
			}
			if err := a.send(ctx, batch); err != nil {
				return err
			}
			a.state[t.spec.Path] = upTo
			if err := a.saveState(); err != nil {
				return fmt.Errorf("saving state: %w", err)
			}
		}
	}
	return nil
}

// Close releases open files.
func (a *Agent) Close() {
	for _, t := range a.tails {
		if t.f != nil {
			t.f.Close()
		}
	}
}
