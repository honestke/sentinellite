// Package notify sends alerts to webhooks (Slack, Microsoft Teams, or your own endpoint).
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/honestke/sentinellite/internal/rules"
)

// Webhook delivers alerts as signed JSON. The body includes a "text" summary, which
// Slack and Teams incoming webhooks display as-is.
type Webhook struct {
	URL         string
	Secret      string // HMAC key; receivers verify X-Sentinel-Signature
	MinSeverity string
	Client      *http.Client
	Now         func() time.Time
}

var rank = map[string]int{"low": 0, "medium": 1, "high": 2, "critical": 3}

// Validate rejects plain-http targets (alerts describe your weaknesses) unless they
// are on localhost.
func (w *Webhook) Validate() error {
	u, err := url.Parse(w.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("webhook url %q is not valid", w.URL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
		return errors.New("webhook urls must use https")
	}
	if w.MinSeverity == "" {
		w.MinSeverity = "low"
	}
	if _, ok := rank[w.MinSeverity]; !ok {
		return fmt.Errorf("min_severity must be low, medium, high or critical")
	}
	return nil
}

// Sign returns the signature header value for a body at a time.
func Sign(secret string, body []byte, at time.Time) string {
	ts := fmt.Sprint(at.Unix())
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "." + string(body)))
	return "t=" + ts + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

// Verify checks a signature header; receivers can copy this function.
func Verify(secret string, body []byte, header string, now time.Time, tolerance time.Duration) bool {
	var ts, sig string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sig = v
		}
	}
	var unix int64
	if _, err := fmt.Sscan(ts, &unix); err != nil {
		return false
	}
	if d := now.Sub(time.Unix(unix, 0)); d > tolerance || d < -tolerance {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "." + string(body)))
	want := hex.EncodeToString(m.Sum(nil))
	return hmac.Equal([]byte(want), []byte(sig))
}

// Send posts one alert. Below MinSeverity it does nothing.
func (w *Webhook) Send(ctx context.Context, a rules.Alert) error {
	if rank[a.Severity] < rank[w.MinSeverity] {
		return nil
	}
	body, err := json.Marshal(map[string]any{"text": Summary(a), "alert": a})
	if err != nil {
		return err
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	client := w.Client
	if client == nil {
		client = &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SentinelLite")
	if w.Secret != "" {
		req.Header.Set("X-Sentinel-Signature", Sign(w.Secret, body, now()))
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("webhook: %s", resp.Status)
	}
	return nil
}

// Summary is the one-line human text of an alert.
func Summary(a rules.Alert) string {
	icon := map[string]string{"low": "🔵", "medium": "🟡", "high": "🟠", "critical": "🔴"}[a.Severity]
	hosts := strings.Join(a.Hosts, ", ")
	if hosts == "" {
		hosts = "-"
	}
	return fmt.Sprintf("%s [%s] %s (%s): %d events between %s and %s on %s",
		icon, strings.ToUpper(a.Severity), a.Title, a.Group, a.Count,
		a.First.UTC().Format("15:04:05"), a.Last.UTC().Format("15:04:05 MST"), hosts)
}
