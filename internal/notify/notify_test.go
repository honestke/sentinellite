package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/honestke/sentinellite/internal/rules"
)

var at = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func alert(sev string) rules.Alert {
	return rules.Alert{ID: "abc", RuleID: "ssh-brute-force", Title: "SSH brute force", Severity: sev,
		Group: "src_ip=203.0.113.45", Count: 10, First: at, Last: at.Add(time.Minute), Hosts: []string{"web-01"}}
}

func TestSignedDelivery(t *testing.T) {
	var body []byte
	var sig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		sig = r.Header.Get("X-Sentinel-Signature")
	}))
	defer srv.Close()
	if (&Webhook{URL: "http://hooks.example.com/x"}).Validate() == nil {
		t.Fatal("plain http to a non-local host must be refused")
	}
	w := &Webhook{URL: srv.URL, Secret: "s3cret", Now: func() time.Time { return at }}
	if err := w.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := w.Send(context.Background(), alert("high")); err != nil {
		t.Fatal(err)
	}
	if !Verify("s3cret", body, sig, at, 5*time.Minute) {
		t.Fatal("signature does not verify")
	}
	if Verify("other", body, sig, at, 5*time.Minute) || Verify("s3cret", append(body, ' '), sig, at, 5*time.Minute) {
		t.Fatal("wrong secret or altered body must not verify")
	}
	if Verify("s3cret", body, sig, at.Add(time.Hour), 5*time.Minute) {
		t.Fatal("old signatures must not verify (replay)")
	}
	var msg struct {
		Text  string
		Alert rules.Alert
	}
	_ = json.Unmarshal(body, &msg)
	if !strings.Contains(msg.Text, "SSH brute force") || msg.Alert.Count != 10 {
		t.Errorf("payload: %s", body)
	}
}

func TestMinSeverityAndFailures(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	w := &Webhook{URL: srv.URL, MinSeverity: "high"}
	if err := w.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := w.Send(context.Background(), alert("medium")); err != nil || calls != 0 {
		t.Fatalf("below min severity must be skipped: %v %d", err, calls)
	}
	if err := w.Send(context.Background(), alert("critical")); err == nil {
		t.Fatal("a 500 must be reported")
	}
	if (&Webhook{URL: "https://x", MinSeverity: "urgent"}).Validate() == nil {
		t.Fatal("unknown severity must be refused")
	}
}
