package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/honestke/sentinellite/internal/event"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func ev(kind, host string, fields map[string]string, at time.Time) *event.Event {
	return &event.Event{Kind: kind, Host: host, Fields: fields, Time: at, Message: kind + " " + fmt.Sprint(fields)}
}

func builtinEngine(t *testing.T, c *clock) *Engine {
	t.Helper()
	rs, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	return NewEngine(rs, c.now)
}

func TestBuiltinRulesLoad(t *testing.T) {
	rs, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) < 12 {
		t.Fatalf("expected the built-in rules, got %d", len(rs))
	}
}

func TestSSHBruteForceFiresOnceAtThreshold(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	var fired []Alert
	for i := range 25 {
		c.t = c.t.Add(10 * time.Second)
		fired = append(fired, en.Process(ev("ssh.auth_failure", "web-01", map[string]string{"src_ip": "203.0.113.45", "user": "root"}, c.t))...)
		if i == 8 && len(fired) != 0 {
			t.Fatal("fired before reaching 10 failures")
		}
	}
	var brute []Alert
	for _, a := range fired {
		if a.RuleID == "ssh-brute-force" {
			brute = append(brute, a)
		}
	}
	if len(brute) != 1 {
		t.Fatalf("want exactly one alert (then suppressed), got %d", len(brute))
	}
	a := brute[0]
	if a.Group != "src_ip=203.0.113.45" || a.Count != 10 || a.Severity != "high" || a.Hosts[0] != "web-01" || len(a.Samples) != 5 || a.MITRE[0] != "T1110.001" {
		t.Errorf("alert: %+v", a)
	}
	if a.ID == "" || len(a.ID) != 16 {
		t.Errorf("alert id: %q", a.ID)
	}
}

func TestSlowAttemptsOutsideTheWindowDoNotFire(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	for range 30 {
		c.t = c.t.Add(time.Minute) // one per minute: never 10 within 5 minutes
		for _, a := range en.Process(ev("ssh.auth_failure", "h", map[string]string{"src_ip": "198.51.100.1", "user": "root"}, c.t)) {
			if a.RuleID == "ssh-brute-force" {
				t.Fatalf("fired on slow attempts: %+v", a)
			}
		}
	}
}

func TestGroupsAreSeparate(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	for i := range 18 {
		ip := fmt.Sprintf("203.0.113.%d", i%2) // 9 each: below the threshold of 10
		for _, a := range en.Process(ev("ssh.auth_failure", "h", map[string]string{"src_ip": ip, "user": "root"}, c.t)) {
			if a.RuleID == "ssh-brute-force" {
				t.Fatalf("groups were mixed: %+v", a)
			}
		}
	}
}

func TestPasswordSprayCountsDistinctUsers(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	var spray []Alert
	for i := range 8 {
		for _, a := range en.Process(ev("ssh.invalid_user", "h", map[string]string{"src_ip": "45.155.205.99", "user": fmt.Sprint("user", i)}, c.t)) {
			if a.RuleID == "ssh-password-spray" {
				spray = append(spray, a)
			}
		}
	}
	if len(spray) != 1 || spray[0].Count != 6 {
		t.Fatalf("spray: %+v", spray)
	}
	// The same user over and over is brute force, not spraying.
	en2 := builtinEngine(t, c)
	for range 20 {
		for _, a := range en2.Process(ev("ssh.invalid_user", "h", map[string]string{"src_ip": "45.155.205.98", "user": "admin"}, c.t)) {
			if a.RuleID == "ssh-password-spray" {
				t.Fatal("one user is not a spray")
			}
		}
	}
}

func TestSingleEventRules(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	ids := func(as []Alert) string {
		var s []string
		for _, a := range as {
			s = append(s, a.RuleID)
		}
		return strings.Join(s, ",")
	}
	if got := ids(en.Process(ev("ssh.login", "h", map[string]string{"user": "root", "src_ip": "10.0.0.5"}, c.t))); got != "ssh-root-login" {
		t.Errorf("root login from private ip: %q", got)
	}
	if got := ids(en.Process(ev("ssh.login", "h2", map[string]string{"user": "deploy", "src_ip": "41.90.64.7"}, c.t))); got != "ssh-login-from-public-ip" {
		t.Errorf("login from public ip: %q", got)
	}
	if got := ids(en.Process(ev("ssh.login", "h3", map[string]string{"user": "deploy", "src_ip": "192.168.1.9"}, c.t))); got != "" {
		t.Errorf("private login should not alert: %q", got)
	}
	if got := ids(en.Process(ev("http.request", "web", map[string]string{"path": "/.git/config", "status": "404", "src_ip": "203.0.113.9"}, c.t))); got != "web-sensitive-file-probe" {
		t.Errorf("probe: %q", got)
	}
	if got := ids(en.Process(ev("sudo.command", "db", map[string]string{"user": "amina", "target_user": "root", "command": "/bin/bash"}, c.t))); got != "sudo-shell" {
		t.Errorf("sudo shell: %q", got)
	}
	if got := ids(en.Process(ev("sudo.command", "db2", map[string]string{"user": "amina", "target_user": "root", "command": "/usr/bin/systemctl restart nginx"}, c.t))); got != "" {
		t.Errorf("ordinary sudo should not alert: %q", got)
	}
}

func TestMpesaCallbackFailures(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	var got []Alert
	for i := range 40 {
		code := "1032"
		if i%2 == 0 {
			code = "0" // successes do not count
		}
		got = append(got, en.Process(&event.Event{App: "duka-api", Time: c.t, Fields: map[string]string{"event": "mpesa_callback", "result_code": code}})...)
	}
	if len(got) != 1 || got[0].RuleID != "mpesa-callback-failures" || got[0].Group != "app=duka-api" {
		t.Fatalf("got %+v", got)
	}
}

func TestFutureTimestampsCannotHoldWindowsOpen(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	future := c.t.Add(24 * time.Hour)
	for range 9 {
		en.Process(ev("ssh.auth_failure", "h", map[string]string{"src_ip": "203.0.113.7", "user": "x"}, future))
	}
	// An hour later (real time), those 9 must have expired from the 5-minute window.
	c.t = c.t.Add(time.Hour)
	for _, a := range en.Process(ev("ssh.auth_failure", "h", map[string]string{"src_ip": "203.0.113.7", "user": "x"}, c.t)) {
		if a.RuleID == "ssh-brute-force" {
			t.Fatal("future-dated events were counted as current")
		}
	}
}

func TestStateIsBounded(t *testing.T) {
	c := &clock{time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)}
	en := builtinEngine(t, c)
	for i := range MaxGroups + 5000 {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		en.Process(ev("ssh.auth_failure", "h", map[string]string{"src_ip": ip, "user": "x"}, c.t))
	}
	if n := len(en.state["ssh-brute-force"].groups); n > MaxGroups {
		t.Fatalf("groups grew to %d", n)
	}
	c.t = c.t.Add(time.Hour)
	en.Sweep()
	if n := len(en.state["ssh-brute-force"].groups); n != 0 {
		t.Fatalf("sweep left %d idle groups", n)
	}
}

func TestCustomRulesOverrideAndValidate(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.yml", "id: web-scanner\nenabled: false\ntitle: x\nseverity: low\nkinds: [http.request]\n")
	write("b.yml", "id: payroll-access\ntitle: Payroll file opened\nseverity: critical\nwhere:\n  - field: path\n    regex: '^/payroll/'\n")
	rs, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, r := range rs {
		have[r.ID] = true
	}
	if have["web-scanner"] || !have["payroll-access"] || !have["ssh-brute-force"] {
		t.Errorf("override/disable/add failed: %v", have)
	}

	bad := map[string]string{
		"unknown field":  "id: x-rule\ntitle: t\nseverity: low\nkinds: [a]\ncolour: red\n",
		"matches all":    "id: x-rule\ntitle: t\nseverity: low\n",
		"bad severity":   "id: x-rule\ntitle: t\nseverity: urgent\nkinds: [a]\n",
		"two operators":  "id: x-rule\ntitle: t\nseverity: low\nwhere:\n  - field: a\n    equals: b\n    regex: c\n",
		"bad regex":      "id: x-rule\ntitle: t\nseverity: low\nwhere:\n  - field: a\n    regex: '('\n",
		"bad cidr":       "id: x-rule\ntitle: t\nseverity: low\nwhere:\n  - field: a\n    cidr: [10.0.0.0/33]\n",
		"bad id":         "id: X Rule\ntitle: t\nseverity: low\nkinds: [a]\n",
		"tiny threshold": "id: x-rule\ntitle: t\nseverity: low\nkinds: [a]\nthreshold: {count: 1, window: 1m}\n",
		"huge window":    "id: x-rule\ntitle: t\nseverity: low\nkinds: [a]\nthreshold: {count: 5, window: 48h}\n",
	}
	for name, body := range bad {
		d := t.TempDir()
		_ = os.WriteFile(filepath.Join(d, "r.yml"), []byte(body), 0o600)
		if _, err := Load(d); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestConditionOperators(t *testing.T) {
	gt := 100.0
	yes := true
	c := []Condition{
		{Field: "bytes", GT: &gt},
		{Field: "user", Exists: &yes},
		{Field: "src_ip", CIDR: []string{"10.0.0.0/8"}},
	}
	for i := range c {
		if err := c[i].compile(); err != nil {
			t.Fatal(err)
		}
	}
	e := &event.Event{Fields: map[string]string{"bytes": "512", "user": "bob", "src_ip": "::ffff:10.1.2.3"}}
	for i := range c {
		if !c[i].match(e) {
			t.Errorf("condition %d should match", i)
		}
	}
	e.Fields["bytes"], e.Fields["src_ip"] = "abc", "not-an-ip"
	if c[0].match(e) || c[2].match(e) {
		t.Error("non-numbers and non-IPs must not match")
	}
}
