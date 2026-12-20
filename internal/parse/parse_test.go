package parse

import (
	"strings"
	"testing"
	"time"

	"github.com/honestke/sentinellite/internal/event"
)

var now = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func TestSSHAuthLines(t *testing.T) {
	cases := []struct {
		line, kind, user, ip string
	}{
		{"Dec 21 09:58:01 web-01 sshd[811]: Failed password for invalid user oracle from 203.0.113.45 port 52211 ssh2", "ssh.auth_failure", "oracle", "203.0.113.45"},
		{"Dec 21 09:58:02 web-01 sshd[811]: Failed password for root from 2001:db8::7 port 52211 ssh2", "ssh.auth_failure", "root", "2001:db8::7"},
		{"Dec 21 09:58:03 web-01 sshd[812]: Invalid user admin from 198.51.100.23 port 40000", "ssh.invalid_user", "admin", "198.51.100.23"},
		{"Dec 21 09:58:04 web-01 sshd[813]: Accepted publickey for deploy from 10.0.4.7 port 51000 ssh2: ED25519 SHA256:x", "ssh.login", "deploy", "10.0.4.7"},
		{"2026-12-21T09:58:05.123+03:00 web-02 sshd[9]: Failed publickey for git from 41.90.64.7 port 1 ssh2", "ssh.auth_failure", "git", "41.90.64.7"},
	}
	for _, c := range cases {
		e := Line(c.line, Auto, now)
		if e.Kind != c.kind || e.Fields["user"] != c.user || e.Fields["src_ip"] != c.ip || e.App != "sshd" {
			t.Errorf("%q\n got kind=%q user=%q ip=%q app=%q", c.line, e.Kind, e.Fields["user"], e.Fields["src_ip"], e.App)
		}
	}
	e := Line("Dec 21 09:58:01 web-01 sshd[811]: Failed password for x from 203.0.113.45 port 1 ssh2", Auto, now)
	if e.Host != "web-01" || e.Fields["pid"] != "811" || e.Time != time.Date(2026, 12, 21, 9, 58, 1, 0, time.UTC) {
		t.Errorf("host/pid/time wrong: %+v", e)
	}
}

func TestBSDTimeAcrossNewYear(t *testing.T) {
	jan1 := time.Date(2027, 1, 1, 0, 0, 30, 0, time.UTC)
	e := Line("Dec 31 23:59:58 h app: hello", Syslog, jan1)
	if e.Time.Year() != 2026 {
		t.Fatalf("a December line read on 1 January belongs to last year, got %v", e.Time)
	}
}

func TestSudoAndUseradd(t *testing.T) {
	e := Line("Dec 21 10:00:00 db-01 sudo:   amina : TTY=pts/0 ; PWD=/home/amina ; USER=root ; COMMAND=/bin/bash", Auto, now)
	if e.Kind != "sudo.command" || e.Fields["user"] != "amina" || e.Fields["target_user"] != "root" || e.Fields["command"] != "/bin/bash" {
		t.Errorf("sudo: %+v", e)
	}
	e = Line("Dec 21 10:00:00 db-01 sudo:   amina : 3 incorrect password attempts ; TTY=pts/0", Auto, now)
	if e.Kind != "sudo.auth_failure" {
		t.Errorf("sudo failure: %+v", e)
	}
	e = Line("Dec 21 10:00:00 db-01 useradd[77]: new user: name=backdoor, UID=1002, GID=1002", Auto, now)
	if e.Kind != "account.created" || e.Fields["user"] != "backdoor" {
		t.Errorf("useradd: %+v", e)
	}
}

func TestRFC5424(t *testing.T) {
	e := Line(`<34>1 2026-12-21T09:00:00.5Z fw-01 pfsense 123 ID47 [exampleSDID@32473 iut="3"] blocked 45.155.205.99`, Auto, now)
	if e.Host != "fw-01" || e.App != "pfsense" || e.Severity != event.Critical || e.Message != "blocked 45.155.205.99" {
		t.Errorf("rfc5424: %+v", e)
	}
	if !e.Time.Equal(time.Date(2026, 12, 21, 9, 0, 0, 500e6, time.UTC)) {
		t.Errorf("time: %v", e.Time)
	}
}

func TestNginx(t *testing.T) {
	e := Line(`203.0.113.45 - - [21/Dec/2026:09:59:59 +0300] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5"`, Auto, now)
	if e.Kind != "http.request" || e.Fields["path"] != "/.env" || e.Fields["status"] != "404" || e.Fields["src_ip"] != "203.0.113.45" {
		t.Errorf("nginx: %+v", e)
	}
	if e.Severity != event.Warning || e.Fields["user_agent"] != "curl/8.5" {
		t.Errorf("severity/ua: %+v", e)
	}
	e = Line(`10.0.0.1 - bob [21/Dec/2026:09:59:59 +0300] "POST /api HTTP/2.0" 502 -`, Nginx, now)
	if e.Severity != event.Error || e.Fields["user"] != "bob" || e.Fields["bytes"] != "" {
		t.Errorf("nginx 502: %+v", e)
	}
}

func TestJSON(t *testing.T) {
	e := Line(`{"time":"2026-12-21T09:00:00Z","level":"ERROR","app":"duka-api","msg":"boom","event":"mpesa_callback","result_code":1032,"nested":{"a":1}}`, Auto, now)
	if e.App != "duka-api" || e.Severity != event.Error || e.Message != "boom" || e.Fields["result_code"] != "1032" || e.Fields["nested"] != `{"a":1}` {
		t.Errorf("json: %+v", e)
	}
	bad := Line(`{"broken`, JSON, now)
	if bad.Message != `{"broken` {
		t.Errorf("broken json must be kept as text: %+v", bad)
	}
}

func TestHostileInput(t *testing.T) {
	long := strings.Repeat("A", MaxLine*3)
	if e := Line(long, Auto, now); len(e.Message) > MaxLine {
		t.Errorf("lines must be truncated to %d", MaxLine)
	}
	// A forged sshd line cannot inject a non-IP into src_ip.
	e := Line("Dec 21 09:58:01 h sshd[1]: Invalid user x from ';DROP TABLE events;-- port 1", Auto, now)
	if _, ok := e.Fields["src_ip"]; ok {
		t.Errorf("src_ip must be a valid IP: %+v", e.Fields)
	}
	// Unparseable lines are kept, never dropped.
	if e := Line("garbage \x00 line", Auto, now); e.Message == "" {
		t.Error("unparsed lines must be kept")
	}
	if e := Line(`{"a":"`+strings.Repeat("x", 10)+`"}`, Plain, now); e.Message == "" || e.Kind != "" {
		t.Error("plain format keeps the line as message")
	}
}

func TestSeverityNames(t *testing.T) {
	for in, want := range map[string]event.Severity{"warn": event.Warning, "ERROR": event.Error, "fatal": event.Error, "debug": event.Debug, "??": event.Info, "crit": event.Critical, "panic": event.Emergency} {
		if got := event.ParseSeverity(in); got != want {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
	if event.Severity(42).String() != "info" {
		t.Error("unknown severities print as info")
	}
}
