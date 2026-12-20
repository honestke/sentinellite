// Package parse turns raw log lines into events. Parsers never fail: a line that
// matches nothing is kept as a plain message, because dropping logs hides attacks.
package parse

import (
	"encoding/json"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/honestke/sentinellite/internal/event"
)

// MaxLine is the longest line kept; longer lines are truncated, not dropped.
const MaxLine = 16 * 1024

// Format names a parser.
type Format string

const (
	Auto   Format = "auto"
	Syslog Format = "syslog"
	Nginx  Format = "nginx"
	JSON   Format = "json"
	Plain  Format = "plain"
)

// Line parses one line. now is used when the line carries no usable timestamp.
func Line(raw string, f Format, now time.Time) event.Event {
	if len(raw) > MaxLine {
		raw = raw[:MaxLine]
	}
	raw = strings.TrimRight(raw, "\r\n")
	e := event.Event{Time: now, Received: now, Severity: event.Info, Fields: map[string]string{}}
	switch f {
	case JSON:
		parseJSON(raw, &e)
	case Nginx:
		parseNginx(raw, &e)
	case Syslog:
		parseSyslog(raw, &e, now)
	case Plain:
		e.Message = raw
	default:
		switch {
		case strings.HasPrefix(raw, "{"):
			parseJSON(raw, &e)
		case nginxRe.MatchString(raw):
			parseNginx(raw, &e)
		default:
			parseSyslog(raw, &e, now)
		}
	}
	classify(&e)
	return e
}

// --- syslog (RFC 5424 and the classic BSD form) ----------------------------------------

var (
	rfc5424 = regexp.MustCompile(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (?:-|\[.*?\]) ?(.*)$`)
	rfc3164 = regexp.MustCompile(`^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$`)
	iso     = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)) (\S+) ([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$`)
)

func parseSyslog(raw string, e *event.Event, now time.Time) {
	if m := rfc5424.FindStringSubmatch(raw); m != nil {
		e.Severity = priSeverity(m[1])
		if t, err := time.Parse(time.RFC3339Nano, m[2]); err == nil {
			e.Time = t
		}
		e.Host, e.App = dash(m[3]), dash(m[4])
		e.Message = m[7]
		return
	}
	if m := rfc3164.FindStringSubmatch(raw); m != nil {
		if m[1] != "" {
			e.Severity = priSeverity(m[1])
		}
		e.Time = bsdTime(m[2], now)
		e.Host, e.App, e.Message = m[3], m[4], m[6]
		if m[5] != "" {
			e.Fields["pid"] = m[5]
		}
		return
	}
	if m := iso.FindStringSubmatch(raw); m != nil {
		if t, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
			e.Time = t
		}
		e.Host, e.App, e.Message = m[2], m[3], m[5]
		if m[4] != "" {
			e.Fields["pid"] = m[4]
		}
		return
	}
	e.Message = raw
}

func dash(v string) string {
	if v == "-" {
		return ""
	}
	return v
}

func priSeverity(pri string) event.Severity {
	n, err := strconv.Atoi(pri)
	if err != nil || n > 191 {
		return event.Info
	}
	return event.Severity(n % 8)
}

// bsdTime parses "Jan  2 15:04:05", which has no year: pick the year that puts it
// closest to now (a December line read on 1 January belongs to last year).
func bsdTime(v string, now time.Time) time.Time {
	t, err := time.ParseInLocation("Jan _2 15:04:05", v, now.Location())
	if err != nil {
		return now
	}
	t = t.AddDate(now.Year(), 0, 0)
	if t.Sub(now) > 24*time.Hour {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}

// --- nginx / Apache combined access log ------------------------------------------------

var nginxRe = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+) ([^"]*)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?`)

func parseNginx(raw string, e *event.Event) {
	m := nginxRe.FindStringSubmatch(raw)
	if m == nil {
		e.Message = raw
		return
	}
	if ip := net.ParseIP(m[1]); ip != nil {
		e.Fields["src_ip"] = ip.String()
	}
	if m[2] != "-" {
		e.Fields["user"] = m[2]
	}
	if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3]); err == nil {
		e.Time = t
	}
	e.App = "nginx"
	e.Fields["method"], e.Fields["path"], e.Fields["status"] = m[4], m[5], m[7]
	if m[8] != "-" {
		e.Fields["bytes"] = m[8]
	}
	if m[10] != "" {
		e.Fields["user_agent"] = m[10]
	}
	e.Message = m[4] + " " + m[5] + " " + m[7]
	if s, _ := strconv.Atoi(m[7]); s >= 500 {
		e.Severity = event.Error
	} else if s >= 400 {
		e.Severity = event.Warning
	}
}

// --- JSON application logs (logfmt-style keys: level, msg, time …) -----------------------

func parseJSON(raw string, e *event.Event) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		e.Message = raw
		return
	}
	for k, v := range obj {
		s := scalar(v)
		switch strings.ToLower(k) {
		case "time", "ts", "timestamp", "@timestamp":
			if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
				e.Time = t
			}
		case "level", "severity", "lvl":
			e.Severity = event.ParseSeverity(s)
		case "msg", "message":
			e.Message = s
		case "host", "hostname":
			e.Host = s
		case "app", "service":
			e.App = s
		default:
			if len(e.Fields) < 64 && len(k) <= 64 {
				e.Fields[k] = s
			}
		}
	}
}

func scalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return ""
	default:
		b, _ := json.Marshal(x)
		if len(b) > 1024 {
			b = b[:1024]
		}
		return string(b)
	}
}

// --- classification: give well-known security events a kind and fields ----------------------

var (
	sshFailed   = regexp.MustCompile(`^Failed (password|publickey) for (?:invalid user )?(\S+) from (\S+) port (\d+)`)
	sshInvalid  = regexp.MustCompile(`^Invalid user (\S*) from (\S+)`)
	sshAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port (\d+)`)
	sudoCmd     = regexp.MustCompile(`^\s*(\S+) : .*?USER=(\S+) ; COMMAND=(.*)$`)
	sudoFail    = regexp.MustCompile(`^\s*(\S+) : (\d+) incorrect password attempts?`)
	userAdd     = regexp.MustCompile(`^new user: name=([^,]+),`)
)

func classify(e *event.Event) {
	switch {
	case e.App == "sshd":
		if m := sshFailed.FindStringSubmatch(e.Message); m != nil {
			e.Kind = "ssh.auth_failure"
			e.Fields["method"], e.Fields["user"], e.Fields["src_ip"] = m[1], m[2], m[3]
			e.Severity = event.Warning
		} else if m := sshInvalid.FindStringSubmatch(e.Message); m != nil {
			e.Kind = "ssh.invalid_user"
			e.Fields["user"], e.Fields["src_ip"] = m[1], m[2]
			e.Severity = event.Warning
		} else if m := sshAccepted.FindStringSubmatch(e.Message); m != nil {
			e.Kind = "ssh.login"
			e.Fields["method"], e.Fields["user"], e.Fields["src_ip"] = m[1], m[2], m[3]
			e.Severity = event.Notice
		}
	case e.App == "sudo":
		if m := sudoFail.FindStringSubmatch(e.Message); m != nil {
			e.Kind = "sudo.auth_failure"
			e.Fields["user"] = m[1]
			e.Severity = event.Warning
		} else if m := sudoCmd.FindStringSubmatch(e.Message); m != nil {
			e.Kind = "sudo.command"
			e.Fields["user"], e.Fields["target_user"], e.Fields["command"] = m[1], m[2], m[3]
			e.Severity = event.Notice
		}
	case e.App == "useradd":
		if m := userAdd.FindStringSubmatch(e.Message); m != nil {
			e.Kind = "account.created"
			e.Fields["user"] = m[1]
			e.Severity = event.Notice
		}
	case e.App == "nginx" && e.Fields["status"] != "":
		e.Kind = "http.request"
	}
	if ip := e.Fields["src_ip"]; ip != "" && net.ParseIP(ip) == nil {
		delete(e.Fields, "src_ip") // never let a crafted line put garbage in an IP field
	}
}
