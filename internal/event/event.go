// Package event defines the normalised log event every parser produces.
package event

import (
	"strings"
	"time"
)

// Severity follows syslog: 0 emergency … 7 debug.
type Severity uint8

const (
	Emergency Severity = iota
	Alert
	Critical
	Error
	Warning
	Notice
	Info
	Debug
)

var severityNames = [...]string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func (s Severity) String() string {
	if int(s) < len(severityNames) {
		return severityNames[s]
	}
	return "info"
}

// ParseSeverity accepts names ("warn", "ERROR") and returns Info for anything unknown.
func ParseSeverity(v string) Severity {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "warn":
		return Warning
	case "err", "fatal":
		return Error
	case "crit":
		return Critical
	case "emerg", "panic":
		return Emergency
	}
	for i, n := range severityNames {
		if n == v {
			return Severity(i)
		}
	}
	return Info
}

// Event is one log line after parsing. Fields hold what the parser extracted
// (src_ip, user, status, path …) and are what detection rules match on.
type Event struct {
	Time     time.Time         `json:"time"`
	Received time.Time         `json:"received"`
	Source   string            `json:"source"` // the authenticated ingest source, never client-chosen
	Host     string            `json:"host"`
	App      string            `json:"app"`
	Severity Severity          `json:"severity"`
	Kind     string            `json:"kind"` // e.g. ssh.auth_failure, http.request
	Message  string            `json:"message"`
	Fields   map[string]string `json:"fields"`
}

// Field returns a named field, including the built-in ones, so rules can match on either.
func (e *Event) Field(name string) string {
	switch name {
	case "host":
		return e.Host
	case "app":
		return e.App
	case "source":
		return e.Source
	case "kind":
		return e.Kind
	case "message":
		return e.Message
	case "severity":
		return e.Severity.String()
	}
	return e.Fields[name]
}
