package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/honestke/sentinellite/internal/event"
)

// Alert is a rule firing.
type Alert struct {
	ID       string    `json:"id"`
	RuleID   string    `json:"rule_id"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Group    string    `json:"group"` // e.g. "src_ip=203.0.113.9"
	Count    int       `json:"count"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Hosts    []string  `json:"hosts"`
	Samples  []string  `json:"samples"`
	MITRE    []string  `json:"mitre"`
	Fired    time.Time `json:"fired"`
}

const (
	maxSamples = 5
	// MaxGroups bounds memory per rule. An attacker rotating source IPs cannot grow
	// state without limit: the least recently seen groups are dropped first.
	MaxGroups = 50000
)

type hit struct {
	at     time.Time
	value  string // distinct field value, when the rule counts distinct values
	host   string
	sample string
}

type group struct {
	hits     []hit
	lastSeen time.Time
}

type ruleState struct {
	groups     map[string]*group
	suppressed map[string]time.Time
}

// Engine evaluates rules. It is safe for concurrent use.
type Engine struct {
	mu    sync.Mutex
	rules []*Rule
	state map[string]*ruleState
	now   func() time.Time
}

// NewEngine builds an engine; now is injectable for tests.
func NewEngine(rules []*Rule, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	e := &Engine{rules: rules, state: map[string]*ruleState{}, now: now}
	for _, r := range rules {
		e.state[r.ID] = &ruleState{groups: map[string]*group{}, suppressed: map[string]time.Time{}}
	}
	return e
}

// Rules returns the loaded rules.
func (en *Engine) Rules() []*Rule { return en.rules }

// Process evaluates one event and returns the alerts it triggers.
func (en *Engine) Process(ev *event.Event) []Alert {
	at := ev.Time
	now := en.now()
	// Event clocks are untrusted: never let a future timestamp hold a window open.
	if at.IsZero() || at.After(now.Add(5*time.Minute)) {
		at = now
	}
	en.mu.Lock()
	defer en.mu.Unlock()
	var out []Alert
	for _, r := range en.rules {
		if !r.Matches(ev) {
			continue
		}
		st := en.state[r.ID]
		key := groupKey(r, ev)
		if until, ok := st.suppressed[key]; ok && at.Before(until) {
			continue
		}
		h := hit{at: at, host: ev.Host, sample: sample(ev)}
		if r.Threshold == nil {
			out = append(out, en.fire(r, st, key, []hit{h}, at))
			continue
		}
		if r.Threshold.Distinct != "" {
			h.value = ev.Field(r.Threshold.Distinct)
		}
		g := st.groups[key]
		if g == nil {
			if len(st.groups) >= MaxGroups {
				evictSome(st.groups)
			}
			g = &group{}
			st.groups[key] = g
		}
		g.lastSeen = now
		g.hits = append(g.hits, h)
		cut := at.Add(-r.Threshold.Window)
		g.hits = slices.DeleteFunc(g.hits, func(x hit) bool { return x.at.Before(cut) })
		if len(g.hits) > r.Threshold.Count*4 {
			g.hits = g.hits[len(g.hits)-r.Threshold.Count*4:] // keep state bounded for floods
		}
		if measure(g.hits, r.Threshold.Distinct != "") >= r.Threshold.Count {
			out = append(out, en.fire(r, st, key, g.hits, at))
			delete(st.groups, key)
		}
	}
	return out
}

func (en *Engine) fire(r *Rule, st *ruleState, key string, hits []hit, at time.Time) Alert {
	st.suppressed[key] = at.Add(r.Suppress)
	a := Alert{
		RuleID:   r.ID,
		Title:    r.Title,
		Severity: r.Severity,
		Group:    key,
		Count:    measure(hits, r.Threshold != nil && r.Threshold.Distinct != ""),
		First:    hits[0].at,
		Last:     hits[len(hits)-1].at,
		MITRE:    r.MITRE,
		Fired:    en.now().UTC(),
	}
	for _, h := range hits {
		if h.host != "" && !slices.Contains(a.Hosts, h.host) {
			a.Hosts = append(a.Hosts, h.host)
		}
		if len(a.Samples) < maxSamples {
			a.Samples = append(a.Samples, h.sample)
		}
	}
	sum := sha256.Sum256([]byte(r.ID + "\x00" + key + "\x00" + a.First.UTC().Format(time.RFC3339Nano)))
	a.ID = hex.EncodeToString(sum[:8])
	return a
}

// Sweep forgets idle groups and expired suppressions; call it periodically.
func (en *Engine) Sweep() {
	en.mu.Lock()
	defer en.mu.Unlock()
	now := en.now()
	for _, r := range en.rules {
		st := en.state[r.ID]
		if r.Threshold != nil {
			for k, g := range st.groups {
				if now.Sub(g.lastSeen) > r.Threshold.Window {
					delete(st.groups, k)
				}
			}
		}
		for k, until := range st.suppressed {
			if now.After(until) {
				delete(st.suppressed, k)
			}
		}
	}
}

func measure(hits []hit, distinct bool) int {
	if !distinct {
		return len(hits)
	}
	seen := map[string]struct{}{}
	for _, h := range hits {
		if h.value != "" {
			seen[h.value] = struct{}{}
		}
	}
	return len(seen)
}

func groupKey(r *Rule, e *event.Event) string {
	if r.Threshold == nil || len(r.Threshold.GroupBy) == 0 {
		if r.Threshold == nil {
			return "host=" + e.Host
		}
		return "*"
	}
	parts := make([]string, len(r.Threshold.GroupBy))
	for i, f := range r.Threshold.GroupBy {
		parts[i] = f + "=" + e.Field(f)
	}
	return strings.Join(parts, ",")
}

func sample(e *event.Event) string {
	s := e.Message
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	if e.Host != "" {
		s = e.Host + ": " + s
	}
	return s
}

// evictSome drops about a tenth of the groups in one pass (map order is random), so a
// flood of new groups costs amortised constant time instead of a scan per event.
func evictSome(groups map[string]*group) {
	n := len(groups)/10 + 1
	for k := range groups {
		delete(groups, k)
		n--
		if n == 0 {
			return
		}
	}
}
