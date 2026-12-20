// Package rules loads detection rules and evaluates them against the event stream.
//
// A rule matches single events by kind and field conditions. With a threshold it
// fires when enough matching events (or enough distinct values of a field) arrive
// within a sliding window, counted separately per group (for example per source IP).
package rules

import (
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/honestke/sentinellite/internal/event"
)

//go:embed builtin/*.yml
var builtin embed.FS

// Condition tests one field. Exactly one operator must be set.
type Condition struct {
	Field   string   `yaml:"field"`
	Equals  *string  `yaml:"equals"`
	In      []string `yaml:"in"`
	Regex   string   `yaml:"regex"`
	CIDR    []string `yaml:"cidr"`
	NotCIDR []string `yaml:"not_cidr"`
	GT      *float64 `yaml:"gt"`
	Exists  *bool    `yaml:"exists"`
	Not     bool     `yaml:"not"`

	re       *regexp.Regexp
	prefixes []netip.Prefix
}

// Threshold turns a rule into a windowed count.
type Threshold struct {
	Count    int           `yaml:"count"`
	Window   time.Duration `yaml:"window"`
	GroupBy  []string      `yaml:"group_by"`
	Distinct string        `yaml:"distinct"`
}

// Rule is one detection.
type Rule struct {
	ID          string        `yaml:"id"`
	Title       string        `yaml:"title"`
	Description string        `yaml:"description"`
	Severity    string        `yaml:"severity"` // low, medium, high, critical
	Kinds       []string      `yaml:"kinds"`
	Where       []Condition   `yaml:"where"`
	Threshold   *Threshold    `yaml:"threshold"`
	Suppress    time.Duration `yaml:"suppress"`
	MITRE       []string      `yaml:"mitre"`
	Enabled     *bool         `yaml:"enabled"`
}

var (
	idRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)
	severities = []string{"low", "medium", "high", "critical"}
)

// MaxRegex bounds rule regexes; Go's RE2 engine is linear-time, so there is no ReDoS.
const MaxRegex = 512

func (c *Condition) compile() error {
	if c.Field == "" {
		return errors.New("condition needs a field")
	}
	ops := 0
	for _, set := range []bool{c.Equals != nil, len(c.In) > 0, c.Regex != "", len(c.CIDR) > 0, len(c.NotCIDR) > 0, c.GT != nil, c.Exists != nil} {
		if set {
			ops++
		}
	}
	if ops != 1 {
		return fmt.Errorf("condition on %q must use exactly one operator", c.Field)
	}
	if c.Regex != "" {
		if len(c.Regex) > MaxRegex {
			return fmt.Errorf("regex on %q is too long", c.Field)
		}
		re, err := regexp.Compile(c.Regex)
		if err != nil {
			return fmt.Errorf("regex on %q: %w", c.Field, err)
		}
		c.re = re
	}
	for _, cidr := range append(slices.Clone(c.CIDR), c.NotCIDR...) {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf("cidr %q: %w", cidr, err)
		}
		c.prefixes = append(c.prefixes, p.Masked())
	}
	return nil
}

func (c *Condition) match(e *event.Event) bool {
	v := e.Field(c.Field)
	var ok bool
	switch {
	case c.Equals != nil:
		ok = v == *c.Equals
	case len(c.In) > 0:
		ok = slices.Contains(c.In, v)
	case c.re != nil:
		ok = c.re.MatchString(v)
	case len(c.CIDR) > 0 || len(c.NotCIDR) > 0:
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return false // a missing or bad IP matches neither cidr nor not_cidr
		}
		addr = addr.Unmap()
		in := slices.ContainsFunc(c.prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
		ok = in == (len(c.CIDR) > 0)
	case c.GT != nil:
		f, err := strconv.ParseFloat(v, 64)
		ok = err == nil && f > *c.GT
	case c.Exists != nil:
		ok = (v != "") == *c.Exists
	}
	return ok != c.Not
}

// Matches reports whether a single event satisfies the rule's filters.
func (r *Rule) Matches(e *event.Event) bool {
	if len(r.Kinds) > 0 && !slices.Contains(r.Kinds, e.Kind) {
		return false
	}
	for i := range r.Where {
		if !r.Where[i].match(e) {
			return false
		}
	}
	return true
}

func (r *Rule) validate() error {
	if !idRe.MatchString(r.ID) {
		return fmt.Errorf("rule id %q must be lowercase letters, digits and dashes", r.ID)
	}
	if r.Title == "" {
		return fmt.Errorf("%s: title is required", r.ID)
	}
	if !slices.Contains(severities, r.Severity) {
		return fmt.Errorf("%s: severity must be one of %s", r.ID, strings.Join(severities, ", "))
	}
	if len(r.Kinds) == 0 && len(r.Where) == 0 {
		return fmt.Errorf("%s: a rule must filter on kinds or where, or it would match every event", r.ID)
	}
	for i := range r.Where {
		if err := r.Where[i].compile(); err != nil {
			return fmt.Errorf("%s: %w", r.ID, err)
		}
	}
	if t := r.Threshold; t != nil {
		if t.Count < 2 || t.Count > 100000 {
			return fmt.Errorf("%s: threshold count must be between 2 and 100000", r.ID)
		}
		if t.Window < time.Second || t.Window > 24*time.Hour {
			return fmt.Errorf("%s: threshold window must be between 1s and 24h", r.ID)
		}
	}
	if r.Suppress == 0 {
		r.Suppress = 15 * time.Minute
	}
	return nil
}

// Load reads the built-in rules, then every *.yml in dir (which may override a
// built-in rule by using its id, or disable it with "enabled: false").
func Load(dir string) ([]*Rule, error) {
	byID := map[string]*Rule{}
	var order []string
	add := func(name string, data []byte) error {
		var r Rule
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(&r); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if err := r.validate(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if _, seen := byID[r.ID]; !seen {
			order = append(order, r.ID)
		}
		byID[r.ID] = &r
		return nil
	}
	entries, _ := fs.ReadDir(builtin, "builtin")
	for _, e := range entries {
		data, _ := builtin.ReadFile("builtin/" + e.Name())
		if err := add("builtin/"+e.Name(), data); err != nil {
			return nil, err
		}
	}
	if dir != "" {
		files, err := filepath.Glob(filepath.Join(dir, "*.yml"))
		if err != nil {
			return nil, err
		}
		slices.Sort(files)
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			if err := add(f, data); err != nil {
				return nil, err
			}
		}
	}
	var out []*Rule
	for _, id := range order {
		if r := byID[id]; r.Enabled == nil || *r.Enabled {
			out = append(out, r)
		}
	}
	return out, nil
}
