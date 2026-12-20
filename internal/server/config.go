package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is sentinel.yml. Secrets come from the environment, never the file.
type Config struct {
	Listen    string `yaml:"listen"`
	TLSCert   string `yaml:"tls_cert"`
	TLSKey    string `yaml:"tls_key"`
	ClientCA  string `yaml:"client_ca"` // optional: require client certificates (mutual TLS)
	RulesDir  string `yaml:"rules_dir"`
	Retention int    `yaml:"retention_days"`
	QueueSize int    `yaml:"queue_size"`

	ClickHouse struct {
		URL      string `yaml:"url"`
		User     string `yaml:"user"`
		Database string `yaml:"database"`
		// Password: SENTINEL_CLICKHOUSE_PASSWORD
	} `yaml:"clickhouse"`

	// AdminTokenSHA256 guards the alerts API: sha256 of the token, hex.
	AdminTokenSHA256 string `yaml:"admin_token_sha256"`

	Sources []Source `yaml:"sources"`

	Syslog struct {
		Listen     string   `yaml:"listen"`
		AllowCIDRs []string `yaml:"allow_cidrs"`
		Source     string   `yaml:"source"`
		TLS        bool     `yaml:"tls"`
	} `yaml:"syslog"`

	Webhooks []struct {
		URL         string `yaml:"url"`
		SecretEnv   string `yaml:"secret_env"` // name of the env var holding the HMAC secret
		MinSeverity string `yaml:"min_severity"`
	} `yaml:"webhooks"`
}

// Source is one authenticated log sender (a server group, an application, …).
type Source struct {
	Name          string  `yaml:"name"`
	TokenSHA256   string  `yaml:"token_sha256"`
	RatePerSecond float64 `yaml:"rate_per_second"`
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,39}$`)
	hexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// LoadConfig reads and validates a config file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	// ${VAR} references are filled from the environment, so secrets and hashes can be
	// injected by the service manager instead of living in the file.
	expanded := os.Expand(string(data), func(name string) string { return os.Getenv(name) })
	dec := yaml.NewDecoder(strings.NewReader(expanded))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, c.Validate()
}

// Validate fills defaults and checks every setting.
func (c *Config) Validate() error {
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.Retention == 0 {
		c.Retention = 90
	}
	if c.QueueSize == 0 {
		c.QueueSize = 100000
	}
	if c.ClickHouse.Database == "" {
		c.ClickHouse.Database = "sentinel"
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("set both tls_cert and tls_key, or neither")
	}
	if c.ClientCA != "" && c.TLSCert == "" {
		return errors.New("client_ca needs tls_cert and tls_key")
	}
	if c.AdminTokenSHA256 != "" && !hexRe.MatchString(c.AdminTokenSHA256) {
		return errors.New("admin_token_sha256 must be 64 lowercase hex characters")
	}
	if len(c.Sources) == 0 {
		return errors.New("configure at least one source")
	}
	seen := map[string]bool{}
	for i := range c.Sources {
		s := &c.Sources[i]
		if !nameRe.MatchString(s.Name) {
			return fmt.Errorf("source name %q: use lowercase letters, digits, - and _", s.Name)
		}
		if !hexRe.MatchString(s.TokenSHA256) {
			return fmt.Errorf("source %s: token_sha256 must be 64 lowercase hex characters (run: sentinel token)", s.Name)
		}
		if seen[s.Name] || seen[s.TokenSHA256] {
			return fmt.Errorf("source %s: names and tokens must be unique", s.Name)
		}
		seen[s.Name], seen[s.TokenSHA256] = true, true
		if s.RatePerSecond == 0 {
			s.RatePerSecond = 2000
		}
	}
	if c.Syslog.Listen != "" {
		if len(c.Syslog.AllowCIDRs) == 0 {
			return errors.New("syslog needs allow_cidrs: devices cannot authenticate, so the network must")
		}
		for _, cidr := range c.Syslog.AllowCIDRs {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("syslog allow_cidrs: %w", err)
			}
		}
		if !nameRe.MatchString(c.Syslog.Source) {
			return errors.New("syslog needs a source name")
		}
		if c.Syslog.TLS && c.TLSCert == "" {
			return errors.New("syslog tls needs tls_cert and tls_key")
		}
	}
	return nil
}

// NewToken returns a new source token and the hash to put in the config.
func NewToken() (token, hash string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token = "slk_" + hex.EncodeToString(b)
	return token, HashToken(token)
}

// HashToken is how tokens are stored: a leaked config does not reveal them.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
