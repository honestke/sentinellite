// Command sentinel-agent follows log files on a host and ships them to SentinelLite.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/honestke/sentinellite/internal/agent"
)

func main() {
	path := flag.String("config", "/etc/sentinel/agent.yml", "config file")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(*path, log); err != nil {
		fmt.Fprintln(os.Stderr, "sentinel-agent:", err)
		os.Exit(1)
	}
}

func run(path string, log *slog.Logger) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg agent.Config
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	token := os.Getenv("SENTINEL_AGENT_TOKEN")
	if token == "" && cfg.TokenFile != "" {
		raw, err := os.ReadFile(cfg.TokenFile)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(raw))
	}
	a, err := agent.New(cfg, token, log)
	if err != nil {
		return err
	}
	defer a.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("agent started", "server", cfg.Server, "files", len(cfg.Files))
	return a.Run(ctx)
}
