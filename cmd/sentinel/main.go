// Command sentinel runs the SentinelLite server.
//
//	sentinel serve -config sentinel.yml   run ingest, detection and alerting
//	sentinel token                        make a source token and the hash for the config
//	sentinel rules -dir rules/            validate and list detection rules
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/honestke/sentinellite/internal/notify"
	"github.com/honestke/sentinellite/internal/pipeline"
	"github.com/honestke/sentinellite/internal/rules"
	"github.com/honestke/sentinellite/internal/server"
	"github.com/honestke/sentinellite/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "token":
		token, hash := server.NewToken()
		fmt.Printf("token (give to the agent, shown once): %s\ntoken_sha256 (put in sentinel.yml):    %s\n", token, hash)
	case "rules":
		err = listRules(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sentinel:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: sentinel serve|token|rules [flags]")
	os.Exit(2)
}

func listRules(args []string) error {
	fs := flag.NewFlagSet("rules", flag.ExitOnError)
	dir := fs.String("dir", "", "directory of extra *.yml rules")
	_ = fs.Parse(args)
	rs, err := rules.Load(*dir)
	if err != nil {
		return err
	}
	for _, r := range rs {
		fmt.Printf("%-28s %-8s %s\n", r.ID, r.Severity, r.Title)
	}
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := fs.String("config", "sentinel.yml", "config file")
	_ = fs.Parse(args)
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := server.LoadConfig(*path)
	if err != nil {
		return err
	}
	ruleSet, err := rules.Load(cfg.RulesDir)
	if err != nil {
		return err
	}
	ch, err := store.NewClickHouse(cfg.ClickHouse.URL, cfg.ClickHouse.User, os.Getenv("SENTINEL_CLICKHOUSE_PASSWORD"), cfg.ClickHouse.Database, nil)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := migrateWithRetry(ctx, ch, cfg.Retention, log); err != nil {
		return err
	}

	var notifiers []pipeline.Notifier
	for _, wh := range cfg.Webhooks {
		hook := &notify.Webhook{URL: wh.URL, MinSeverity: wh.MinSeverity}
		if wh.SecretEnv != "" {
			hook.Secret = os.Getenv(wh.SecretEnv)
			if hook.Secret == "" {
				return fmt.Errorf("webhook secret env %s is empty", wh.SecretEnv)
			}
		}
		if err := hook.Validate(); err != nil {
			return err
		}
		notifiers = append(notifiers, hook)
	}

	pipe := pipeline.New(ch, rules.NewEngine(ruleSet, nil), notifiers, cfg.QueueSize, log)
	pipeCtx, stopPipe := context.WithCancel(context.Background())
	defer stopPipe()
	pipeDone := make(chan struct{})
	go func() { pipe.Run(pipeCtx); close(pipeDone) }()

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           server.New(cfg, pipe, ch, log, nil).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	var tlsCfg *tls.Config
	if cfg.TLSCert != "" {
		tlsCfg, err = serverTLS(cfg)
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsCfg
	}

	var syslogLn net.Listener
	if cfg.Syslog.Listen != "" {
		syslogLn, err = net.Listen("tcp", cfg.Syslog.Listen)
		if err != nil {
			return err
		}
		if cfg.Syslog.TLS {
			syslogLn = tls.NewListener(syslogLn, tlsCfg)
		}
		var allowed []netip.Prefix
		for _, c := range cfg.Syslog.AllowCIDRs {
			allowed = append(allowed, netip.MustParsePrefix(c).Masked())
		}
		sl := &server.SyslogListener{Allowed: allowed, Source: cfg.Syslog.Source, Pipe: pipe, Log: log}
		go func() {
			if err := sl.Serve(syslogLn); err != nil {
				log.Error("syslog listener stopped", "err", err)
			}
		}()
		log.Info("syslog listening", "addr", cfg.Syslog.Listen, "tls", cfg.Syslog.TLS)
	}

	errc := make(chan error, 1)
	go func() {
		log.Info("sentinel listening", "addr", cfg.Listen, "tls", tlsCfg != nil, "rules", len(ruleSet), "sources", len(cfg.Sources))
		if tlsCfg != nil {
			errc <- srv.ListenAndServeTLS("", "")
		} else {
			log.Warn("serving plain HTTP: put TLS in front or set tls_cert and tls_key")
			errc <- srv.ListenAndServe()
		}
	}()

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	if syslogLn != nil {
		_ = syslogLn.Close()
	}
	stopPipe() // flush queued events and alerts
	<-pipeDone
	return nil
}

func migrateWithRetry(ctx context.Context, ch *store.ClickHouse, retention int, log *slog.Logger) error {
	deadline := time.Now().Add(90 * time.Second)
	for {
		err := ch.Migrate(ctx, retention)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		log.Warn("waiting for ClickHouse", "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

func serverTLS(cfg *server.Config) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, err
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	if cfg.ClientCA != "" {
		pem, err := os.ReadFile(cfg.ClientCA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("client_ca holds no certificates")
		}
		t.ClientCAs = pool
		t.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return t, nil
}
