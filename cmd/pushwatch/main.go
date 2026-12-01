// Command pushwatch notifies you when container images are pushed.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/enrich"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/metrics"
	"github.com/hbenali/pushwatch/internal/notify"
	"github.com/hbenali/pushwatch/internal/poll"
	"github.com/hbenali/pushwatch/internal/router"
	"github.com/hbenali/pushwatch/internal/server"
	"github.com/hbenali/pushwatch/internal/state"
)

var version, commit = "dev", "unknown"

const usage = `pushwatch %s: notify on container registry image pushes

Usage:
  pushwatch [serve] [-config FILE]   run the server (default)
  pushwatch check [-config FILE]     validate the configuration
  pushwatch test [-config FILE] [NOTIFIER...]   send a sample event
  pushwatch healthcheck [-config FILE]          probe /healthz (for Docker)
  pushwatch inspect [-config FILE] IMAGE[:TAG]  show platforms and verification badges
  pushwatch version
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "serve"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	def := os.Getenv("PUSHWATCH_CONFIG")
	if def == "" {
		def = "/etc/pushwatch/config.yaml"
	}
	path := fs.String("config", def, "configuration file (env PUSHWATCH_CONFIG)")
	switch cmd {
	case "version":
		_, _ = fmt.Fprintf(stdout, "pushwatch %s (commit %s)\n", version, commit)
		return 0
	case "help":
		_, _ = fmt.Fprintf(stdout, usage, version)
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil && cmd == "inspect" && errors.Is(err, os.ErrNotExist) {
		cfg, err = &config.Config{}, nil // inspect works without a config file
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "pushwatch:", err)
		return 1
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	switch cmd {
	case "serve":
		err = serve(cfg, log)
	case "check":
		_, _ = fmt.Fprintf(stdout, "ok: %d notifier(s), %d webhook(s), %d subscription(s), %d poll target(s)\n",
			len(cfg.Notifiers), len(cfg.Webhooks), len(cfg.Subscriptions), len(cfg.Poll.Targets))
	case "test":
		err = sendTest(cfg, fs.Args(), stdout)
	case "inspect":
		err = inspect(cfg, fs.Args(), stdout)
	case "healthcheck":
		err = healthcheck(cfg)
	default:
		_, _ = fmt.Fprintf(stderr, usage, version)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "pushwatch:", err)
		return 1
	}
	return 0
}

func buildNotifiers(cfg *config.Config) (map[string]notify.Notifier, error) {
	out := map[string]notify.Notifier{}
	for name, c := range cfg.Notifiers {
		n, err := notify.New(c)
		if err != nil {
			return nil, fmt.Errorf("notifier %q: %w", name, err)
		}
		out[name] = n
	}
	return out, nil
}

func serve(cfg *config.Config, log *slog.Logger) error {
	notifiers, err := buildNotifiers(cfg)
	if err != nil {
		return err
	}
	m := metrics.New()
	m.Describe("pushwatch_webhook_rejected_total", "Webhook requests rejected for bad credentials.")
	rt, err := router.New(cfg, notifiers, m, log)
	if err != nil {
		return err
	}
	if cfg.Verify.Active() {
		rt.SetEnricher(enrich.New(cfg).Enrich)
	}
	st, err := state.Open(cfg.StateFile)
	if err != nil {
		return err
	}
	pl, err := poll.New(cfg.Poll, st, func(e event.Event) { rt.Submit(e) }, log)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go rt.Run(ctx, 4)
	if pl.Enabled() {
		go pl.Run(ctx)
	}
	srv := server.New(cfg, rt, m, log)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("listening", "addr", cfg.Listen, "version", version, "polling", pl.Enabled())
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func sendTest(cfg *config.Config, names []string, out io.Writer) error {
	notifiers, err := buildNotifiers(cfg)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		for n := range notifiers {
			names = append(names, n)
		}
	}
	e := event.Event{
		Source: "test", Registry: "example.com", Repository: "pushwatch/test",
		Tag: "latest", Digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		Actor: "pushwatch test", PushedAt: time.Now().UTC(),
	}
	failed := false
	for _, n := range names {
		nt, ok := notifiers[n]
		if !ok {
			return fmt.Errorf("unknown notifier %q", n)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		err := nt.Send(ctx, e)
		cancel()
		if err != nil {
			_, _ = fmt.Fprintf(out, "%s: FAILED: %v\n", n, err)
			failed = true
		} else {
			_, _ = fmt.Fprintf(out, "%s: sent\n", n)
		}
	}
	if failed {
		return errors.New("some notifiers failed")
	}
	return nil
}

func healthcheck(cfg *config.Config) error {
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := &http.Client{Timeout: 4 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz") // #nosec G107 G704 -- loopback probe
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: HTTP %d", resp.StatusCode)
	}
	return nil
}

func inspect(cfg *config.Config, args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: pushwatch inspect IMAGE[:TAG]")
	}
	img, tag := event.SplitRef(args[0])
	if tag == "" {
		tag = "latest"
	}
	reg, repo, _ := strings.Cut(img, "/")
	en := enrich.New(cfg)
	if !en.Allowed(reg) {
		return fmt.Errorf("registry %s is not allowed: add it to verify.registries", reg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e, err := en.Enrich(ctx, event.Event{Registry: reg, Repository: repo, Tag: tag})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%s\nDigest: %s\n", e.Ref(), e.Digest)
	if d := e.Details; d != nil {
		_, _ = fmt.Fprintf(out, "Verification: %s\n", orNone(d.BadgeText()))
		for _, p := range d.Platforms {
			_, _ = fmt.Fprintf(out, "  %-16s %s\n", p.Name(), p.Digest)
		}
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
