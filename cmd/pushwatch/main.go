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
	"path/filepath"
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
  pushwatch verify [-config FILE] [-key cosign.pub]... [-cert ca.pem]... IMAGE[:TAG|@DIGEST]
                   [-certificate-identity S | -certificate-identity-regexp RE]
                   [-certificate-oidc-issuer S | -certificate-oidc-issuer-regexp RE] [-trusted-root FILE]
                                     verify cosign (key or keyless) / Notation signatures and attestations;
                                     exit 0 only if something verifies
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
	var keyFiles, certFiles multiFlag
	fs.Var(&keyFiles, "key", "verify: cosign public key file (repeatable)")
	fs.Var(&certFiles, "cert", "verify: trusted certificate file for Notation (repeatable)")
	klSubject := fs.String("certificate-identity", "", "verify: keyless signer identity (exact)")
	klSubjectRe := fs.String("certificate-identity-regexp", "", "verify: keyless signer identity (regexp, must match the whole identity)")
	klIssuer := fs.String("certificate-oidc-issuer", "", "verify: keyless OIDC issuer (exact)")
	klIssuerRe := fs.String("certificate-oidc-issuer-regexp", "", "verify: keyless OIDC issuer (regexp)")
	trustedRoot := fs.String("trusted-root", "", "verify: Sigstore trusted_root.json (default: public-good instance via TUF)")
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
	if err != nil && (cmd == "inspect" || cmd == "verify") && errors.Is(err, os.ErrNotExist) {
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
	case "verify":
		var ok bool
		if *klSubject != "" || *klSubjectRe != "" || *klIssuer != "" || *klIssuerRe != "" {
			cfg.Verify.Cosign.Keyless.Identities = append(cfg.Verify.Cosign.Keyless.Identities, config.KeylessIdentity{
				Name: "cli", Issuer: *klIssuer, IssuerRegexp: *klIssuerRe, Subject: *klSubject, SubjectRegexp: *klSubjectRe})
			if *trustedRoot != "" {
				cfg.Verify.Cosign.Keyless.TrustedRootFile = *trustedRoot
			}
			if err = cfg.Validate(); err != nil {
				break
			}
		}
		if ok, err = verify(cfg, keyFiles, certFiles, fs.Args(), stdout); err == nil && !ok {
			return 1
		}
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
		en, err := enrich.New(cfg)
		if err != nil {
			return err
		}
		rt.SetEnricher(en.Enrich)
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
	en, err := enrich.New(cfg)
	if err != nil {
		return err
	}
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

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// verify checks the signatures of one image with the keys/certificates from
// the config plus -key / -cert files. It returns true only if a signature
// verified cryptographically.
func verify(cfg *config.Config, keyFiles, certFiles []string, args []string, out io.Writer) (bool, error) {
	if len(args) != 1 {
		return false, errors.New("usage: pushwatch verify [-key cosign.pub]... [-cert ca.pem]... IMAGE[:TAG|@DIGEST]")
	}
	for i, f := range keyFiles {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-supplied path
		if err != nil {
			return false, err
		}
		cfg.Verify.Cosign.Keys = append(cfg.Verify.Cosign.Keys, config.CosignKey{Name: fmt.Sprintf("%s#%d", filepath.Base(f), i), Key: string(b)})
	}
	for _, f := range certFiles {
		b, err := os.ReadFile(f) // #nosec G304 -- operator-supplied path
		if err != nil {
			return false, err
		}
		cfg.Verify.Notation.TrustedCerts = append(cfg.Verify.Notation.TrustedCerts, string(b))
	}
	en, err := enrich.New(cfg)
	if err != nil {
		return false, err
	}
	if !en.Trusts() {
		return false, errors.New("nothing to verify against: pass -key cosign.pub and/or -cert ca.pem, or set verify.cosign / verify.notation in the config")
	}
	ref := args[0]
	digest := ""
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		digest = ref[i+1:]
	}
	img, tag := event.SplitRef(ref)
	reg, repo, _ := strings.Cut(img, "/")
	c, err := en.Client(reg)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if digest == "" {
		if tag == "" {
			tag = "latest"
		}
		m, err := c.GetManifest(ctx, repo, tag)
		if err != nil {
			return false, err
		}
		digest = m.Digest
	}
	_, _ = fmt.Fprintf(out, "%s/%s@%s\n", reg, repo, digest)
	ok := false
	for _, r := range en.VerifyDigest(ctx, c, repo, digest) {
		what := r.Method
		if r.Kind != "" {
			what += " " + r.Kind
		}
		if r.Predicate != "" {
			what += " " + r.Predicate
		}
		switch {
		case r.Verified:
			ok = true
			_, _ = fmt.Fprintf(out, "  %s: VERIFIED by %s\n", what, r.Signer)
		case r.Found:
			_, _ = fmt.Fprintf(out, "  %s: found but NOT verified: %s\n", what, r.Detail)
		default:
			_, _ = fmt.Fprintf(out, "  %s: none found (%s)\n", what, r.Detail)
		}
	}
	if !ok {
		_, _ = fmt.Fprintln(out, "result: NOT verified")
	}
	return ok, nil
}
