// Package config loads and validates the YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hbenali/pushwatch/internal/glob"
	"github.com/hbenali/pushwatch/internal/sigverify"
)

// Config is the whole configuration file.
type Config struct {
	Listen        string              `yaml:"listen"`
	StateFile     string              `yaml:"state_file"`
	APIToken      string              `yaml:"api_token"`
	Notifiers     map[string]Notifier `yaml:"notifiers"`
	Webhooks      []Webhook           `yaml:"webhooks"`
	Subscriptions []Subscription      `yaml:"subscriptions"`
	Poll          Poll                `yaml:"poll"`
	Verify        Verify              `yaml:"verify"`
}

// Verify configures the image inspection added to notifications: per-platform
// digests of multi-arch images and verification badges.
type Verify struct {
	Enabled *bool `yaml:"enabled"` // default true
	// Registries are inspected in addition to docker.io, ghcr.io, quay.io,
	// every poll target and every webhook "registry". Pushwatch never contacts
	// a registry that is not listed, because the host in a webhook payload is
	// attacker-influenced.
	Registries []VerifyRegistry `yaml:"registries"`
	// Cosign and Notation list what you trust. With either set, notifications
	// say whether a signature was cryptographically VERIFIED, not just found.
	Cosign   VerifyCosign   `yaml:"cosign"`
	Notation VerifyNotation `yaml:"notation"`
}

// VerifyCosign lists trusted cosign public keys (PEM, cosign.pub format).
type VerifyCosign struct {
	Keys    []CosignKey   `yaml:"keys"`
	Keyless VerifyKeyless `yaml:"keyless"`
}

// VerifyKeyless trusts keyless (Sigstore / Fulcio) signers by identity.
type VerifyKeyless struct {
	Identities []KeylessIdentity `yaml:"identities"`
	// TrustedRootFile is a Sigstore trusted_root.json. Empty = the public-good
	// instance, fetched through TUF and cached in CacheDir.
	TrustedRootFile string `yaml:"trusted_root_file"`
	CacheDir        string `yaml:"cache_dir"` // writable; default next to state_file, else the temp dir
}

// KeylessIdentity is an expected signer. Set exactly one of issuer /
// issuer_regexp and one of subject / subject_regexp; regexps must match the
// whole value.
type KeylessIdentity struct {
	Name          string `yaml:"name"`
	Issuer        string `yaml:"issuer"`
	IssuerRegexp  string `yaml:"issuer_regexp"`
	Subject       string `yaml:"subject"`
	SubjectRegexp string `yaml:"subject_regexp"`
}

// CosignKey is one trusted public key; Key is the PEM text (use ${file:...}).
type CosignKey struct {
	Name string `yaml:"name"`
	Key  string `yaml:"key"`
}

// VerifyNotation lists trusted certificates (PEM, CA or self-signed signer).
type VerifyNotation struct {
	TrustedCerts []string `yaml:"trusted_certs"`
}

// VerifyRegistry gives pushwatch access to one registry for inspection.
type VerifyRegistry struct {
	Host     string `yaml:"host"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Insecure bool   `yaml:"insecure"` // plain HTTP
}

// Active reports whether inspection is on.
func (v Verify) Active() bool { return v.Enabled == nil || *v.Enabled }

// Notifier configures one delivery channel. Which fields apply depends on Type.
type Notifier struct {
	Type     string            `yaml:"type"` // email, slack, discord, webhook
	Template string            `yaml:"template"`
	URL      string            `yaml:"url"`     // slack, discord, webhook
	Headers  map[string]string `yaml:"headers"` // webhook
	Secret   string            `yaml:"secret"`  // webhook: HMAC-SHA256 key
	Host     string            `yaml:"host"`    // email
	Port     int               `yaml:"port"`
	Username string            `yaml:"username"`
	Password string            `yaml:"password"`
	From     string            `yaml:"from"`
	To       []string          `yaml:"to"`
	TLS      string            `yaml:"tls"` // starttls (default), tls, none
}

// Webhook is an inbound endpoint: POST /hook/<name>.
type Webhook struct {
	Name     string `yaml:"name"`
	Format   string `yaml:"format"` // distribution, dockerhub, harbor, github
	Token    string `yaml:"token"`
	Registry string `yaml:"registry"` // default registry host when the payload has none
}

// Subscription routes matching pushes to notifiers.
type Subscription struct {
	Name   string   `yaml:"name"`
	Images []string `yaml:"images"` // globs; empty = every image
	Tags   []string `yaml:"tags"`   // globs; empty = every tag
	Notify []string `yaml:"notify"`
}

// Poll configures the registry poller (for registries without webhooks).
type Poll struct {
	Interval time.Duration `yaml:"interval"`
	Targets  []Target      `yaml:"targets"`
}

// Target is one repository to poll.
type Target struct {
	Image    string   `yaml:"image"`
	Tags     []string `yaml:"tags"` // globs; default ["latest"]
	Username string   `yaml:"username"`
	Password string   `yaml:"password"`
	Insecure bool     `yaml:"insecure"` // plain HTTP registry
}

var (
	nameRe    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	varRe     = regexp.MustCompile(`\$\{([^}]*)\}`)
	formats   = map[string]bool{"distribution": true, "dockerhub": true, "harbor": true, "github": true}
	nTypes    = map[string]bool{"email": true, "slack": true, "discord": true, "webhook": true}
	tlsModes  = map[string]bool{"": true, "starttls": true, "tls": true, "none": true}
	maxPollTg = 200
)

// Load reads, expands, parses and validates the file at path.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse parses and validates configuration bytes. "${VAR}" in any value is
// replaced by the environment variable (an unset variable is an error) and
// "${file:/path}" by the trimmed content of that file (Docker/K8s secrets).
func Parse(b []byte) (*Config, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(b, &root); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if root.Kind == 0 {
		return nil, errors.New("config is empty")
	}
	if err := expand(&root); err != nil {
		return nil, err
	}
	out, err := yaml.Marshal(&root)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func expand(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		var firstErr error
		n.Value = varRe.ReplaceAllStringFunc(n.Value, func(m string) string {
			key := m[2 : len(m)-1]
			if path, ok := strings.CutPrefix(key, "file:"); ok {
				data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
				if err != nil && firstErr == nil {
					firstErr = fmt.Errorf("config: %w", err)
				}
				return strings.TrimSpace(string(data))
			}
			v, ok := os.LookupEnv(key)
			if !ok && firstErr == nil {
				firstErr = fmt.Errorf("config: environment variable %s is not set", key)
			}
			return v
		})
		return firstErr
	}
	for _, c := range n.Content {
		if err := expand(c); err != nil {
			return err
		}
	}
	return nil
}

// Validate checks a configuration that was assembled in code (the CLI adds
// flags to a loaded one).
func (c *Config) Validate() error { return c.validate() }

func (c *Config) validate() error {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.APIToken != "" && len(c.APIToken) < 16 {
		return errors.New("api_token must be at least 16 characters")
	}
	if c.Poll.Interval == 0 {
		c.Poll.Interval = 5 * time.Minute
	}
	if c.Poll.Interval < 30*time.Second {
		return errors.New("poll.interval must be at least 30s")
	}
	for name, n := range c.Notifiers {
		if !nameRe.MatchString(name) {
			return fmt.Errorf("notifier name %q: use letters, digits, - and _", name)
		}
		if err := n.validate(); err != nil {
			return fmt.Errorf("notifier %q: %w", name, err)
		}
	}
	seen := map[string]bool{}
	for _, w := range c.Webhooks {
		if !nameRe.MatchString(w.Name) {
			return fmt.Errorf("webhook name %q: use letters, digits, - and _", w.Name)
		}
		if seen[w.Name] {
			return fmt.Errorf("duplicate webhook %q", w.Name)
		}
		seen[w.Name] = true
		if !formats[w.Format] {
			return fmt.Errorf("webhook %q: unknown format %q (distribution, dockerhub, harbor, github)", w.Name, w.Format)
		}
		if len(w.Token) < 16 {
			return fmt.Errorf("webhook %q: token is required and must be at least 16 characters", w.Name)
		}
	}
	for _, s := range c.Subscriptions {
		if s.Name == "" {
			return errors.New("subscription without a name")
		}
		if len(s.Notify) == 0 {
			return fmt.Errorf("subscription %q: notify is empty", s.Name)
		}
		for _, n := range s.Notify {
			if _, ok := c.Notifiers[n]; !ok {
				return fmt.Errorf("subscription %q: unknown notifier %q", s.Name, n)
			}
		}
		if _, err := glob.Compile(append(append([]string{}, s.Images...), s.Tags...)); err != nil {
			return fmt.Errorf("subscription %q: %w", s.Name, err)
		}
	}
	for i, r := range c.Verify.Registries {
		if r.Host == "" {
			return fmt.Errorf("verify.registries[%d]: host is required", i)
		}
		if (r.Username == "") != (r.Password == "") {
			return fmt.Errorf("verify.registries[%d]: username and password go together", i)
		}
	}
	for i, k := range c.Verify.Cosign.Keys {
		if k.Name == "" {
			return fmt.Errorf("verify.cosign.keys[%d]: name is required", i)
		}
		if _, err := sigverify.ParseKey(k.Name, k.Key); err != nil {
			return fmt.Errorf("verify.cosign.keys[%d] (%s): %w", i, k.Name, err)
		}
	}
	for i, id := range c.Verify.Cosign.Keyless.Identities {
		if err := (sigverify.Identity{Name: id.Name, Issuer: id.Issuer, IssuerRegexp: id.IssuerRegexp, Subject: id.Subject, SubjectRegexp: id.SubjectRegexp}).Validate(); err != nil {
			return fmt.Errorf("verify.cosign.keyless.identities[%d]: %w", i, err)
		}
	}
	for i, pemText := range c.Verify.Notation.TrustedCerts {
		if _, err := sigverify.ParseCerts(pemText); err != nil {
			return fmt.Errorf("verify.notation.trusted_certs[%d]: %w", i, err)
		}
	}
	if len(c.Poll.Targets) > maxPollTg {
		return fmt.Errorf("poll.targets: at most %d", maxPollTg)
	}
	for i, t := range c.Poll.Targets {
		if t.Image == "" {
			return fmt.Errorf("poll.targets[%d]: image is required", i)
		}
		if _, err := glob.Compile(t.Tags); err != nil {
			return fmt.Errorf("poll.targets[%d]: %w", i, err)
		}
		if (t.Username == "") != (t.Password == "") {
			return fmt.Errorf("poll.targets[%d]: username and password go together", i)
		}
	}
	return nil
}

func (n Notifier) validate() error {
	if !nTypes[n.Type] {
		return fmt.Errorf("unknown type %q (email, slack, discord, webhook)", n.Type)
	}
	switch n.Type {
	case "slack", "discord", "webhook":
		u, err := url.Parse(n.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("url must be an http(s) URL")
		}
	case "email":
		if n.Host == "" {
			return errors.New("host is required")
		}
		if !tlsModes[n.TLS] {
			return fmt.Errorf("tls must be starttls, tls or none, got %q", n.TLS)
		}
		if _, err := mail.ParseAddress(n.From); err != nil {
			return fmt.Errorf("from: %w", err)
		}
		if len(n.To) == 0 {
			return errors.New("to is empty")
		}
		for _, a := range n.To {
			if _, err := mail.ParseAddress(a); err != nil {
				return fmt.Errorf("to %q: %w", a, err)
			}
		}
		if (n.Username == "") != (n.Password == "") {
			return errors.New("username and password go together")
		}
	}
	return nil
}
