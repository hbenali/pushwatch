// Package enrich inspects a pushed image on its registry and fills
// event.Details: per-platform digests of multi-arch images and verification
// badges (official image, signature found, attestations found).
package enrich

import (
	"context"
	"crypto/x509"
	"fmt"
	"strings"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/registry"
	"github.com/hbenali/pushwatch/internal/sigverify"
)

type access struct {
	username, password string
	insecure           bool
}

// Enricher inspects images on an allowlist of registries.
type Enricher struct {
	hosts map[string]access
	keys  []sigverify.Key
	roots *x509.CertPool // nil when no Notation certificates are trusted
}

// New builds the allowlist from the configuration: docker.io, ghcr.io and
// quay.io, every poll target, every webhook "registry", and verify.registries
// (which also carry credentials).
func New(cfg *config.Config) (*Enricher, error) {
	h := map[string]access{
		event.DockerHub: {}, "ghcr.io": {}, "quay.io": {},
	}
	for _, w := range cfg.Webhooks {
		if w.Registry != "" {
			h[event.Registry(w.Registry)] = access{}
		}
	}
	for _, t := range cfg.Poll.Targets {
		reg, _ := event.SplitImage(t.Image)
		h[reg] = access{t.Username, t.Password, t.Insecure}
	}
	for _, r := range cfg.Verify.Registries {
		h[event.Registry(r.Host)] = access{r.Username, r.Password, r.Insecure}
	}
	en := &Enricher{hosts: h}
	for _, k := range cfg.Verify.Cosign.Keys {
		key, err := sigverify.ParseKey(k.Name, k.Key)
		if err != nil {
			return nil, fmt.Errorf("cosign key %s: %w", k.Name, err)
		}
		en.keys = append(en.keys, key)
	}
	for _, pemText := range cfg.Verify.Notation.TrustedCerts {
		if _, err := sigverify.ParseCerts(pemText); err != nil {
			return nil, err
		}
		if en.roots == nil {
			en.roots = x509.NewCertPool()
		}
		en.roots.AppendCertsFromPEM([]byte(pemText))
	}
	return en, nil
}

// Trusts reports whether any verification key or certificate is configured.
func (en *Enricher) Trusts() bool { return len(en.keys) > 0 || en.roots != nil }

// Client returns a registry client for an allowlisted registry.
func (en *Enricher) Client(reg string) (*registry.Client, error) {
	a, ok := en.hosts[reg]
	if !ok {
		return nil, fmt.Errorf("registry %s is not allowed: add it to verify.registries", reg)
	}
	return registry.New(reg, a.username, a.password, a.insecure), nil
}

// VerifyDigest cryptographically verifies the signatures of repo@digest with
// the configured cosign keys and Notation certificates.
func (en *Enricher) VerifyDigest(ctx context.Context, c *registry.Client, repo, digest string) []sigverify.Result {
	var out []sigverify.Result
	if len(en.keys) > 0 {
		out = append(out, sigverify.Cosign(ctx, c, repo, digest, en.keys))
	}
	if en.roots != nil {
		out = append(out, sigverify.Notation(ctx, c, repo, digest, en.roots, time.Now()))
	}
	return out
}

// Allowed reports whether the registry may be contacted.
func (en *Enricher) Allowed(registry string) bool {
	_, ok := en.hosts[registry]
	return ok
}

// Enrich returns e with Details (and Digest, if it was missing) filled in.
// Registries outside the allowlist are left untouched. Errors reading the
// manifest are returned; signature/attestation lookups are best effort.
func (en *Enricher) Enrich(ctx context.Context, e event.Event) (event.Event, error) {
	a, ok := en.hosts[e.Registry]
	if !ok {
		return e, nil
	}
	c := registry.New(e.Registry, a.username, a.password, a.insecure)
	ref := e.Digest
	if ref == "" {
		ref = e.Tag
	}
	m, err := c.GetManifest(ctx, e.Repository, ref)
	if err != nil {
		return e, err
	}
	if e.Digest == "" {
		e.Digest = m.Digest
	}
	d := &event.Details{Official: isOfficial(e.Registry, e.Repository)}
	if m.IsIndex() {
		d.MultiArch = true
		for _, desc := range m.Manifests {
			if desc.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
				d.Attested = true
				continue
			}
			if desc.Platform == nil || desc.Platform.OS == "unknown" {
				continue
			}
			d.Platforms = append(d.Platforms, event.Platform{
				OS: desc.Platform.OS, Architecture: desc.Platform.Architecture,
				Variant: desc.Platform.Variant, Digest: desc.Digest,
			})
		}
		d.MultiArch = len(d.Platforms) > 1
	}
	if sub := e.Digest; sub != "" || m.Digest != "" {
		if sub == "" {
			sub = m.Digest
		}
		en.signatures(ctx, c, e.Repository, sub, d)
		if en.Trusts() {
			d.Checked = true
			for _, r := range en.VerifyDigest(ctx, c, e.Repository, sub) {
				d.Signed = d.Signed || r.Found
				if r.Verified && !d.Verified {
					d.Verified, d.VerifiedBy = true, r.Method+" "+r.Signer
					if r.Method == "cosign" {
						d.VerifiedBy = "cosign key " + r.Signer
					}
				}
			}
		}
	}
	e.Details = d
	return e, nil
}

// signatures looks for cosign artifacts, first through the OCI referrers API
// and then through cosign's legacy tag convention (sha256-<hex>.sig / .att).
func (en *Enricher) signatures(ctx context.Context, c *registry.Client, repo, digest string, d *event.Details) {
	if refs, err := c.Referrers(ctx, repo, digest); err == nil {
		for _, r := range refs {
			t := strings.ToLower(r.ArtifactType + " " + r.MediaType)
			switch {
			case strings.Contains(t, "cosign") || strings.Contains(t, "sigstore") || strings.Contains(t, "signature"):
				d.Signed = true
			case strings.Contains(t, "in-toto") || strings.Contains(t, "spdx") || strings.Contains(t, "cyclonedx") || strings.Contains(t, "attestation"):
				d.Attested = true
			}
		}
	}
	prefix := strings.Replace(digest, ":", "-", 1)
	if !d.Signed {
		if ok, err := c.TagExists(ctx, repo, prefix+".sig"); err == nil && ok {
			d.Signed = true
		}
	}
	if !d.Attested {
		if ok, err := c.TagExists(ctx, repo, prefix+".att"); err == nil && ok {
			d.Attested = true
		}
	}
}

// isOfficial: Docker Official Images live under docker.io/library/.
func isOfficial(reg, repo string) bool {
	return reg == event.DockerHub && strings.HasPrefix(repo, "library/")
}
