// Package enrich inspects a pushed image on its registry and fills
// event.Details: per-platform digests of multi-arch images and verification
// badges (official image, signature found, attestations found).
package enrich

import (
	"context"
	"strings"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/registry"
)

type access struct {
	username, password string
	insecure           bool
}

// Enricher inspects images on an allowlist of registries.
type Enricher struct {
	hosts map[string]access
}

// New builds the allowlist from the configuration: docker.io, ghcr.io and
// quay.io, every poll target, every webhook "registry", and verify.registries
// (which also carry credentials).
func New(cfg *config.Config) *Enricher {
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
	return &Enricher{hosts: h}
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
