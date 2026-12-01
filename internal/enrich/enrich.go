// Package enrich inspects a pushed image on its registry and fills
// event.Details: per-platform digests of multi-arch images and verification
// badges (official image, signature found, attestations found).
package enrich

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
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
	// bundles verifies sigstore bundles (cosign 3 signatures and attestations,
	// GitHub build attestations); nil when neither keys nor keyless identities
	// are configured.
	bundles *sigverify.Bundles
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
	if kl := cfg.Verify.Cosign.Keyless; len(en.keys) > 0 || len(kl.Identities) > 0 {
		en.bundles = &sigverify.Bundles{Keys: en.keys}
		if len(kl.Identities) > 0 {
			cache := kl.CacheDir
			if cache == "" && cfg.StateFile != "" {
				cache = filepath.Join(filepath.Dir(cfg.StateFile), "tuf")
			}
			en.bundles.Trust = &sigverify.Trust{File: kl.TrustedRootFile, CacheDir: cache}
			for _, id := range kl.Identities {
				en.bundles.Identities = append(en.bundles.Identities, sigverify.Identity{
					Name: id.Name, Issuer: id.Issuer, IssuerRegexp: id.IssuerRegexp, Subject: id.Subject, SubjectRegexp: id.SubjectRegexp})
			}
		}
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
func (en *Enricher) Trusts() bool { return en.bundles != nil || en.roots != nil }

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
	var blobs [][]byte
	if en.bundles != nil {
		blobs, _ = sigverify.FindBundles(ctx, c, repo, digest)
	}
	return en.verifyDigest(ctx, c, repo, digest, blobs)
}

func (en *Enricher) verifyDigest(ctx context.Context, c *registry.Client, repo, digest string, blobs [][]byte) []sigverify.Result {
	var out []sigverify.Result
	if len(en.keys) > 0 {
		out = append(out, sigverify.Cosign(ctx, c, repo, digest, en.keys))
	}
	if en.bundles != nil {
		out = append(out, en.bundles.VerifyBlobs(blobs, digest)...)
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
//
// The tag is resolved on the registry and the digest is computed from the
// manifest bytes served. A digest in the event (a webhook payload is only as
// trustworthy as its sender) must be the one the tag points to, otherwise a
// sender could pair a tag with the digest of some genuinely signed image and
// have the notification say "VERIFIED" for something that was never pushed.
func (en *Enricher) Enrich(ctx context.Context, e event.Event) (event.Event, error) {
	a, ok := en.hosts[e.Registry]
	if !ok {
		return e, nil
	}
	c := registry.New(e.Registry, a.username, a.password, a.insecure)
	m, err := manifestOfTag(ctx, c, e.Repository, e.Tag)
	if err != nil {
		return e, err
	}
	if e.Digest != "" && e.Digest != m.Digest {
		return e, fmt.Errorf("the event names digest %s but tag %s points to %s", e.Digest, e.Tag, m.Digest)
	}
	e.Digest = m.Digest
	e.Details = en.describe(ctx, c, e, m)
	return e, nil
}

// retryDelays: a push notification can reach us before the registry (or the
// CDN in front of it) resolves the new tag; "not found" is retried briefly.
var retryDelays = []time.Duration{250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}

func manifestOfTag(ctx context.Context, c *registry.Client, repo, tag string) (*registry.Manifest, error) {
	for i := 0; ; i++ {
		m, err := c.GetManifest(ctx, repo, tag)
		if err == nil || !errors.Is(err, registry.ErrNotFound) || i >= len(retryDelays) {
			return m, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retryDelays[i]):
		}
	}
}

// describe inspects the image whose manifest m was fetched for e.
func (en *Enricher) describe(ctx context.Context, c *registry.Client, e event.Event, m *registry.Manifest) *event.Details {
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
			p := event.Platform{
				OS: desc.Platform.OS, Architecture: desc.Platform.Architecture,
				Variant: desc.Platform.Variant, Digest: desc.Digest,
			}
			if event.ValidPlatform(p) && len(d.Platforms) < 64 {
				d.Platforms = append(d.Platforms, p)
			}
		}
		d.MultiArch = len(d.Platforms) > 1
	}
	digest := m.Digest
	// Sigstore bundles are fetched once and used both to say what is present
	// and to verify it.
	blobs, _ := sigverify.FindBundles(ctx, c, e.Repository, digest)
	en.signatures(ctx, c, e.Repository, digest, blobs, d)
	if en.Trusts() {
		d.Checked = true
		for _, r := range en.verifyDigest(ctx, c, e.Repository, digest, blobs) {
			if r.Kind == "attestation" {
				d.Attested = d.Attested || r.Found
				if r.Verified {
					d.VerifiedAttestations = append(d.VerifiedAttestations, event.VerifiedAttestation{Predicate: r.Predicate, Signer: r.Signer})
				}
				continue
			}
			d.Signed = d.Signed || r.Found
			if r.Verified && !d.Verified {
				d.Verified, d.VerifiedBy = true, Describe(r)
			}
		}
	}
	return d
}

// signatures looks for cosign artifacts, first through the OCI referrers API
// and then through cosign's legacy tag convention (sha256-<hex>.sig / .att).
func (en *Enricher) signatures(ctx context.Context, c *registry.Client, repo, digest string, blobs [][]byte, d *event.Details) {
	if refs, err := c.Referrers(ctx, repo, digest); err == nil {
		for _, r := range refs {
			t := strings.ToLower(r.ArtifactType + " " + r.MediaType)
			switch {
			case strings.Contains(t, "sigstore.bundle"):
				// handled below: a bundle is a signature or an attestation
				// depending on its content, not on its media type
			case strings.Contains(t, "cosign") || strings.Contains(t, "notary") || strings.Contains(t, "signature"):
				d.Signed = true
			case strings.Contains(t, "in-toto") || strings.Contains(t, "spdx") || strings.Contains(t, "cyclonedx") || strings.Contains(t, "attestation"):
				d.Attested = true
			}
		}
	}
	for _, blob := range blobs {
		if kind, _ := sigverify.ClassifyBundle(blob); kind == "attestation" {
			d.Attested = true
		} else {
			d.Signed = true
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

// Describe says who verified a signature, e.g. "cosign key release",
// "cosign keyless https://github.com/org/repo/.github/workflows/x.yml@refs/tags/v1".
func Describe(r sigverify.Result) string {
	switch r.Method {
	case "cosign":
		return "cosign key " + r.Signer
	case "cosign-keyless":
		return "cosign keyless " + r.Signer
	}
	return r.Method + " " + r.Signer
}

// isOfficial: Docker Official Images live under docker.io/library/.
func isOfficial(reg, repo string) bool {
	return reg == event.DockerHub && strings.HasPrefix(repo, "library/")
}
