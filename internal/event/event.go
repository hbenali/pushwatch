// Package event defines the registry-agnostic push event every source
// (webhook parser, poller) produces and every notifier consumes.
package event

import (
	"strings"
	"time"
)

// DockerHub is the canonical registry host used for Docker Hub images.
const DockerHub = "docker.io"

// Event is one image push (a tag pointing at a manifest digest).
type Event struct {
	Source     string    `json:"source"`   // distribution, dockerhub, harbor, github, poll, test
	Registry   string    `json:"registry"` // canonical host, e.g. ghcr.io or docker.io
	Repository string    `json:"repository"`
	Tag        string    `json:"tag"`
	Digest     string    `json:"digest,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	PushedAt   time.Time `json:"pushed_at"`
	URL        string    `json:"url,omitempty"`
	// Details is filled in by the verification step when the registry could be
	// inspected; nil otherwise.
	Details *Details `json:"details,omitempty"`
}

// Platform is one entry of a multi-arch image index.
type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant,omitempty"`
	Digest       string `json:"digest"`
}

// Name is "os/arch[/variant]".
func (p Platform) Name() string {
	n := p.OS + "/" + p.Architecture
	if p.Variant != "" {
		n += "/" + p.Variant
	}
	return n
}

// Details is what pushwatch learned by inspecting the pushed image.
type Details struct {
	Official  bool       `json:"official"` // Docker Official Image (docker.io/library/*)
	MultiArch bool       `json:"multi_arch"`
	Platforms []Platform `json:"platforms,omitempty"`
	// Signed: a signature artifact (cosign or Notation) exists for the digest.
	// Presence only; see Verified.
	Signed bool `json:"signed"`
	// Checked: trusted keys or certificates are configured, so signatures were
	// verified cryptographically. Verified: one verified; VerifiedBy names the
	// method and key or certificate subject, e.g. "cosign key release".
	Checked bool `json:"checked"`
	// VerifiedAttestations are in-toto attestations (SLSA provenance, SBOMs)
	// whose signature verified against a trusted key or keyless identity.
	VerifiedAttestations []VerifiedAttestation `json:"verified_attestations,omitempty"`
	Verified             bool                  `json:"verified"`
	VerifiedBy           string                `json:"verified_by,omitempty"`
	// Attested: provenance/SBOM attestations are attached (buildx or cosign).
	Attested bool `json:"attested"`
}

// VerifiedAttestation is an attestation that verified, with who signed it.
type VerifiedAttestation struct {
	Predicate string `json:"predicate"`
	Signer    string `json:"signer"`
}

// predicateNames makes common predicate types readable.
var predicateNames = map[string]string{
	"https://slsa.dev/provenance/v1":   "SLSA provenance v1",
	"https://slsa.dev/provenance/v0.2": "SLSA provenance v0.2",
	"https://spdx.dev/Document":        "SBOM (SPDX)",
	"https://cyclonedx.org/bom":        "SBOM (CycloneDX)",
}

// Name is a human-readable predicate type.
func (a VerifiedAttestation) Name() string {
	if n, ok := predicateNames[a.Predicate]; ok {
		return n
	}
	return a.Predicate
}

// Badges lists the verification badges that apply, for notification text.
func (d *Details) Badges() []string {
	if d == nil {
		return nil
	}
	var b []string
	if d.Official {
		b = append(b, "Docker Official Image")
	}
	switch {
	case d.Verified:
		b = append(b, "signature VERIFIED ("+d.VerifiedBy+")")
	case d.Signed && d.Checked:
		b = append(b, "signature NOT verified")
	case d.Signed:
		b = append(b, "signature found (unverified)")
	case d.Checked:
		b = append(b, "unsigned")
	}
	for _, a := range d.VerifiedAttestations {
		b = append(b, "attestation VERIFIED ("+a.Name()+", "+a.Signer+")")
	}
	if d.Attested && len(d.VerifiedAttestations) == 0 {
		b = append(b, "attestations found")
	}
	if d.MultiArch {
		b = append(b, "multi-arch")
	}
	return b
}

// BadgeText is Badges joined for templates.
func (d *Details) BadgeText() string { return strings.Join(d.Badges(), ", ") }

// Image is "registry/repository" without the tag.
func (e Event) Image() string { return e.Registry + "/" + e.Repository }

// Ref is "registry/repository:tag".
func (e Event) Ref() string { return e.Image() + ":" + e.Tag }

// Key identifies a push for de-duplication. Events without a digest are
// never de-duplicated (the key is empty).
func (e Event) Key() string {
	if e.Digest == "" {
		return ""
	}
	return e.Ref() + "@" + e.Digest
}

// Registry returns the canonical host for a registry name: Docker Hub's
// aliases collapse to docker.io, everything else is lower-cased.
func Registry(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	switch host {
	case "", "docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com", "hub.docker.com":
		return DockerHub
	}
	return host
}

// Repository canonicalises a repository path: single-component Docker Hub
// names live under "library/".
func Repository(registry, repo string) string {
	repo = strings.Trim(repo, "/")
	if registry == DockerHub && !strings.Contains(repo, "/") {
		return "library/" + repo
	}
	return repo
}

// SplitImage splits an image reference (no tag) such as "nginx",
// "hbenali/frontail" or "ghcr.io/foo/bar" into canonical registry and
// repository. The first component is a registry host when it contains a dot
// or a colon, or is "localhost".
func SplitImage(ref string) (registry, repo string) {
	first, rest, ok := strings.Cut(ref, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		registry = Registry(first)
		return registry, Repository(registry, rest)
	}
	return DockerHub, Repository(DockerHub, ref)
}

// SplitRef splits "image[:tag]" into canonical image ("registry/repo") and
// tag ("" when absent). A digest suffix ("@sha256:...") is dropped.
func SplitRef(ref string) (image, tag string) {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	name := ref
	if i := strings.LastIndexByte(ref, ':'); i >= 0 && !strings.Contains(ref[i:], "/") {
		name, tag = ref[:i], ref[i+1:]
	}
	registry, repo := SplitImage(name)
	return registry + "/" + repo, tag
}

// NormalizePattern canonicalises an image glob such as "hbenali/*" to
// "docker.io/hbenali/*" so it can be matched against Event.Image.
func NormalizePattern(p string) string {
	first, rest, ok := strings.Cut(p, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return Registry(first) + "/" + rest
	}
	if !strings.ContainsAny(p, "*?") && !strings.Contains(p, "/") {
		return DockerHub + "/library/" + p
	}
	return DockerHub + "/" + p
}
