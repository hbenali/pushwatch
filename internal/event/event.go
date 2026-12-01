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
}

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
