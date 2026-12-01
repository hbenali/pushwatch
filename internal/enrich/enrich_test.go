package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
)

const idxDigest = "sha256:" + "aaaa"

const index = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:amd","platform":{"architecture":"amd64","os":"linux"}},
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:arm","platform":{"architecture":"arm64","os":"linux","variant":"v8"}},
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:att","platform":{"architecture":"unknown","os":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest"}}]}`

func fake(t *testing.T, hits *atomic.Int32, signed bool) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/v1"), strings.HasSuffix(r.URL.Path, "/manifests/"+idxDigest):
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			w.Header().Set("Docker-Content-Digest", idxDigest)
			_, _ = w.Write([]byte(index))
		case signed && strings.HasSuffix(r.URL.Path, "/manifests/sha256-aaaa.sig"):
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestEnrichMultiArchAndBadges(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits, true)
	host := strings.TrimPrefix(srv.URL, "http://")
	cfg := &config.Config{Verify: config.Verify{Registries: []config.VerifyRegistry{{Host: host, Insecure: true}}}}
	en := New(cfg)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// no digest in the event (Docker Hub style): it must be filled from the registry
	e, err := en.Enrich(ctx, event.Event{Registry: host, Repository: "team/app", Tag: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	d := e.Details
	if e.Digest != idxDigest || d == nil || !d.MultiArch || !d.Signed || !d.Attested || d.Official {
		t.Fatalf("%+v %+v", e, d)
	}
	if len(d.Platforms) != 2 || d.Platforms[1].Name() != "linux/arm64/v8" || d.Platforms[1].Digest != "sha256:arm" {
		t.Fatalf("platforms %+v", d.Platforms)
	}
	if got := d.BadgeText(); got != "signature found, attestations found, multi-arch" {
		t.Fatalf("badges %q", got)
	}
}

func TestEnrichUnsigned(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits, false)
	host := strings.TrimPrefix(srv.URL, "http://")
	en := New(&config.Config{Verify: config.Verify{Registries: []config.VerifyRegistry{{Host: host, Insecure: true}}}})
	e, err := en.Enrich(context.Background(), event.Event{Registry: host, Repository: "team/app", Tag: "v1", Digest: idxDigest})
	if err != nil || e.Details.Signed || !e.Details.Attested {
		t.Fatalf("%v %+v", err, e.Details)
	}
}

// Regression: the registry host in a webhook payload is attacker-influenced;
// pushwatch must not contact a registry that is not on the allowlist.
func TestEnrichNeverContactsUnlistedRegistry(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits, true)
	host := strings.TrimPrefix(srv.URL, "http://")
	en := New(&config.Config{}) // host is NOT configured
	e, err := en.Enrich(context.Background(), event.Event{Registry: host, Repository: "team/app", Tag: "v1"})
	if err != nil || e.Details != nil || hits.Load() != 0 {
		t.Fatalf("err=%v details=%v hits=%d", err, e.Details, hits.Load())
	}
	if !en.Allowed("docker.io") || !en.Allowed("ghcr.io") || en.Allowed(host) {
		t.Fatal("allowlist")
	}
}

func TestIsOfficial(t *testing.T) {
	for _, c := range []struct {
		reg, repo string
		want      bool
	}{
		{"docker.io", "library/nginx", true},
		{"docker.io", "hbenali/frontail", false},
		{"ghcr.io", "library/nginx", false}, // another registry's "library" namespace is not official
	} {
		if isOfficial(c.reg, c.repo) != c.want {
			t.Errorf("%s/%s", c.reg, c.repo)
		}
	}
	if (&event.Details{Official: true}).BadgeText() != "Docker Official Image" {
		t.Fatal("badge text")
	}
}
