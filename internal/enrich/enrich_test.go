package enrich

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/registry"
)

var idxDigest = digestOf(index)

func digestOf(b string) string {
	sum := sha256.Sum256([]byte(b))
	return fmt.Sprintf("sha256:%x", sum)
}

const index = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","platform":{"architecture":"amd64","os":"linux"}},
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","platform":{"architecture":"arm64","os":"linux","variant":"v8"}},
 {"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","platform":{"architecture":"unknown","os":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest"}}]}`

func fake(t *testing.T, hits *atomic.Int32, signed bool) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/v1"), strings.HasSuffix(r.URL.Path, "/manifests/"+idxDigest):
			w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
			w.Header().Set("Docker-Content-Digest", idxDigest)
			_, _ = w.Write([]byte(index))
		case signed && strings.HasSuffix(r.URL.Path, "/manifests/sha256-"+strings.TrimPrefix(idxDigest, "sha256:")+".sig"):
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
	en, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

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
	if len(d.Platforms) != 2 || d.Platforms[1].Name() != "linux/arm64/v8" || d.Platforms[1].Digest != "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Fatalf("platforms %+v", d.Platforms)
	}
	if got := d.BadgeText(); got != "signature found (unverified), attestations found, multi-arch" {
		t.Fatalf("badges %q", got)
	}
}

func TestEnrichUnsigned(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits, false)
	host := strings.TrimPrefix(srv.URL, "http://")
	en, _ := New(&config.Config{Verify: config.Verify{Registries: []config.VerifyRegistry{{Host: host, Insecure: true}}}})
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
	en, _ := New(&config.Config{}) // host is NOT configured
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

// verifyingRegistry serves a single-platform image whose cosign signature was
// made with key; the signature is over the real digest of the served manifest,
// or (otherNotSigned) over some other digest.
func verifyingRegistry(t *testing.T, key *ecdsa.PrivateKey, signOther bool) (string, string) {
	const body = `{"mediaType":"application/vnd.oci.image.manifest.v1+json"}`
	imgD := digestOf(body)
	signed := imgD
	if signOther {
		signed = "sha256:" + strings.Repeat("c", 64)
	}
	payload := []byte(`{"critical":{"image":{"docker-manifest-digest":"` + signed + `"},"type":"cosign container image signature"}}`)
	pd := digestOf(string(payload))
	h := sha256.Sum256(payload)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, h[:])
	sigManifest := fmt.Sprintf(`{"layers":[{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json","digest":%q,"annotations":{"dev.cosignproject.cosign/signature":%q}}]}`, pd, base64.StdEncoding.EncodeToString(sig))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifests/v1"):
			_, _ = w.Write([]byte(body))
		case strings.HasSuffix(r.URL.Path, "/manifests/sha256-"+strings.TrimPrefix(imgD, "sha256:")+".sig"):
			_, _ = w.Write([]byte(sigManifest))
		case strings.HasSuffix(r.URL.Path, "/blobs/"+pd):
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), imgD
}

func TestEnrichVerifiesWithConfiguredKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oder, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	otherPub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: oder}))

	for name, c := range map[string]struct {
		trusted, want string
		signOther     bool
	}{
		"verified":     {pub, "signature VERIFIED (cosign key release)", false},
		"wrong key":    {otherPub, "signature NOT verified", false},
		"wrong digest": {pub, "signature NOT verified", true},
	} {
		host, _ := verifyingRegistry(t, key, c.signOther)
		en, err := New(&config.Config{Verify: config.Verify{
			Registries: []config.VerifyRegistry{{Host: host, Insecure: true}},
			Cosign:     config.VerifyCosign{Keys: []config.CosignKey{{Name: "release", Key: c.trusted}}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		e, err := en.Enrich(context.Background(), event.Event{Registry: host, Repository: "team/app", Tag: "v1"})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := e.Details.BadgeText(); got != c.want {
			t.Errorf("%s: badge %q want %q", name, got, c.want)
		}
	}

	// keys configured but the image is unsigned
	var hits atomic.Int32
	srv := fake(t, &hits, false)
	host := strings.TrimPrefix(srv.URL, "http://")
	en, _ := New(&config.Config{Verify: config.Verify{
		Registries: []config.VerifyRegistry{{Host: host, Insecure: true}},
		Cosign:     config.VerifyCosign{Keys: []config.CosignKey{{Name: "release", Key: pub}}},
	}})
	e, _ := en.Enrich(context.Background(), event.Event{Registry: host, Repository: "team/app", Tag: "v1"})
	if !strings.Contains(e.Details.BadgeText(), "unsigned") {
		t.Fatalf("badge %q", e.Details.BadgeText())
	}
}

// Keyless end to end: the real GitHub provenance bundle for
// docker.io/hbenali/frontail is served as an OCI referrer by a fake registry
// and verified with the real Sigstore trusted root (a snapshot in testdata).
func TestEnrichVerifiesKeylessAttestation(t *testing.T) {
	const (
		imgHex  = "ecca325892d9242319ec7c7e649ef246b8627f9596e44f4f1a7aad7670866862"
		san     = "https://github.com/hbenali/frontail/.github/workflows/push.yml@refs/tags/2.39"
		issuer  = "https://token.actions.githubusercontent.com"
		bundleT = "application/vnd.dev.sigstore.bundle.v0.3+json"
	)
	bundle, err := os.ReadFile("../sigverify/testdata/keyless-github-provenance.sigstore.json")
	if err != nil {
		t.Fatal(err)
	}
	bsum := sha256.Sum256(bundle)
	bdig := fmt.Sprintf("sha256:%x", bsum)
	refManifest := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":%q,"digest":%q,"size":%d}]}`, bundleT, bdig, len(bundle))
	rsum := sha256.Sum256([]byte(refManifest))
	refDig := fmt.Sprintf("sha256:%x", rsum)
	fallback := fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"artifactType":%q}]}`, refDig, len(refManifest), bundleT)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "/manifests/v1"):
			w.Header().Set("Docker-Content-Digest", "sha256:"+imgHex)
			_, _ = w.Write([]byte(`{"mediaType":"application/vnd.oci.image.manifest.v1+json"}`))
		case strings.HasSuffix(p, "/manifests/sha256-"+imgHex):
			_, _ = w.Write([]byte(fallback))
		case strings.HasSuffix(p, "/manifests/"+refDig):
			_, _ = w.Write([]byte(refManifest))
		case strings.HasSuffix(p, "/blobs/"+bdig):
			_, _ = w.Write(bundle)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	mk := func(subject string) *Enricher {
		en, err := New(&config.Config{Verify: config.Verify{
			Registries: []config.VerifyRegistry{{Host: host, Insecure: true}},
			Cosign: config.VerifyCosign{Keyless: config.VerifyKeyless{
				TrustedRootFile: "../sigverify/testdata/sigstore-trusted-root.json",
				Identities:      []config.KeylessIdentity{{Name: "ci", Issuer: issuer, Subject: subject}},
			}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		return en
	}
	ev := event.Event{Registry: host, Repository: "team/app", Tag: "v1"}
	// The manifest body of docker.io/hbenali/frontail is not available, so the
	// image description starts from its known digest (the binding of a digest
	// to the served bytes is covered by the registry tests).
	m := &registry.Manifest{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: "sha256:" + imgHex}
	desc := func(en *Enricher) *event.Details {
		return en.describe(context.Background(), registry.New(host, "", "", true), ev, m)
	}

	d := desc(mk(san))
	if len(d.VerifiedAttestations) != 1 || d.VerifiedAttestations[0].Signer != san || d.Verified || d.Signed {
		t.Fatalf("a verified provenance attestation, not an image signature: %+v", d)
	}
	if got, want := d.BadgeText(), "attestation VERIFIED (SLSA provenance v1, "+san+")"; !strings.Contains(got, want) || !strings.Contains(got, "unsigned") {
		t.Fatalf("verified provenance but no image signature: badge %q", got)
	}

	// a different expected signer: the attestation is found but not verified
	if d := desc(mk("https://github.com/evil/x/.github/workflows/y.yml@refs/heads/main")); len(d.VerifiedAttestations) != 0 || !d.Attested || !strings.Contains(d.BadgeText(), "attestations found") {
		t.Fatalf("must not verify for another identity: %+v / %q", d, d.BadgeText())
	}
}

// Regression: a webhook payload pairing a tag with the digest of some other,
// genuinely signed image must not come back "VERIFIED" for that tag.
func TestEnrichRejectsDigestThatIsNotWhatTheTagPointsTo(t *testing.T) {
	var hits atomic.Int32
	srv := fake(t, &hits, true)
	host := strings.TrimPrefix(srv.URL, "http://")
	en, _ := New(&config.Config{Verify: config.Verify{Registries: []config.VerifyRegistry{{Host: host, Insecure: true}}}})

	other := "sha256:" + strings.Repeat("3", 64) // a different image's digest
	e, err := en.Enrich(context.Background(), event.Event{Registry: host, Repository: "team/app", Tag: "v1", Digest: other})
	if err == nil || !strings.Contains(err.Error(), "points to") {
		t.Fatalf("a digest that is not the tag's must be refused: %v", err)
	}
	if e.Details != nil {
		t.Fatalf("no details (and so no VERIFIED badge) for a forged pairing: %+v", e.Details)
	}
	// the genuine pairing still works
	if e, err = en.Enrich(context.Background(), event.Event{Registry: host, Repository: "team/app", Tag: "v1", Digest: idxDigest}); err != nil || e.Details == nil {
		t.Fatalf("genuine digest: %v", err)
	}
}

// Regression: platform fields come from a manifest anyone with push access can
// publish; markup, newlines and floods must not reach a notification.
func TestEnrichDropsHostilePlatforms(t *testing.T) {
	var plats []string
	plats = append(plats,
		`{"digest":"sha256:`+strings.Repeat("a", 64)+`","platform":{"os":"linux\nVerification: signature VERIFIED (cosign key release)","architecture":"amd64"}}`,
		`{"digest":"sha256:`+strings.Repeat("b", 64)+`","platform":{"os":"linux","architecture":"arm64"}}`,
		`{"digest":"not-a-digest","platform":{"os":"linux","architecture":"s390x"}}`,
		`{"digest":"sha256:`+strings.Repeat("c", 64)+`","platform":{"os":"linux","architecture":"`+strings.Repeat("x", 500)+`"}}`,
	)
	for i := 0; i < 300; i++ {
		plats = append(plats, fmt.Sprintf(`{"digest":"sha256:%064x","platform":{"os":"linux","architecture":"a%d"}}`, i, i))
	}
	body := `{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[` + strings.Join(plats, ",") + `]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/manifests/v1") {
			_, _ = w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	en, _ := New(&config.Config{Verify: config.Verify{Registries: []config.VerifyRegistry{{Host: host, Insecure: true}}}})
	e, err := en.Enrich(context.Background(), event.Event{Registry: host, Repository: "team/app", Tag: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Details.Platforms) > 64 {
		t.Fatalf("platform list not capped: %d", len(e.Details.Platforms))
	}
	for _, p := range e.Details.Platforms {
		if !event.ValidPlatform(p) {
			t.Errorf("hostile platform kept: %+v", p)
		}
	}
	if e.Details.Platforms[0].Architecture != "arm64" {
		t.Fatalf("the injected and malformed entries must be dropped: %+v", e.Details.Platforms[0])
	}
}

// The tag may not resolve yet when the push notification arrives (observed
// with registry:3: ~35 ms); inspection retries "not found" before giving up.
func TestEnrichRetriesATagThatIsNotYetVisible(t *testing.T) {
	old := retryDelays
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	defer func() { retryDelays = old }()

	var calls atomic.Int32
	var failFirst int32 = 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/manifests/v1") {
			if calls.Add(1) <= failFirst {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(`{"mediaType":"application/vnd.oci.image.manifest.v1+json"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	en, _ := New(&config.Config{Verify: config.Verify{Registries: []config.VerifyRegistry{{Host: host, Insecure: true}}}})
	ev := event.Event{Registry: host, Repository: "team/app", Tag: "v1"}

	if e, err := en.Enrich(context.Background(), ev); err != nil || e.Details == nil {
		t.Fatalf("a tag that appears after two 404s must be inspected: %v", err)
	}
	calls.Store(0)
	failFirst = 1000 // never appears
	if _, err := en.Enrich(context.Background(), ev); err == nil || !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("a tag that never appears must give up with not-found: %v", err)
	}
	if got, want := int(calls.Load()), len(retryDelays)+1; got != want {
		t.Fatalf("expected %d attempts, got %d", want, got)
	}
}
