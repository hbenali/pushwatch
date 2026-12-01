package sigverify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Real artifacts (see testdata):
//   - keyless-github-provenance.sigstore.json: the SLSA provenance GitHub's
//     attest-build-provenance action attached to docker.io/hbenali/frontail
//     (a Fulcio certificate for the push.yml workflow of hbenali/frontail).
//   - cosign3-key-sign.sigstore.json: a signature made with a real cosign 3.0.2
//     `sign --key --new-bundle-format` (a DSSE statement with the
//     https://sigstore.dev/cosign/sign/v1 predicate).
const (
	frontailDigest = "ecca325892d9242319ec7c7e649ef246b8627f9596e44f4f1a7aad7670866862"
	keySignDigest  = "f97baa533a26513c453a362be331a43eb60214302f449c16571b23cea141dce4"
	ghIssuer       = "https://token.actions.githubusercontent.com"
	frontailSAN    = "https://github.com/hbenali/frontail/.github/workflows/push.yml@refs/tags/2.39"
	slsaPredicate  = "https://slsa.dev/provenance/v1"
)

func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name) // #nosec G304 -- fixed test fixture names
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hexb(t *testing.T, h string) []byte {
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func trust() *Trust { return &Trust{File: "testdata/sigstore-trusted-root.json"} }

func TestKeylessRealGitHubProvenance(t *testing.T) {
	blob := mustRead(t, "keyless-github-provenance.sigstore.json")
	digest := hexb(t, frontailDigest)
	good := Identity{Name: "ci", Issuer: ghIssuer, Subject: frontailSAN}

	t.Run("exact identity", func(t *testing.T) {
		b := &Bundles{Identities: []Identity{good}, Trust: trust()}
		res, kind, err := b.verifyBundle(blob, digest)
		if err != nil || kind != "attestation" || !res.Verified || res.Predicate != slsaPredicate || res.Signer != frontailSAN || res.Method != "cosign-keyless" {
			t.Fatalf("%+v %q %v", res, kind, err)
		}
	})
	t.Run("regexp identity", func(t *testing.T) {
		b := &Bundles{Identities: []Identity{{Issuer: ghIssuer, SubjectRegexp: `https://github\.com/hbenali/frontail/\.github/workflows/push\.yml@refs/tags/.+`}}, Trust: trust()}
		if res, _, err := b.verifyBundle(blob, digest); err != nil || !res.Verified {
			t.Fatalf("%+v %v", res, err)
		}
	})
	// Regression: the library does NOT anchor regexps; a substring must not be
	// accepted, or "hbenali/frontail" would also trust any look-alike identity.
	t.Run("regexp must match the whole identity", func(t *testing.T) {
		b := &Bundles{Identities: []Identity{{Issuer: ghIssuer, SubjectRegexp: `hbenali/frontail`}}, Trust: trust()}
		if res, _, err := b.verifyBundle(blob, digest); err == nil || res.Verified {
			t.Fatalf("a substring regexp must not verify: %+v", res)
		}
		b = &Bundles{Identities: []Identity{{IssuerRegexp: `token\.actions`, Subject: frontailSAN}}, Trust: trust()}
		if _, _, err := b.verifyBundle(blob, digest); err == nil {
			t.Fatal("a substring issuer regexp must not verify")
		}
	})
	for name, id := range map[string]Identity{
		"wrong issuer":  {Issuer: "https://accounts.google.com", Subject: frontailSAN},
		"wrong subject": {Issuer: ghIssuer, Subject: "https://github.com/evil/frontail/.github/workflows/push.yml@refs/tags/2.39"},
		"other tag":     {Issuer: ghIssuer, Subject: strings.Replace(frontailSAN, "2.39", "2.40", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			b := &Bundles{Identities: []Identity{id}, Trust: trust()}
			if res, _, err := b.verifyBundle(blob, digest); err == nil || res.Verified {
				t.Fatalf("must not verify: %+v", res)
			}
		})
	}
	t.Run("another image digest", func(t *testing.T) {
		b := &Bundles{Identities: []Identity{good}, Trust: trust()}
		if res, _, err := b.verifyBundle(blob, hexb(t, keySignDigest)); err == nil || res.Verified {
			t.Fatalf("a provenance for one image must not verify another: %+v", res)
		}
	})
	t.Run("no identity configured", func(t *testing.T) {
		b := &Bundles{Trust: trust()}
		if res, _, err := b.verifyBundle(blob, digest); err == nil || res.Verified {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("tampered bundle", func(t *testing.T) {
		bad := []byte(strings.Replace(string(blob), `"signature": "`, `"signature": "AAAA`, 1))
		if string(bad) == string(blob) {
			bad = []byte(strings.Replace(string(blob), `"sig":"`, `"sig":"AAAA`, 1))
		}
		b := &Bundles{Identities: []Identity{good}, Trust: trust()}
		if res, _, err := b.verifyBundle(bad, digest); err == nil || res.Verified {
			t.Fatalf("a modified bundle must not verify: %+v", res)
		}
	})
	t.Run("missing trusted root fails closed", func(t *testing.T) {
		b := &Bundles{Identities: []Identity{good}, Trust: &Trust{File: "testdata/does-not-exist.json"}}
		if res, _, err := b.verifyBundle(blob, digest); err == nil || res.Verified {
			t.Fatalf("%+v", res)
		}
	})
}

func TestKeyBundleRealCosign3(t *testing.T) {
	blob := mustRead(t, "cosign3-key-sign.sigstore.json")
	key, err := ParseKey("release", string(mustRead(t, "cosign3-key.pub")))
	if err != nil {
		t.Fatal(err)
	}
	digest := hexb(t, keySignDigest)

	b := &Bundles{Keys: []Key{key}}
	res, kind, err := b.verifyBundle(blob, digest)
	if err != nil || kind != "signature" || !res.Verified || res.Signer != "release" || res.Method != "cosign" {
		t.Fatalf("real cosign 3 key signature must verify: %+v %q %v", res, kind, err)
	}
	other, _ := ParseKey("other", pemPub(t, mustECKey(t)))
	if res, _, err := (&Bundles{Keys: []Key{other}}).verifyBundle(blob, digest); err == nil || res.Verified {
		t.Fatalf("wrong key must not verify: %+v", res)
	}
	if res, _, err := b.verifyBundle(blob, hexb(t, frontailDigest)); err == nil || res.Verified {
		t.Fatalf("another digest must not verify: %+v", res)
	}
	if res, _, err := (&Bundles{}).verifyBundle(blob, digest); err == nil || res.Verified {
		t.Fatalf("no configured key must not verify: %+v", res)
	}
}

func TestIdentityValidate(t *testing.T) {
	ok := Identity{Issuer: ghIssuer, Subject: "s"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]Identity{
		"no issuer":          {Subject: "s"},
		"no subject":         {Issuer: ghIssuer},
		"both issuer forms":  {Issuer: ghIssuer, IssuerRegexp: "x", Subject: "s"},
		"match-all subject":  {Issuer: ghIssuer, SubjectRegexp: ".*"},
		"match-all plus":     {Issuer: ghIssuer, SubjectRegexp: "^.+$"},
		"match-all issuer":   {IssuerRegexp: ".+", Subject: "s"},
		"invalid regexp":     {Issuer: ghIssuer, SubjectRegexp: "("},
		"both subject forms": {Issuer: ghIssuer, Subject: "s", SubjectRegexp: "x"},
	} {
		if err := id.Validate(); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

// End to end through a registry: the real bundles are served as OCI referrers
// (tag-schema fallback) and found, classified and verified by Bundles.Verify.
func TestBundlesVerifyThroughRegistry(t *testing.T) {
	s := newStore()
	addBundleReferrer := func(subject string, blob []byte) {
		ld := s.add(blob)
		m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","digest":%q,"size":%d}]}`, ld, len(blob))
		sum := sha256.Sum256([]byte(m))
		md := fmt.Sprintf("sha256:%x", sum)
		s.manifests[md] = m
		s.referrers["sha256:"+subject] = fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"}]}`, md, len(m))
	}
	addBundleReferrer(frontailDigest, mustRead(t, "keyless-github-provenance.sigstore.json"))
	c := s.serve(t)

	b := &Bundles{Identities: []Identity{{Name: "ci", Issuer: ghIssuer, Subject: frontailSAN}}, Trust: trust()}
	res := b.Verify(context.Background(), c, "team/app", "sha256:"+frontailDigest)
	var sawSig, sawAtt bool
	for _, r := range res {
		switch {
		case r.Kind == "signature":
			sawSig = true
			if r.Verified {
				t.Errorf("a provenance attestation must not count as an image signature: %+v", r)
			}
		case r.Kind == "attestation" && r.Verified && r.Predicate == slsaPredicate && r.Signer == frontailSAN:
			sawAtt = true
		}
	}
	if !sawAtt || !sawSig {
		t.Fatalf("expected a verified attestation and an (unverified) signature result: %+v", res)
	}

	// an identity that does not match leaves the attestation unverified
	bad := &Bundles{Identities: []Identity{{Issuer: ghIssuer, Subject: "https://github.com/evil/x@refs/heads/main"}}, Trust: trust()}
	for _, r := range bad.Verify(context.Background(), c, "team/app", "sha256:"+frontailDigest) {
		if r.Verified {
			t.Fatalf("must not verify: %+v", r)
		}
	}
}
