package sigverify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hbenali/pushwatch/internal/registry"
)

const imgDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

// store is a minimal registry: manifests by "repo ref", blobs by digest.
type store struct {
	manifests map[string]string
	blobs     map[string][]byte
	referrers map[string]string
}

func (s *store) add(blob []byte) string {
	sum := sha256.Sum256(blob)
	d := fmt.Sprintf("sha256:%x", sum)
	s.blobs[d] = blob
	return d
}

func (s *store) serve(t *testing.T) *registry.Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/v2/team/app/")
		switch {
		case strings.HasPrefix(p, "manifests/"):
			if m, ok := s.manifests[strings.TrimPrefix(p, "manifests/")]; ok {
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				_, _ = w.Write([]byte(m))
				return
			}
		case strings.HasPrefix(p, "blobs/"):
			if b, ok := s.blobs[strings.TrimPrefix(p, "blobs/")]; ok {
				_, _ = w.Write(b)
				return
			}
		case strings.HasPrefix(p, "referrers/"):
			if m, ok := s.referrers[strings.TrimPrefix(p, "referrers/")]; ok {
				_, _ = w.Write([]byte(m))
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return registry.New(strings.TrimPrefix(srv.URL, "http://"), "", "", true)
}

func newStore() *store {
	return &store{manifests: map[string]string{}, blobs: map[string][]byte{}, referrers: map[string]string{}}
}

func payloadFor(digest string) []byte {
	b, _ := json.Marshal(map[string]any{
		"critical": map[string]any{"identity": map[string]string{"docker-reference": "x"},
			"image": map[string]string{"docker-manifest-digest": digest}, "type": cosignSigType},
		"optional": nil,
	})
	return b
}

func addCosign(s *store, signer func([]byte) []byte, payload []byte) {
	pd := s.add(payload)
	sig := base64.StdEncoding.EncodeToString(signer(payload))
	s.manifests["sha256-"+strings.TrimPrefix(imgDigest, "sha256:")+".sig"] = fmt.Sprintf(
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json","digest":%q,"size":%d,"annotations":{%q:%q}}]}`,
		pd, len(payload), cosignSigAnnot, sig)
}

func pemPub(t *testing.T, pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestCosignVerify(t *testing.T) {
	good, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signECDSA := func(k *ecdsa.PrivateKey) func([]byte) []byte {
		return func(m []byte) []byte {
			h := sha256.Sum256(m)
			sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
			return sig
		}
	}
	goodKey, err := ParseKey("release", pemPub(t, &good.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	otherKey, _ := ParseKey("other", pemPub(t, &other.PublicKey))
	ctx := context.Background()

	t.Run("verified", func(t *testing.T) {
		s := newStore()
		addCosign(s, signECDSA(good), payloadFor(imgDigest))
		r := Cosign(ctx, s.serve(t), "team/app", imgDigest, []Key{otherKey, goodKey})
		if !r.Verified || r.Signer != "release" || !r.Found {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("untrusted key", func(t *testing.T) {
		s := newStore()
		addCosign(s, signECDSA(good), payloadFor(imgDigest))
		r := Cosign(ctx, s.serve(t), "team/app", imgDigest, []Key{otherKey})
		if r.Verified || !r.Found {
			t.Fatalf("%+v", r)
		}
	})
	// Regression: a valid signature over a DIFFERENT digest must not verify
	// this one (replaying another image's signature onto this tag).
	t.Run("signature for another digest", func(t *testing.T) {
		s := newStore()
		addCosign(s, signECDSA(good), payloadFor("sha256:"+strings.Repeat("2", 64)))
		r := Cosign(ctx, s.serve(t), "team/app", imgDigest, []Key{goodKey})
		if r.Verified || !strings.Contains(r.Detail, "not") {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("tampered payload blob", func(t *testing.T) {
		s := newStore()
		addCosign(s, signECDSA(good), payloadFor(imgDigest))
		for d := range s.blobs {
			s.blobs[d] = payloadFor("sha256:" + strings.Repeat("3", 64)) // content no longer matches its digest
		}
		if r := Cosign(ctx, s.serve(t), "team/app", imgDigest, []Key{goodKey}); r.Verified {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		r := Cosign(ctx, newStore().serve(t), "team/app", imgDigest, []Key{goodKey})
		if r.Verified || r.Found {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("ed25519 key", func(t *testing.T) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		k, err := ParseKey("ed", pemPub(t, pub))
		if err != nil {
			t.Fatal(err)
		}
		s := newStore()
		addCosign(s, func(m []byte) []byte { return ed25519.Sign(priv, m) }, payloadFor(imgDigest))
		if r := Cosign(ctx, s.serve(t), "team/app", imgDigest, []Key{k}); !r.Verified {
			t.Fatalf("%+v", r)
		}
	})
}

func TestParseKeyRejectsGarbage(t *testing.T) {
	for _, in := range []string{"", "hello", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"} {
		if _, err := ParseKey("x", in); err == nil {
			t.Errorf("%q must be rejected", in)
		}
	}
}

// --- Notation ---

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func leafFor(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "release signer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

func notationEnvelope(leaf *x509.Certificate, key *ecdsa.PrivateKey, chain []*x509.Certificate, digest string) []byte {
	return notationEnvelopeWith(leaf, key, chain, digest, nil)
}

// notationEnvelopeWith builds a JWS like notation does; extra overrides or adds
// protected-header fields (nil value deletes one).
func notationEnvelopeWith(leaf *x509.Certificate, key *ecdsa.PrivateKey, chain []*x509.Certificate, digest string, extra map[string]any) []byte {
	hdr := map[string]any{
		"alg": "ES256", "cty": "application/vnd.cncf.notary.payload.v1+json",
		"crit": []string{"io.cncf.notary.signingScheme"}, "io.cncf.notary.signingScheme": "notary.x509",
	}
	for k, v := range extra {
		if v == nil {
			delete(hdr, k)
		} else {
			hdr[k] = v
		}
	}
	hb, _ := json.Marshal(hdr)
	prot := b64u(hb)
	payload := b64u([]byte(fmt.Sprintf(`{"targetArtifact":{"mediaType":"x","digest":%q,"size":1}}`, digest)))
	h := sha256.Sum256([]byte(prot + "." + payload))
	r, sg, _ := ecdsa.Sign(rand.Reader, key, h[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sg.FillBytes(sig[32:])
	var x5c []string
	for _, c := range append([]*x509.Certificate{leaf}, chain...) {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(c.Raw))
	}
	b, _ := json.Marshal(map[string]any{"payload": payload, "protected": prot, "header": map[string]any{"x5c": x5c}, "signature": b64u(sig)})
	return b
}

func addNotation(s *store, env []byte) {
	ed := s.add(env)
	m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":%q,"layers":[{"mediaType":"application/jose+json","digest":%q,"size":%d}]}`, notationArtifact, ed, len(env))
	sum := sha256.Sum256([]byte(m))
	md := fmt.Sprintf("sha256:%x", sum)
	s.manifests[md] = m
	s.referrers[imgDigest] = fmt.Sprintf(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"artifactType":%q}]}`, md, len(m), notationArtifact)
}

func TestNotationVerify(t *testing.T) {
	ca, caKey := newCA(t)
	leaf, leafKey := leafFor(t, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	ctx := context.Background()

	t.Run("verified via CA", func(t *testing.T) {
		s := newStore()
		addNotation(s, notationEnvelope(leaf, leafKey, nil, imgDigest))
		r := Notation(ctx, s.serve(t), "team/app", imgDigest, roots, time.Now())
		if !r.Verified || !strings.Contains(r.Signer, "release signer") {
			t.Fatalf("%+v", r)
		}
	})
	// Regression: a self-made certificate that does not chain to the trusted
	// roots must never verify, however valid its signature is.
	t.Run("untrusted certificate", func(t *testing.T) {
		evilCA, evilKey := newCA(t)
		evilLeaf, evilLeafKey := leafFor(t, evilCA, evilKey)
		s := newStore()
		addNotation(s, notationEnvelope(evilLeaf, evilLeafKey, nil, imgDigest))
		r := Notation(ctx, s.serve(t), "team/app", imgDigest, roots, time.Now())
		if r.Verified || !r.Found {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("signature for another digest", func(t *testing.T) {
		s := newStore()
		addNotation(s, notationEnvelope(leaf, leafKey, nil, "sha256:"+strings.Repeat("9", 64)))
		if r := Notation(ctx, s.serve(t), "team/app", imgDigest, roots, time.Now()); r.Verified {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("expired certificate", func(t *testing.T) {
		s := newStore()
		addNotation(s, notationEnvelope(leaf, leafKey, nil, imgDigest))
		if r := Notation(ctx, s.serve(t), "team/app", imgDigest, roots, time.Now().Add(48*time.Hour)); r.Verified {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("tampered signature", func(t *testing.T) {
		s := newStore()
		env := notationEnvelope(leaf, leafKey, nil, imgDigest)
		var e map[string]any
		_ = json.Unmarshal(env, &e)
		e["signature"] = b64u(make([]byte, 64))
		bad, _ := json.Marshal(e)
		addNotation(s, bad)
		if r := Notation(ctx, s.serve(t), "team/app", imgDigest, roots, time.Now()); r.Verified {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		if r := Notation(ctx, newStore().serve(t), "team/app", imgDigest, roots, time.Now()); r.Verified || r.Found {
			t.Fatalf("%+v", r)
		}
	})
}

// FuzzVerifyJWS: the envelope comes from a registry, i.e. untrusted input. It
// must never panic and never verify garbage.
func FuzzVerifyJWS(f *testing.F) {
	f.Add([]byte(`{"payload":"e30","protected":"e30","header":{"x5c":["AAAA"]},"signature":"AA"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if _, err := verifyJWS(raw, imgDigest, x509.NewCertPool(), time.Now()); err == nil {
			t.Fatalf("verified an envelope against an empty trust pool: %q", raw)
		}
	})
}

// TestNotationRealEnvelope verifies a signature produced by the real notation
// CLI 1.3.2 (`notation cert generate-test`, `notation sign`; PS256 / RSA).
// The signer certificate is only valid for 24 hours, so the check runs at a
// fixed time inside its validity window.
func TestNotationRealEnvelope(t *testing.T) {
	const digest = "sha256:f97baa533a26513c453a362be331a43eb60214302f449c16571b23cea141dce4"
	env, err := os.ReadFile("testdata/notation-real-envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	crt, err := os.ReadFile("testdata/notation-real-signer.crt")
	if err != nil {
		t.Fatal(err)
	}
	roots, err := ParseCerts(string(crt))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 17, 0, 0, 0, time.UTC)

	signer, err := verifyJWS(env, digest, roots, at)
	if err != nil || !strings.Contains(signer, "pushwatch-test") {
		t.Fatalf("real notation signature must verify: %q %v", signer, err)
	}
	if _, err := verifyJWS(env, "sha256:"+strings.Repeat("0", 64), roots, at); err == nil {
		t.Fatal("must not verify for another digest")
	}
	if _, err := verifyJWS(env, digest, roots, at.Add(48*time.Hour)); err == nil {
		t.Fatal("must not verify after the certificate expired")
	}
	if _, err := verifyJWS(env, digest, x509.NewCertPool(), at); err == nil {
		t.Fatal("must not verify against an empty trust pool")
	}
}

func mustECKey(t *testing.T) *ecdsa.PublicKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}

func leafWith(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, ku x509.KeyUsage, eku []x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "purpose test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: ku, ExtKeyUsage: eku}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k
}

// Regression: any certificate chaining to a trusted CA used to count as a
// signer, including a TLS server certificate or one that cannot sign.
func TestNotationRejectsCertificatesNotMeantForCodeSigning(t *testing.T) {
	ca, caKey := newCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	for name, c := range map[string]struct {
		ku  x509.KeyUsage
		eku []x509.ExtKeyUsage
		ok  bool
	}{
		"code signing":              {x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, true},
		"no EKU (unrestricted)":     {x509.KeyUsageDigitalSignature, nil, true},
		"TLS server certificate":    {x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		"email protection only":     {x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}, false},
		"key usage forbids signing": {x509.KeyUsageKeyEncipherment, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, false},
	} {
		leaf, key := leafWith(t, ca, caKey, c.ku, c.eku)
		_, err := verifyJWS(notationEnvelope(leaf, key, nil, imgDigest), imgDigest, roots, time.Now())
		if (err == nil) != c.ok {
			t.Errorf("%s: want ok=%v, got %v", name, c.ok, err)
		}
	}
}

// Regression: the protected header's "crit" list, signing scheme and expiry
// used to be ignored: an expired signature, or one requiring an extension we do
// not understand, was reported VERIFIED.
func TestNotationHonoursCritSchemeAndExpiry(t *testing.T) {
	ca, caKey := newCA(t)
	leaf, key := leafFor(t, ca, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	for name, c := range map[string]struct {
		extra map[string]any
		ok    bool
	}{
		"plain":                       {nil, true},
		"expiry in the future":        {map[string]any{"io.cncf.notary.expiry": future, "crit": []string{"io.cncf.notary.signingScheme", "io.cncf.notary.expiry"}}, true},
		"expired":                     {map[string]any{"io.cncf.notary.expiry": past, "crit": []string{"io.cncf.notary.signingScheme", "io.cncf.notary.expiry"}}, false},
		"expired, not listed in crit": {map[string]any{"io.cncf.notary.expiry": past}, false},
		"unreadable expiry":           {map[string]any{"io.cncf.notary.expiry": "tomorrow"}, false},
		"unknown critical extension":  {map[string]any{"crit": []string{"io.cncf.notary.signingScheme", "com.example.must-understand"}}, false},
		"signing authority scheme":    {map[string]any{"io.cncf.notary.signingScheme": "notary.x509.signingAuthority"}, false},
		"no signing scheme":           {map[string]any{"io.cncf.notary.signingScheme": nil, "crit": []string{}}, false},
	} {
		_, err := verifyJWS(notationEnvelopeWith(leaf, key, nil, imgDigest, c.extra), imgDigest, roots, time.Now())
		if (err == nil) != c.ok {
			t.Errorf("%s: want ok=%v, got %v", name, c.ok, err)
		}
	}
}

// Regression: anyone who can push to a repository can attach referrers; the
// bundles one image may make us hold in memory are bounded.
func TestFindBundlesIsBounded(t *testing.T) {
	s := newStore()
	big := make([]byte, 1500<<10) // 1.5 MiB each, under the per-bundle cap
	var refs []string
	for i := 0; i < 30; i++ {
		blob := append([]byte(fmt.Sprintf(`{"i":%d}`, i)), big...)
		ld := s.add(blob)
		m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","digest":%q,"size":%d}]}`, ld, len(blob))
		sum := sha256.Sum256([]byte(m))
		md := fmt.Sprintf("sha256:%x", sum)
		s.manifests[md] = m
		refs = append(refs, fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`, md, len(m)))
	}
	s.referrers[imgDigest] = `{"schemaVersion":2,"manifests":[` + strings.Join(refs, ",") + `]}`
	blobs, err := FindBundles(context.Background(), s.serve(t), "team/app", imgDigest)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, b := range blobs {
		total += len(b)
	}
	if len(blobs) > maxBundleCount || total > maxBundlesTotal {
		t.Fatalf("held %d bundles, %d bytes (caps %d, %d)", len(blobs), total, maxBundleCount, maxBundlesTotal)
	}
}

// The count cap on its own: many tiny bundles stay far below the size cap.
func TestFindBundlesCountIsBounded(t *testing.T) {
	s := newStore()
	var refs []string
	for i := 0; i < 40; i++ {
		blob := []byte(fmt.Sprintf(`{"i":%d}`, i))
		ld := s.add(blob)
		m := fmt.Sprintf(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","digest":%q,"size":%d}]}`, ld, len(blob))
		sum := sha256.Sum256([]byte(m))
		md := fmt.Sprintf("sha256:%x", sum)
		s.manifests[md] = m
		refs = append(refs, fmt.Sprintf(`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"artifactType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`, md, len(m)))
	}
	s.referrers[imgDigest] = `{"schemaVersion":2,"manifests":[` + strings.Join(refs, ",") + `]}`
	blobs, err := FindBundles(context.Background(), s.serve(t), "team/app", imgDigest)
	if err != nil {
		t.Fatal(err)
	}
	if len(blobs) != maxBundleCount {
		t.Fatalf("got %d bundles, want exactly the cap of %d", len(blobs), maxBundleCount)
	}
}
