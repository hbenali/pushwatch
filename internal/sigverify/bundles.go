package sigverify

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"

	"github.com/hbenali/pushwatch/internal/registry"
)

const (
	bundleMediaPrefix = "application/vnd.dev.sigstore.bundle"
	cosignSignPredict = "https://sigstore.dev/cosign/sign/v1"
	maxBundle         = 2 << 20 // one bundle
	maxBundlesTotal   = 8 << 20 // all bundles of one image
	maxBundleCount    = 10
	trustRootTTL      = 12 * time.Hour
	trustRetryAfter   = time.Minute
)

// Identity is an expected keyless signer: the OIDC issuer and the certificate
// subject (e.g. a GitHub Actions workflow). Exactly one of Issuer /
// IssuerRegexp and one of Subject / SubjectRegexp must be set. Regular
// expressions must match the WHOLE value (they are anchored here, because the
// library would otherwise accept a substring match).
type Identity struct {
	Name          string
	Issuer        string
	IssuerRegexp  string
	Subject       string
	SubjectRegexp string
}

var matchAll = map[string]bool{".*": true, ".+": true, "^.*$": true, "^.+$": true, "(.*)": true, "(.+)": true}

func anchor(re string) string { return "^(?:" + re + ")$" }

// Validate rejects incomplete or match-everything identities: "anyone with a
// token from this issuer" is not an identity.
func (i Identity) Validate() error {
	if (i.Issuer == "") == (i.IssuerRegexp == "") {
		return errors.New("set exactly one of issuer / issuer_regexp")
	}
	if (i.Subject == "") == (i.SubjectRegexp == "") {
		return errors.New("set exactly one of subject / subject_regexp")
	}
	for _, re := range []string{i.IssuerRegexp, i.SubjectRegexp} {
		if re == "" {
			continue
		}
		if matchAll[re] {
			return fmt.Errorf("regexp %q matches everything", re)
		}
		if _, err := regexp.Compile(anchor(re)); err != nil {
			return fmt.Errorf("regexp %q: %w", re, err)
		}
	}
	return nil
}

func (i Identity) certIdentity() (verify.CertificateIdentity, error) {
	if err := i.Validate(); err != nil {
		return verify.CertificateIdentity{}, err
	}
	sub, iss := i.SubjectRegexp, i.IssuerRegexp
	if sub != "" {
		sub = anchor(sub)
	}
	if iss != "" {
		iss = anchor(iss)
	}
	return verify.NewShortCertificateIdentity(i.Issuer, iss, i.Subject, sub)
}

// Trust supplies the Sigstore trusted root (Fulcio CAs, Rekor and CT log
// keys). Either a trusted_root.json file or the public-good instance fetched
// through TUF (cached on disk, refreshed every 12 hours).
type Trust struct {
	// File is a trusted_root.json; when empty the public-good root is fetched.
	File string
	// CacheDir holds the TUF cache for the public-good root.
	CacheDir string

	mu       sync.Mutex
	material root.TrustedMaterial
	loadedAt time.Time
	failedAt time.Time
	lastErr  error
}

// Material returns the trusted root, loading or refreshing it as needed. A
// failed refresh keeps using the previous root; a failed first load is an
// error (and retried after a minute).
func (t *Trust) Material() (root.TrustedMaterial, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.material != nil && (t.File != "" || time.Since(t.loadedAt) < trustRootTTL) {
		return t.material, nil
	}
	if t.material == nil && t.lastErr != nil && time.Since(t.failedAt) < trustRetryAfter {
		return nil, t.lastErr
	}
	var tr *root.TrustedRoot
	var err error
	if t.File != "" {
		tr, err = root.NewTrustedRootFromPath(t.File)
	} else {
		dir := t.CacheDir
		if dir == "" {
			dir = filepath.Join(os.TempDir(), "pushwatch-tuf")
		}
		if err = os.MkdirAll(dir, 0o700); err == nil {
			tr, err = root.FetchTrustedRootWithOptions(tuf.DefaultOptions().WithCachePath(dir))
		}
	}
	if err != nil {
		t.failedAt, t.lastErr = time.Now(), fmt.Errorf("cannot load the Sigstore trusted root: %w", err)
		if t.material != nil {
			return t.material, nil // stale but previously verified
		}
		return nil, t.lastErr
	}
	t.material, t.loadedAt, t.lastErr = tr, time.Now(), nil
	return t.material, nil
}

// Bundles verifies sigstore bundles attached to an image (OCI referrers): the
// format cosign 3 writes for signatures (`cosign sign`) and attestations, and
// GitHub's build attestations. Bundles signed with one of Keys are verified
// against that key; bundles signed with a Fulcio certificate are verified
// against Identities and the Sigstore trusted root (certificate chain,
// signed certificate timestamp and transparency-log inclusion).
type Bundles struct {
	Keys       []Key
	Identities []Identity
	Trust      *Trust
}

// FindBundles returns the sigstore bundles attached to digest as OCI
// referrers (at most 20). A referrer counts when its manifest's first layer
// has a sigstore bundle media type: some registries and tools leave the
// artifact type empty.
func FindBundles(ctx context.Context, c *registry.Client, repo, digest string) ([][]byte, error) {
	refs, err := c.ReferrersOrFallback(ctx, repo, digest)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	n, total := 0, 0
	for _, d := range refs {
		if d.ArtifactType != "" && !strings.HasPrefix(d.ArtifactType, bundleMediaPrefix) && d.ArtifactType != "application/vnd.oci.empty.v1+json" {
			continue
		}
		if n++; n > maxBundleCount {
			break
		}
		m, err := c.GetManifest(ctx, repo, d.Digest)
		if err != nil || len(m.Layers) == 0 || !strings.HasPrefix(m.Layers[0].MediaType, bundleMediaPrefix) {
			continue
		}
		// Anyone who can push to the repository can attach referrers: bound
		// what one image can make us hold in memory.
		if total+int(max(m.Layers[0].Size, 0)) > maxBundlesTotal {
			break
		}
		blob, err := c.GetBlob(ctx, repo, m.Layers[0].Digest, maxBundle)
		if err != nil {
			continue
		}
		total += len(blob)
		out = append(out, blob)
	}
	return out, nil
}

// ClassifyBundle says what a bundle holds without verifying it: "signature"
// (a cosign image signature) or "attestation" (an in-toto statement such as
// SLSA provenance or an SBOM), with the predicate type for attestations.
func ClassifyBundle(blob []byte) (kind, predicate string) {
	var b struct {
		DSSE struct {
			Payload string `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if json.Unmarshal(blob, &b) != nil || b.DSSE.Payload == "" {
		return "signature", ""
	}
	payload, err := base64.StdEncoding.DecodeString(b.DSSE.Payload)
	if err != nil {
		return "signature", ""
	}
	var st struct {
		PredicateType string `json:"predicateType"`
	}
	if json.Unmarshal(payload, &st) != nil || st.PredicateType == "" || st.PredicateType == cosignSignPredict {
		return "signature", ""
	}
	return "attestation", st.PredicateType
}

// Verify checks every sigstore bundle referring to digest ("sha256:<hex>") and
// returns one Result per kind of artifact found: signatures and attestations.
func (b *Bundles) Verify(ctx context.Context, c *registry.Client, repo, digest string) []Result {
	blobs, err := FindBundles(ctx, c, repo, digest)
	if err != nil {
		return []Result{{Method: "cosign", Kind: "signature", Detail: err.Error()}}
	}
	return b.VerifyBlobs(blobs, digest)
}

// VerifyBlobs verifies already-fetched bundles (see FindBundles) against
// digest ("sha256:<hex>").
func (b *Bundles) VerifyBlobs(blobs [][]byte, digest string) []Result {
	sig := Result{Method: "cosign", Kind: "signature"}
	att := Result{Method: "cosign", Kind: "attestation"}
	hexd, ok := strings.CutPrefix(digest, "sha256:")
	raw, err := hex.DecodeString(hexd)
	if !ok || err != nil || len(raw) != sha256.Size {
		sig.Detail, att.Detail = "only sha256 digests are supported", "only sha256 digests are supported"
		return []Result{sig}
	}
	var attVerified []Result
	for _, blob := range blobs {
		res, kind, err := b.verifyBundle(blob, raw)
		target := &sig
		if kind == "attestation" {
			target = &att
		}
		target.Found = true
		if err != nil {
			target.Detail = err.Error()
			continue
		}
		if kind == "attestation" {
			attVerified = append(attVerified, res)
			continue
		}
		if !sig.Verified {
			sig.Verified, sig.Method, sig.Signer, sig.Detail = true, res.Method, res.Signer, ""
		}
	}
	if !sig.Found && sig.Detail == "" {
		sig.Detail = "no sigstore signature bundle"
	}
	out := []Result{sig}
	if len(attVerified) > 0 {
		out = append(out, attVerified...)
	} else if att.Found {
		out = append(out, att)
	}
	return out
}

// verifyBundle verifies one bundle against the image digest. kind is
// "signature" or "attestation" (from the in-toto predicate type), or "" when
// the bundle could not be understood.
func (b *Bundles) verifyBundle(blob, digest []byte) (Result, string, error) {
	var pb bundle.Bundle
	if err := pb.UnmarshalJSON(blob); err != nil {
		return Result{}, "", errors.New("unreadable sigstore bundle")
	}
	var probe struct {
		VerificationMaterial struct {
			PublicKey json.RawMessage `json:"publicKey"`
		} `json:"verificationMaterial"`
	}
	_ = json.Unmarshal(blob, &probe)
	if len(probe.VerificationMaterial.PublicKey) > 0 {
		return b.verifyKeyBundle(&pb, digest)
	}
	return b.verifyKeylessBundle(&pb, digest)
}

func kindOf(res *verify.VerificationResult) (kind, predicate string) {
	if res.Statement == nil || res.Statement.PredicateType == cosignSignPredict {
		return "signature", ""
	}
	return "attestation", res.Statement.PredicateType
}

func (b *Bundles) verifyKeyBundle(pb *bundle.Bundle, digest []byte) (Result, string, error) {
	if len(b.Keys) == 0 {
		return Result{}, "", errors.New("signed with a key, but no cosign key is configured")
	}
	lastErr := errors.New("no trusted key matches the signature")
	for _, k := range b.Keys {
		sv, err := signature.LoadVerifier(k.Pub, crypto.SHA256)
		if err != nil {
			continue
		}
		forever := time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
		key := root.NewExpiringKey(sv, time.Unix(0, 0), forever)
		tm := root.NewTrustedPublicKeyMaterial(func(string) (root.TimeConstrainedVerifier, error) { return key, nil })
		v, err := verify.NewVerifier(tm, verify.WithNoObserverTimestamps())
		if err != nil {
			return Result{}, "", err
		}
		res, err := v.Verify(pb, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithKey()))
		if err != nil {
			lastErr = err
			continue
		}
		kind, pred := kindOf(res)
		return Result{Method: "cosign", Kind: kind, Predicate: pred, Found: true, Verified: true, Signer: k.Name}, kind, nil
	}
	_, kind := peekKind(pb)
	return Result{}, kind, lastErr
}

func (b *Bundles) verifyKeylessBundle(pb *bundle.Bundle, digest []byte) (Result, string, error) {
	_, kind := peekKind(pb)
	if len(b.Identities) == 0 || b.Trust == nil {
		return Result{}, kind, errors.New("keyless signature, but no keyless identity is configured")
	}
	tm, err := b.Trust.Material()
	if err != nil {
		return Result{}, kind, err
	}
	v, err := verify.NewVerifier(tm,
		verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return Result{}, kind, err
	}
	lastErr := errors.New("no configured identity matches the signer")
	for _, id := range b.Identities {
		ci, err := id.certIdentity()
		if err != nil {
			lastErr = err
			continue
		}
		res, err := v.Verify(pb, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(ci)))
		if err != nil {
			lastErr = err
			continue
		}
		k, pred := kindOf(res)
		signer := id.Name
		if res.Signature != nil && res.Signature.Certificate != nil {
			signer = res.Signature.Certificate.SubjectAlternativeName
		}
		return Result{Method: "cosign-keyless", Kind: k, Predicate: pred, Found: true, Verified: true, Signer: signer}, k, nil
	}
	return Result{}, kind, lastErr
}

// peekKind reads the statement's predicate type without verifying anything,
// only to label a failed bundle as a signature or an attestation.
func peekKind(pb *bundle.Bundle) (string, string) {
	env, err := pb.Envelope()
	if err != nil || env == nil {
		return "", "signature"
	}
	st, err := env.Statement()
	if err != nil || st == nil || st.PredicateType == cosignSignPredict {
		return "", "signature"
	}
	return st.PredicateType, "attestation"
}
