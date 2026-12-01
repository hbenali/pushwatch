// Package sigverify cryptographically verifies image signatures with keys and
// certificates the operator trusts: cosign signatures made with a key pair
// (the classic "sha256-<digest>.sig" artifact) and Notation / Notary Project
// signatures (JWS envelopes stored as OCI referrers).
//
// It deliberately does not implement keyless cosign (Fulcio certificates and
// the Rekor transparency log), Notation trust-policy scopes, revocation
// checks or timestamp countersignatures. A signature that this package cannot
// verify is reported as not verified, never as verified.
package sigverify

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/hbenali/pushwatch/internal/registry"
)

const (
	maxPayload       = 1 << 20
	maxSignatures    = 20
	cosignSigType    = "cosign container image signature"
	cosignSigAnnot   = "dev.cosignproject.cosign/signature"
	notationArtifact = "application/vnd.cncf.notary.signature"
)

// Key is a trusted cosign public key.
type Key struct {
	Name string
	Pub  crypto.PublicKey
}

// ParseKey parses a PEM "PUBLIC KEY" (PKIX: ECDSA, RSA or Ed25519), the format
// of cosign.pub.
func ParseKey(name, pemText string) (Key, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "PUBLIC KEY" {
		return Key{}, errors.New("not a PEM PUBLIC KEY (cosign.pub format)")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Key{}, err
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
		return Key{Name: name, Pub: pub}, nil
	}
	return Key{}, fmt.Errorf("unsupported key type %T", pub)
}

// ParseCerts parses one or more PEM certificates into a pool.
func ParseCerts(pemText string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pemText)) {
		return nil, errors.New("no PEM certificate found")
	}
	return pool, nil
}

// Result is the outcome of one verification method.
type Result struct {
	Method string // "cosign", "cosign-keyless" or "notation"
	Kind   string // "signature" or "attestation" (sigstore bundles); empty otherwise
	// Predicate is the in-toto predicate type of a verified attestation,
	// e.g. "https://slsa.dev/provenance/v1".
	Predicate string
	Found     bool   // a signature artifact exists for the digest
	Verified  bool   // at least one signature verified against a trusted key/cert
	Signer    string // key name or certificate subject when Verified
	Detail    string // why verification failed (or nothing when Verified)
}

// Cosign verifies the classic cosign signature artifact of digest against the
// trusted keys. repo is the repository path; digest is "sha256:<hex>".
func Cosign(ctx context.Context, c *registry.Client, repo, digest string, keys []Key) Result {
	r := Result{Method: "cosign"}
	hexd, ok := strings.CutPrefix(digest, "sha256:")
	if !ok {
		r.Detail = "only sha256 digests are supported"
		return r
	}
	m, err := c.GetManifest(ctx, repo, "sha256-"+hexd+".sig")
	if err != nil {
		r.Detail = "no cosign signature tag"
		return r
	}
	r.Found = len(m.Layers) > 0
	if len(m.Layers) > maxSignatures {
		m.Layers = m.Layers[:maxSignatures]
	}
	var lastErr = errors.New("no signature layer")
	for _, l := range m.Layers {
		sigB64 := l.Annotations[cosignSigAnnot]
		if sigB64 == "" {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil {
			lastErr = errors.New("signature is not base64")
			continue
		}
		payload, err := c.GetBlob(ctx, repo, l.Digest, maxPayload)
		if err != nil {
			lastErr = err
			continue
		}
		var p struct {
			Critical struct {
				Type  string `json:"type"`
				Image struct {
					Digest string `json:"docker-manifest-digest"`
				} `json:"image"`
			} `json:"critical"`
		}
		genuine := false
		for _, k := range keys {
			if !verifyRaw(k.Pub, payload, sig) {
				continue
			}
			genuine = true
			// The signature is genuine; it must also be about THIS digest.
			if err := json.Unmarshal(payload, &p); err != nil || p.Critical.Type != cosignSigType {
				lastErr = errors.New("signed payload is not a cosign image signature")
				continue
			}
			if p.Critical.Image.Digest != digest {
				lastErr = fmt.Errorf("signature is for %s, not %s", p.Critical.Image.Digest, digest)
				continue
			}
			r.Verified, r.Signer, r.Detail = true, k.Name, ""
			return r
		}
		if !genuine {
			lastErr = errors.New("no trusted key matches the signature")
		}
	}
	r.Detail = lastErr.Error()
	return r
}

// verifyRaw checks sig over message (hashed with SHA-256 for ECDSA and RSA).
func verifyRaw(pub crypto.PublicKey, msg, sig []byte) bool {
	h := sha256.Sum256(msg)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(k, h[:], sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig) == nil
	case ed25519.PublicKey:
		return ed25519.Verify(k, msg, sig)
	}
	return false
}

// Notation verifies Notation (Notary Project) signatures of digest: the JWS
// envelope must verify with the certificate in its x5c header, that
// certificate must chain to one of the trusted certificates, and the signed
// payload must name digest.
func Notation(ctx context.Context, c *registry.Client, repo, digest string, roots *x509.CertPool, now time.Time) Result {
	r := Result{Method: "notation"}
	refs, err := c.ReferrersOrFallback(ctx, repo, digest)
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	n := 0
	lastErr := errors.New("no notation signature")
	for _, d := range refs {
		if d.ArtifactType != notationArtifact {
			continue
		}
		if n++; n > maxSignatures {
			break
		}
		r.Found = true
		m, err := c.GetManifest(ctx, repo, d.Digest)
		if err != nil || len(m.Layers) == 0 {
			lastErr = errors.New("cannot read signature manifest")
			continue
		}
		if m.Layers[0].MediaType != "application/jose+json" {
			lastErr = fmt.Errorf("unsupported signature format %s (only JWS)", m.Layers[0].MediaType)
			continue
		}
		env, err := c.GetBlob(ctx, repo, m.Layers[0].Digest, maxPayload)
		if err != nil {
			lastErr = err
			continue
		}
		signer, err := verifyJWS(env, digest, roots, now)
		if err != nil {
			lastErr = err
			continue
		}
		r.Verified, r.Signer, r.Detail = true, signer, ""
		return r
	}
	if r.Found || r.Detail == "" {
		r.Detail = lastErr.Error()
	}
	return r
}

type jwsEnvelope struct {
	Payload   string `json:"payload"`
	Protected string `json:"protected"`
	Header    struct {
		X5C []string `json:"x5c"`
	} `json:"header"`
	Signature string `json:"signature"`
}

func verifyJWS(raw []byte, digest string, roots *x509.CertPool, now time.Time) (string, error) {
	var e jwsEnvelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return "", errors.New("signature envelope is not JWS JSON")
	}
	if len(e.Header.X5C) == 0 {
		return "", errors.New("envelope has no certificate chain")
	}
	var certs []*x509.Certificate
	for _, b64 := range e.Header.X5C {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return "", errors.New("bad certificate encoding")
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return "", err
		}
		certs = append(certs, cert)
	}
	leaf := certs[0]
	// A signing certificate must be allowed to sign. Without this, any
	// certificate chaining to a trusted CA (a TLS server certificate, say)
	// would count as a signer.
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return "", errors.New("certificate may not be used for digital signatures")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}); err != nil {
		return "", fmt.Errorf("certificate is not trusted: %w", err)
	}

	protJSON, err := base64.RawURLEncoding.DecodeString(e.Protected)
	if err != nil {
		return "", errors.New("bad protected header")
	}
	var prot struct {
		Alg    string   `json:"alg"`
		Crit   []string `json:"crit"`
		Scheme string   `json:"io.cncf.notary.signingScheme"`
		Expiry string   `json:"io.cncf.notary.expiry"`
	}
	if err := json.Unmarshal(protJSON, &prot); err != nil {
		return "", errors.New("bad protected header")
	}
	// RFC 7515: a verifier must reject a signature whose "crit" lists an
	// extension it does not understand. We understand these three.
	for _, c := range prot.Crit {
		switch c {
		case "io.cncf.notary.signingScheme", "io.cncf.notary.expiry", "io.cncf.notary.authenticSigningTime":
		default:
			return "", fmt.Errorf("signature requires the unsupported extension %q", truncateStr(c, 60))
		}
	}
	// Only the plain x509 scheme is implemented: the signingAuthority scheme
	// has different time semantics (an authentic signing time).
	if prot.Scheme != "notary.x509" {
		return "", fmt.Errorf("unsupported signing scheme %q (only notary.x509)", truncateStr(prot.Scheme, 40))
	}
	if prot.Expiry != "" {
		exp, err := time.Parse(time.RFC3339, prot.Expiry)
		if err != nil {
			return "", errors.New("unreadable signature expiry")
		}
		if now.After(exp) {
			return "", fmt.Errorf("signature expired at %s", exp.UTC().Format(time.RFC3339))
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(e.Signature)
	if err != nil {
		return "", errors.New("bad signature encoding")
	}
	if err := verifyJWSSignature(prot.Alg, leaf.PublicKey, []byte(e.Protected+"."+e.Payload), sig); err != nil {
		return "", err
	}

	payload, err := base64.RawURLEncoding.DecodeString(e.Payload)
	if err != nil {
		return "", errors.New("bad payload encoding")
	}
	var p struct {
		Target struct {
			Digest string `json:"digest"`
		} `json:"targetArtifact"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Target.Digest == "" {
		return "", errors.New("payload names no target artifact")
	}
	if p.Target.Digest != digest {
		return "", fmt.Errorf("signature is for %s, not %s", p.Target.Digest, digest)
	}
	return leaf.Subject.String(), nil
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, msg, sig []byte) error {
	var h crypto.Hash
	switch alg {
	case "ES256", "PS256":
		h = crypto.SHA256
	case "ES384", "PS384":
		h = crypto.SHA384
	case "ES512", "PS512":
		h = crypto.SHA512
	default:
		return fmt.Errorf("unsupported signature algorithm %q", alg)
	}
	hh := h.New()
	hh.Write(msg)
	sum := hh.Sum(nil)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if !strings.HasPrefix(alg, "ES") {
			return errors.New("algorithm does not match the certificate key")
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return errors.New("bad ECDSA signature length")
		}
		if !ecdsa.Verify(k, sum, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])) {
			return errors.New("signature does not verify")
		}
		return nil
	case *rsa.PublicKey:
		if !strings.HasPrefix(alg, "PS") {
			return errors.New("algorithm does not match the certificate key")
		}
		if rsa.VerifyPSS(k, h, sum, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			return errors.New("signature does not verify")
		}
		return nil
	}
	return errors.New("unsupported certificate key type")
}

func truncateStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
