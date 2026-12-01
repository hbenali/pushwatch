// Package registry is a small read-only client for the registry v2 HTTP API
// (the same calls as curl against /v2/<repo>/tags/list, /manifests/<ref> and
// /referrers/<digest>), including the bearer-token challenge.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/hbenali/pushwatch/internal/event"
)

const manifestAccept = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json"

// A hostile or broken registry must not make us buffer unbounded tag lists.
const (
	maxTagPages     = 20
	maxTagPageBytes = 2 << 20
	maxTags         = 20000
	maxManifest     = 4 << 20
)

// ErrNotFound means the repository does not exist (yet).
var ErrNotFound = errors.New("repository not found")

var challengeRe = regexp.MustCompile(`(\w+)="([^"]*)"`)

// Client talks to one registry. It is not safe for concurrent use.
type Client struct {
	http     *http.Client
	scheme   string
	host     string // host used for requests
	username string
	password string
	tokens   map[string]string // scope -> bearer token (one poll cycle)
}

// New returns a client for a canonical registry host ("docker.io" maps to
// registry-1.docker.io). insecure selects plain HTTP.
func New(registry, user, pass string, insecure bool) *Client {
	host := registry
	if registry == event.DockerHub {
		host = "registry-1.docker.io"
	}
	scheme := "https"
	if insecure {
		scheme = "http"
	}
	return &Client{
		http: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return errors.New("refusing a redirect from https to http")
			}
			return nil
		}},
		scheme: scheme, host: host, username: user, password: pass,
		tokens: map[string]string{},
	}
}

// repoRe is the OCI distribution repository name grammar (lower case path
// components separated by "/").
var repoRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)

// ValidRepository reports whether name is a well-formed repository name. The
// name reaches request paths and the token "scope", and comes from webhook
// payloads and registries, so anything else (":", ",", "?", "#", "..", spaces)
// must never get that far: it could request extra token scopes or reach other
// endpoints of the registry.
func ValidRepository(name string) bool { return len(name) <= 255 && repoRe.MatchString(name) }

// do performs a GET/HEAD against the registry, answering one auth challenge.
func (c *Client) do(ctx context.Context, method, path, repo, accept string) (*http.Response, error) {
	if !ValidRepository(repo) {
		return nil, fmt.Errorf("refusing malformed repository name %q", truncate(repo, 60))
	}
	scope := "repository:" + repo + ":pull"
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, c.scheme+"://"+c.host+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", "pushwatch")
		if t := c.tokens[scope]; t != "" {
			req.Header.Set("Authorization", "Bearer "+t)
		} else if c.username != "" && attempt == 1 {
			req.SetBasicAuth(c.username, c.password)
		}
		resp, err := c.http.Do(req) // #nosec G704 -- registry comes from operator config
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusUnauthorized || attempt == 1 {
			return resp, nil
		}
		chal := resp.Header.Get("Www-Authenticate")
		_ = resp.Body.Close()
		if !strings.HasPrefix(strings.ToLower(chal), "bearer ") {
			continue // Basic: retry with credentials
		}
		tok, err := c.fetchToken(ctx, chal, scope)
		if err != nil {
			return nil, err
		}
		c.tokens[scope] = tok
	}
	return nil, errors.New("unreachable")
}

func (c *Client) fetchToken(ctx context.Context, challenge, scope string) (string, error) {
	p := map[string]string{}
	for _, m := range challengeRe.FindAllStringSubmatch(challenge, -1) {
		p[strings.ToLower(m[1])] = m[2]
	}
	realm, err := url.Parse(p["realm"])
	if err != nil || realm.Host == "" || (realm.Scheme != "https" && c.scheme == "https") {
		return "", fmt.Errorf("unusable token realm %q", p["realm"])
	}
	q := realm.Query()
	if p["service"] != "" {
		q.Set("service", p["service"])
	}
	q.Set("scope", scope)
	realm.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return "", err
	}
	// Never hand credentials to an unrelated host named by the registry.
	if c.username != "" && credentialsMayGo(realm.Hostname(), hostOnly(c.host)) {
		req.SetBasicAuth(c.username, c.password)
	}
	resp, err := c.http.Do(req) // #nosec G704 -- realm comes from the configured registry's challenge
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint: HTTP %d", resp.StatusCode)
	}
	var t struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return "", fmt.Errorf("token endpoint: %w", err)
	}
	if t.Token != "" {
		return t.Token, nil
	}
	return t.AccessToken, nil
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// knownTokenServices are registries whose token service lives on another host.
var knownTokenServices = map[string]string{
	"registry-1.docker.io": "auth.docker.io",
	"registry.gitlab.com":  "gitlab.com",
}

// credentialsMayGo decides whether the registry's Basic credentials may be
// sent to the token realm it named: the registry's own host, a subdomain of
// it, or the one well-known token host of Docker Hub and GitLab. Any other
// realm gets an anonymous request. (A suffix match is not enough: it would
// treat evil.co.uk or any *.github.io as the same site as its siblings.)
func credentialsMayGo(realm, registryHost string) bool {
	realm, registryHost = strings.ToLower(realm), strings.ToLower(registryHost)
	return realm == registryHost || strings.HasSuffix(realm, "."+registryHost) || knownTokenServices[registryHost] == realm
}

// Tags lists a repository's tags (follows pagination, capped).
func (c *Client) Tags(ctx context.Context, repo string) ([]string, error) {
	var all []string
	path := "/v2/" + repo + "/tags/list?n=1000"
	for page := 0; page < maxTagPages && path != "" && len(all) < maxTags; page++ {
		resp, err := c.do(ctx, http.MethodGet, path, repo, "application/json")
		if err != nil {
			return nil, err
		}
		var body struct {
			Tags []string `json:"tags"`
		}
		err = func() error {
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode == http.StatusNotFound {
				return ErrNotFound
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("list tags: HTTP %d", resp.StatusCode)
			}
			return json.NewDecoder(io.LimitReader(resp.Body, maxTagPageBytes)).Decode(&body)
		}()
		if err != nil {
			return nil, err
		}
		all = append(all, body.Tags...)
		if len(all) > maxTags {
			all = all[:maxTags]
		}
		path = nextLink(resp.Header.Get("Link"))
	}
	return all, nil
}

var linkRe = regexp.MustCompile(`<([^>]+)>\s*;\s*rel="next"`)

// nextLink extracts a relative "next" path; absolute URLs are ignored so a
// registry cannot redirect requests (and credentials) elsewhere.
func nextLink(h string) string {
	m := linkRe.FindStringSubmatch(h)
	if m == nil || !strings.HasPrefix(m[1], "/v2/") {
		return ""
	}
	return m[1]
}

// Digest returns the manifest digest a tag points at (HEAD request).
func (c *Client) Digest(ctx context.Context, repo, tag string) (string, error) {
	resp, err := c.do(ctx, http.MethodHead, "/v2/"+repo+"/manifests/"+url.PathEscape(tag), repo, manifestAccept)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("manifest %s: HTTP %d", tag, resp.StatusCode)
	}
	d := resp.Header.Get("Docker-Content-Digest")
	if d == "" {
		return "", fmt.Errorf("manifest %s: no Docker-Content-Digest header", tag)
	}
	return d, nil
}

// Descriptor is one entry of an image index.
type Descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType"`
	Annotations  map[string]string `json:"annotations"`
	Platform     *struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Variant      string `json:"variant"`
	} `json:"platform"`
}

// Manifest is the part of a manifest or index that pushwatch reads.
type Manifest struct {
	MediaType string       `json:"mediaType"`
	Digest    string       `json:"-"` // from the Docker-Content-Digest header
	Manifests []Descriptor `json:"manifests"`
	Layers    []Descriptor `json:"layers"`
}

// IsIndex reports whether the manifest is a multi-platform index.
func (m Manifest) IsIndex() bool {
	return strings.Contains(m.MediaType, "index") || strings.Contains(m.MediaType, "manifest.list") || len(m.Manifests) > 0
}

// GetManifest fetches a manifest or index by tag or digest.
func (c *Client) GetManifest(ctx context.Context, repo, ref string) (*Manifest, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v2/"+repo+"/manifests/"+url.PathEscape(ref), repo, manifestAccept)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("manifest %s: %w", ref, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest %s: HTTP %d", ref, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("manifest %s: %w", ref, err)
	}
	if len(body) > maxManifest {
		return nil, fmt.Errorf("manifest %s: larger than %d bytes", ref, maxManifest)
	}
	// The digest is computed from the bytes served, never taken from the
	// registry's say-so: a hostile registry could otherwise pair the
	// Docker-Content-Digest of a genuinely signed image with different content
	// and have the signature "verified" for a body nobody signed.
	sum := sha256.Sum256(body)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if strings.HasPrefix(ref, "sha256:") && ref != got {
		return nil, fmt.Errorf("manifest %s: the content served hashes to %s", ref, got)
	}
	if h := resp.Header.Get("Docker-Content-Digest"); strings.HasPrefix(h, "sha256:") && h != got {
		return nil, fmt.Errorf("manifest %s: the registry reports digest %s but served content hashing to %s", ref, h, got)
	}
	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, fmt.Errorf("manifest %s: %w", ref, err)
	}
	if m.MediaType == "" {
		m.MediaType = resp.Header.Get("Content-Type")
	}
	m.Digest = got
	return &m, nil
}

// TagExists reports whether a tag exists (HEAD request).
func (c *Client) TagExists(ctx context.Context, repo, tag string) (bool, error) {
	resp, err := c.do(ctx, http.MethodHead, "/v2/"+repo+"/manifests/"+url.PathEscape(tag), repo, manifestAccept)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	}
	return false, fmt.Errorf("tag %s: HTTP %d", tag, resp.StatusCode)
}

// Referrers lists artifacts that refer to a digest (OCI 1.1 referrers API).
// A registry without the API yields (nil, nil).
func (c *Client) Referrers(ctx context.Context, repo, digest string) ([]Descriptor, error) {
	resp, err := c.do(ctx, http.MethodGet, "/v2/"+repo+"/referrers/"+url.PathEscape(digest), repo, "application/vnd.oci.image.index.v1+json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("referrers: HTTP %d", resp.StatusCode)
	}
	var idx struct {
		Manifests []Descriptor `json:"manifests"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&idx); err != nil {
		return nil, fmt.Errorf("referrers: %w", err)
	}
	return idx.Manifests, nil
}

// GetBlob downloads a blob and checks it against its sha256 digest. limit
// bounds the size; larger blobs are an error.
func (c *Client) GetBlob(ctx context.Context, repo, digest string, limit int64) ([]byte, error) {
	want, ok := strings.CutPrefix(digest, "sha256:")
	if _, err := hex.DecodeString(want); !ok || len(want) != 64 || err != nil {
		return nil, fmt.Errorf("blob %q: only sha256 digests are supported", truncate(digest, 80))
	}
	resp, err := c.do(ctx, http.MethodGet, "/v2/"+repo+"/blobs/"+url.PathEscape(digest), repo, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("blob %s: HTTP %d", digest, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("blob %s: larger than %d bytes", digest, limit)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("blob %s: content does not match its digest", digest)
	}
	return b, nil
}

// ReferrersOrFallback lists referrers through the OCI referrers API and, when
// the registry has none, through the tag schema fallback
// (an index tagged "sha256-<hex>").
func (c *Client) ReferrersOrFallback(ctx context.Context, repo, digest string) ([]Descriptor, error) {
	refs, err := c.Referrers(ctx, repo, digest)
	if err != nil || refs != nil {
		return refs, err
	}
	m, err := c.GetManifest(ctx, repo, strings.Replace(digest, ":", "-", 1))
	if err != nil {
		return nil, nil // no fallback index either: nothing refers to this digest
	}
	return m.Manifests, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
