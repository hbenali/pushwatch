// Package poll watches registries that cannot send webhooks by asking the
// registry v2 HTTP API (the same calls as curl against /v2/<repo>/tags/list
// and HEAD /v2/<repo>/manifests/<tag>) and reporting digest changes.
package poll

import (
	"context"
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

// errNotFound means the repository does not exist (yet).
var errNotFound = errors.New("repository not found")

var challengeRe = regexp.MustCompile(`(\w+)="([^"]*)"`)

type client struct {
	http     *http.Client
	scheme   string
	host     string // host used for requests
	username string
	password string
	tokens   map[string]string // scope -> bearer token (one poll cycle)
}

func newClient(registry, user, pass string, insecure bool) *client {
	host := registry
	if registry == event.DockerHub {
		host = "registry-1.docker.io"
	}
	scheme := "https"
	if insecure {
		scheme = "http"
	}
	return &client{
		http:   &http.Client{Timeout: 30 * time.Second},
		scheme: scheme, host: host, username: user, password: pass,
		tokens: map[string]string{},
	}
}

// do performs a GET/HEAD against the registry, answering one auth challenge.
func (c *client) do(ctx context.Context, method, path, repo string) (*http.Response, error) {
	scope := "repository:" + repo + ":pull"
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, c.scheme+"://"+c.host+path, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", manifestAccept)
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

func (c *client) fetchToken(ctx context.Context, challenge, scope string) (string, error) {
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
	if c.username != "" && sameSite(realm.Hostname(), hostOnly(c.host)) {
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

// sameSite: same host, or the same registrable-looking parent (last two
// labels), e.g. registry-1.docker.io and auth.docker.io.
func sameSite(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == b {
		return true
	}
	last2 := func(h string) string {
		l := strings.Split(h, ".")
		if len(l) < 2 {
			return h
		}
		return strings.Join(l[len(l)-2:], ".")
	}
	return strings.Contains(a, ".") && last2(a) == last2(b)
}

// tags lists a repository's tags (follows pagination, capped).
func (c *client) tags(ctx context.Context, repo string) ([]string, error) {
	var all []string
	path := "/v2/" + repo + "/tags/list?n=1000"
	for page := 0; page < 20 && path != ""; page++ {
		resp, err := c.do(ctx, http.MethodGet, path, repo)
		if err != nil {
			return nil, err
		}
		var body struct {
			Tags []string `json:"tags"`
		}
		err = func() error {
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode == http.StatusNotFound {
				return errNotFound
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("list tags: HTTP %d", resp.StatusCode)
			}
			return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&body)
		}()
		if err != nil {
			return nil, err
		}
		all = append(all, body.Tags...)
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

// digest returns the manifest digest a tag points at (HEAD request).
func (c *client) digest(ctx context.Context, repo, tag string) (string, error) {
	resp, err := c.do(ctx, http.MethodHead, "/v2/"+repo+"/manifests/"+url.PathEscape(tag), repo)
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
