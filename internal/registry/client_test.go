package registry

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCredentialsMayGoAndNextLink(t *testing.T) {
	for _, c := range []struct {
		realm, registry string
		want            bool
	}{
		{"ghcr.io", "ghcr.io", true},
		{"auth.example.com", "example.com", true}, // a subdomain of the registry
		{"auth.docker.io", "registry-1.docker.io", true},
		{"gitlab.com", "registry.gitlab.com", true},
		{"evil.example.net", "ghcr.io", false},
		{"evil.co.uk", "good.co.uk", false}, // siblings under a public suffix are not the same site
		{"evil.github.io", "good.github.io", false},
		{"a.azurecr.io", "b.azurecr.io", false},
		{"ghcr.io.evil.net", "ghcr.io", false},
		{"notghcr.io", "ghcr.io", false},
	} {
		if got := credentialsMayGo(c.realm, c.registry); got != c.want {
			t.Errorf("credentialsMayGo(%q, %q) = %v, want %v", c.realm, c.registry, got, c.want)
		}
	}
	if nextLink(`</v2/a/tags/list?n=1&last=x>; rel="next"`) == "" || nextLink(`<https://evil.example/v2/x>; rel="next"`) != "" {
		t.Fatal("nextLink must only follow relative /v2/ links")
	}
}

// Regression: the repository name comes from webhook payloads and registries.
// A hostile one must not add token scopes, traverse paths or smuggle a query
// into requests made with the operator's registry credentials.
func TestMalformedRepositoryNeverReachesTheNetwork(t *testing.T) {
	var requests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	c := New(strings.TrimPrefix(srv.URL, "http://"), "u", "p", true)
	for _, name := range []string{
		"a:pull,repository:victim/private",
		"x/../../admin",
		"a?x=1",
		"a#frag",
		"a b",
		"Upper/Case",
		"a//b",
		"/leading",
		"",
		strings.Repeat("a", 300),
	} {
		if _, err := c.GetManifest(context.Background(), name, "v1"); err == nil || !strings.Contains(err.Error(), "malformed repository") {
			t.Errorf("%q must be refused, got %v", name, err)
		}
		if _, err := c.Tags(context.Background(), name); err == nil {
			t.Errorf("%q must be refused for Tags", name)
		}
	}
	if requests != 0 {
		t.Fatalf("a malformed name produced %d requests", requests)
	}
	for _, ok := range []string{"library/nginx", "hbenali/frontail", "a/b-c/d_e/f.g", "ghcr-owner/app__x"} {
		if !ValidRepository(ok) {
			t.Errorf("%q is a valid repository name", ok)
		}
	}
}

func TestRedirectFromHTTPSToHTTPIsRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/leak", http.StatusFound)
	}))
	defer tlsSrv.Close()
	c := New(strings.TrimPrefix(tlsSrv.URL, "https://"), "", "", false)
	c.http.Transport = tlsSrv.Client().Transport
	if _, err := c.GetManifest(context.Background(), "team/app", "v1"); err == nil || !strings.Contains(err.Error(), "https to http") {
		t.Fatalf("a downgrade redirect must be refused: %v", err)
	}
}

// Regression: a registry answering with a huge or endless tag list must not
// make us buffer it all.
func TestTagListIsBounded(t *testing.T) {
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pages++
		var b strings.Builder
		b.WriteString(`{"tags":[`)
		for i := 0; i < 5000; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"t` + strings.Repeat("x", 5) + `"`)
		}
		b.WriteString(`]}`)
		w.Header().Set("Link", `</v2/team/app/tags/list?n=1000&last=z>; rel="next"`) // endless pagination
		_, _ = w.Write([]byte(b.String()))
	}))
	defer srv.Close()
	c := New(strings.TrimPrefix(srv.URL, "http://"), "", "", true)
	tags, err := c.Tags(context.Background(), "team/app")
	if err != nil {
		t.Fatal(err)
	}
	if len(tags) > maxTags || pages > maxTagPages {
		t.Fatalf("unbounded: %d tags, %d pages", len(tags), pages)
	}
}

// Regression: the digest of a manifest is computed from the bytes served. A
// registry that sends the Docker-Content-Digest of a signed image together with
// other content must be refused, or a signature check on that digest would
// vouch for content nobody signed.
func TestManifestDigestIsComputedNotTrusted(t *testing.T) {
	body := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`
	sum := sha256.Sum256([]byte(body))
	genuine := fmt.Sprintf("sha256:%x", sum)
	lie := "sha256:" + strings.Repeat("1", 64)

	serve := func(header string) *Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if header != "" {
				w.Header().Set("Docker-Content-Digest", header)
			}
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return New(strings.TrimPrefix(srv.URL, "http://"), "", "", true)
	}
	ctx := context.Background()

	m, err := serve(genuine).GetManifest(ctx, "team/app", "v1")
	if err != nil || m.Digest != genuine {
		t.Fatalf("honest registry: %v %+v", err, m)
	}
	if m, err = serve("").GetManifest(ctx, "team/app", "v1"); err != nil || m.Digest != genuine {
		t.Fatalf("no header: the digest must still be computed: %v %+v", err, m)
	}
	if _, err = serve(lie).GetManifest(ctx, "team/app", "v1"); err == nil || !strings.Contains(err.Error(), "registry reports") {
		t.Fatalf("a lying Docker-Content-Digest must be refused: %v", err)
	}
	if _, err = serve("").GetManifest(ctx, "team/app", lie); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Fatalf("content that does not hash to the requested digest must be refused: %v", err)
	}
	if m, err = serve("").GetManifest(ctx, "team/app", genuine); err != nil || m.Digest != genuine {
		t.Fatalf("matching digest reference: %v", err)
	}
}

func TestGetBlobRejectsMalformedDigests(t *testing.T) {
	c := New("127.0.0.1:1", "", "", true)
	for _, d := range []string{"sha256:" + strings.Repeat("g", 64), "sha256:../../x", "sha256:" + strings.Repeat("a", 63), "md5:abc", ""} {
		if _, err := c.GetBlob(context.Background(), "team/app", d, 10); err == nil || !strings.Contains(err.Error(), "only sha256") {
			t.Errorf("%q must be refused before any request: %v", d, err)
		}
	}
}
