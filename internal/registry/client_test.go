package registry

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSameSiteAndNextLink(t *testing.T) {
	if !sameSite("auth.docker.io", "registry-1.docker.io") || sameSite("evil.example.net", "ghcr.io") || sameSite("evil", "ghcr.io") {
		t.Fatal("sameSite")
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
