package poll

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/state"
)

// fakeRegistry requires a bearer token obtained with basic credentials.
func fakeRegistry(t *testing.T, digests map[string]string, mu *sync.Mutex) *httptest.Server {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if u, p, ok := r.BasicAuth(); !ok || u != "u" || p != "p" {
				http.Error(w, "no", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "T"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer T" {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token",service="fake"`)
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			_ = json.NewEncoder(w).Encode(map[string]any{"tags": tagList(digests)})
		case strings.Contains(r.URL.Path, "/manifests/"):
			tag := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
			w.Header().Set("Docker-Content-Digest", digests[tag])
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func tagList(d map[string]string) []string {
	var out []string
	for k := range d {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestPollDetectsChangeOnly(t *testing.T) {
	var mu sync.Mutex
	digests := map[string]string{"latest": "sha256:1", "v1": "sha256:a", "dev": "sha256:x"}
	srv := fakeRegistry(t, digests, &mu)
	host := strings.TrimPrefix(srv.URL, "http://")

	st, _ := state.Open("")
	var got []event.Event
	p, err := New(config.Poll{Interval: time.Minute, Targets: []config.Target{
		{Image: host + "/team/app", Tags: []string{"latest", "v*"}, Username: "u", Password: "p", Insecure: true},
	}}, st, func(e event.Event) { got = append(got, e) }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p.Once(ctx)
	if len(got) != 0 {
		t.Fatalf("first run must be silent, got %v", got)
	}
	p.Once(ctx)
	if len(got) != 0 {
		t.Fatalf("unchanged: %v", got)
	}
	mu.Lock()
	digests["v2"] = "sha256:n" // a brand-new tag after the baseline
	digests["latest"] = "sha256:2"
	digests["dev"] = "sha256:y" // not matched by the tag globs
	mu.Unlock()
	p.Once(ctx)
	if len(got) != 2 || got[0].Tag != "latest" || got[0].Digest != "sha256:2" || got[0].Repository != "team/app" || got[1].Tag != "v2" {
		t.Fatalf("%+v", got)
	}
}

func TestPollWrongCredentials(t *testing.T) {
	var mu sync.Mutex
	srv := fakeRegistry(t, map[string]string{}, &mu)
	c := newClient(strings.TrimPrefix(srv.URL, "http://"), "u", "bad", true)
	if _, err := c.tags(context.Background(), "team/app"); err == nil {
		t.Fatal("expected error")
	}
}

func TestSameSiteAndNextLink(t *testing.T) {
	if !sameSite("auth.docker.io", "registry-1.docker.io") || sameSite("evil.example.net", "ghcr.io") || sameSite("evil", "ghcr.io") {
		t.Fatal("sameSite")
	}
	if nextLink(`</v2/a/tags/list?n=1&last=x>; rel="next"`) == "" || nextLink(`<https://evil.example/v2/x>; rel="next"`) != "" {
		t.Fatal("nextLink must only follow relative /v2/ links")
	}
}
