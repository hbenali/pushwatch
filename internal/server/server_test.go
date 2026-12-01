package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/metrics"
	"github.com/hbenali/pushwatch/internal/notify"
	"github.com/hbenali/pushwatch/internal/router"
)

type sink struct {
	mu sync.Mutex
	n  int
}

func (s *sink) Send(context.Context, event.Event) error {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
	return nil
}

const tok = "0123456789abcdef-token"

func newTS(t *testing.T) (*httptest.Server, *sink) {
	cfg := &config.Config{
		APIToken: "api-token-0123456789",
		Webhooks: []config.Webhook{
			{Name: "reg", Format: "distribution", Token: tok},
			{Name: "gh", Format: "github", Token: tok},
		},
		Subscriptions: []config.Subscription{{Name: "s", Notify: []string{"n"}}},
	}
	s := &sink{}
	m := metrics.New()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r, err := router.New(cfg, map[string]notify.Notifier{"n": s}, m, log)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.Run(ctx, 1)
	ts := httptest.NewServer(New(cfg, r, m, log).Handler)
	t.Cleanup(ts.Close)
	return ts, s
}

const dist = `{"events":[{"action":"push","target":{"mediaType":"application/vnd.docker.distribution.manifest.v2+json","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repository":"a/b","tag":"v1"},"request":{"host":"r.example.com"}}]}`

func post(t *testing.T, url, auth, body string, hdr map[string]string) int {
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// Regression: webhooks must never accept missing/wrong credentials.
func TestWebhookAuth(t *testing.T) {
	ts, s := newTS(t)
	for name, c := range map[string]struct {
		url, auth string
		want      int
	}{
		"no token":       {"/hook/reg", "", 401},
		"wrong token":    {"/hook/reg", "Bearer nope", 401},
		"unknown hook":   {"/hook/zzz", "Bearer " + tok, 401},
		"bearer":         {"/hook/reg", "Bearer " + tok, 202},
		"query token":    {"/hook/reg?token=" + tok, "", 202},
		"empty == empty": {"/hook/reg?token=", "", 401},
	} {
		if got := post(t, ts.URL+c.url, c.auth, dist, nil); got != c.want {
			t.Errorf("%s: %d want %d", name, got, c.want)
		}
	}
	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n != 1 { // second accepted push is a duplicate
		t.Fatalf("notifications: %d", s.n)
	}
}

func TestGitHubSignature(t *testing.T) {
	ts, _ := newTS(t)
	body := `{"action":"published"}`
	m := hmac.New(sha256.New, []byte(tok))
	m.Write([]byte(body))
	sig := "sha256=" + hex.EncodeToString(m.Sum(nil))
	h := map[string]string{"X-GitHub-Event": "ping", "X-Hub-Signature-256": sig}
	if got := post(t, ts.URL+"/hook/gh", "", body, h); got != 202 {
		t.Fatalf("valid signature: %d", got)
	}
	h["X-Hub-Signature-256"] = "sha256=" + strings.Repeat("0", 64)
	if got := post(t, ts.URL+"/hook/gh", "", body, h); got != 401 {
		t.Fatalf("bad signature: %d", got)
	}
	// a bearer token must not work for a github hook
	if got := post(t, ts.URL+"/hook/gh", "Bearer "+tok, body, nil); got != 401 {
		t.Fatalf("bearer on github hook: %d", got)
	}
}

func TestBodyLimitAndAPIGuard(t *testing.T) {
	ts, _ := newTS(t)
	big := strings.Repeat("x", maxBody+10)
	if got := post(t, ts.URL+"/hook/reg", "Bearer "+tok, big, nil); got != 413 {
		t.Fatalf("big body: %d", got)
	}
	for path, want := range map[string]int{"/api/events": 401, "/metrics": 401, "/healthz": 200} {
		resp, _ := http.Get(ts.URL + path)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d want %d", path, resp.StatusCode, want)
		}
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/events", nil)
	req.Header.Set("Authorization", "Bearer api-token-0123456789")
	resp, _ := http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("api with token: %d", resp.StatusCode)
	}
}

// Regression: an unauthenticated client must be refused before its body is
// read: an oversized body with a wrong token is a 401, not a 413 (which would
// mean we had already buffered it).
func TestUnauthenticatedBodyIsNotReadFirst(t *testing.T) {
	ts, _ := newTS(t)
	big := strings.Repeat("x", maxBody+10)
	if got := post(t, ts.URL+"/hook/reg", "Bearer wrong", big, nil); got != 401 {
		t.Fatalf("got %d, want 401 before reading the body", got)
	}
	if got := post(t, ts.URL+"/hook/nope", "", big, nil); got != 401 {
		t.Fatalf("unknown hook: got %d, want 401", got)
	}
}

// Regression: one request must not push an unbounded number of events.
func TestEventsPerRequestAreCapped(t *testing.T) {
	ts, _ := newTS(t)
	var evs []string
	for i := 0; i < maxEvents+300; i++ {
		evs = append(evs, fmt.Sprintf(`{"action":"push","target":{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:%064x","repository":"a/b","tag":"t%d"},"request":{"host":"r.example.com"}}`, i, i))
	}
	req, _ := http.NewRequest("POST", ts.URL+"/hook/reg", strings.NewReader(`{"events":[`+strings.Join(evs, ",")+`]}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]int
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 202 || out["events"] != maxEvents {
		t.Fatalf("status %d, body %v: want exactly %d events processed", resp.StatusCode, out, maxEvents)
	}
}
