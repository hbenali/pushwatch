// Package server exposes the webhook endpoints, health and metrics.
package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/hook"
	"github.com/hbenali/pushwatch/internal/metrics"
	"github.com/hbenali/pushwatch/internal/router"
)

const (
	maxBody   = 1 << 20
	maxEvents = 200 // per request; a registry sends a handful
)

// New returns the HTTP server for cfg.
func New(cfg *config.Config, r *router.Router, m *metrics.Registry, log *slog.Logger) *http.Server {
	hooks := map[string]config.Webhook{}
	for _, w := range cfg.Webhooks {
		hooks[w.Name] = w
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("POST /hook/{name}", func(w http.ResponseWriter, req *http.Request) {
		wh, known := hooks[req.PathValue("name")]
		// Token hooks are checked before the body is read, so an
		// unauthenticated client cannot make us buffer a megabyte. GitHub
		// hooks sign the body, so they can only be checked after.
		if !known || (wh.Format != "github" && !equal(bearer(req), wh.Token)) {
			m.Inc("pushwatch_webhook_rejected_total")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
		if err != nil {
			http.Error(w, "body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		// Unknown hook and bad credentials look the same.
		if !known || !authorized(wh, req, body) {
			m.Inc("pushwatch_webhook_rejected_total")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		events, err := hook.Parse(wh.Format, req.Header, body, wh.Registry)
		if err != nil {
			log.Warn("bad webhook payload", "hook", wh.Name, "error", err)
			http.Error(w, "bad payload", http.StatusBadRequest)
			return
		}
		if len(events) > maxEvents {
			log.Warn("webhook carries too many events, ignoring the rest", "hook", wh.Name, "events", len(events), "max", maxEvents)
			events = events[:maxEvents]
		}
		matched := 0
		for _, e := range events {
			if len(r.Submit(e)) > 0 {
				matched++
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]int{"events": len(events), "matched": matched})
	})
	mux.HandleFunc("GET /metrics", guard(cfg.APIToken, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.WriteText(w)
	}))
	if cfg.APIToken != "" {
		mux.HandleFunc("GET /api/events", guard(cfg.APIToken, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(r.History())
		}))
	}
	return &http.Server{
		Addr: cfg.Listen, Handler: mux,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
	}
}

func bearer(req *http.Request) string {
	if h := req.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return h[len("Bearer "):]
	}
	return req.URL.Query().Get("token") // Docker Hub cannot set headers
}

// equal compares secrets in constant time regardless of length.
func equal(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func authorized(wh config.Webhook, req *http.Request, body []byte) bool {
	if wh.Format == "github" {
		sig, ok := strings.CutPrefix(req.Header.Get("X-Hub-Signature-256"), "sha256=")
		if !ok {
			return false
		}
		got, err := hex.DecodeString(sig)
		if err != nil {
			return false
		}
		m := hmac.New(sha256.New, []byte(wh.Token))
		m.Write(body)
		return hmac.Equal(got, m.Sum(nil))
	}
	return equal(bearer(req), wh.Token)
}

// guard requires the API token when one is configured.
func guard(token string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if token != "" && !equal(bearer(req), token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h(w, req)
	}
}
