package router

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/metrics"
	"github.com/hbenali/pushwatch/internal/notify"
)

type fake struct {
	mu    sync.Mutex
	got   []event.Event
	fails int
}

func (f *fake) Send(_ context.Context, e event.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fails > 0 {
		f.fails--
		return errors.New("boom")
	}
	f.got = append(f.got, e)
	return nil
}

func setup(t *testing.T, f *fake) *Router {
	t.Helper()
	cfg := &config.Config{Subscriptions: []config.Subscription{
		{Name: "mine", Images: []string{"hbenali/*", "ghcr.io/hbenali/*"}, Tags: []string{"v*", "latest"}, Notify: []string{"n"}},
		{Name: "all", Images: []string{"ghcr.io/hbenali/app"}, Notify: []string{"n"}},
	}}
	r, err := New(cfg, map[string]notify.Notifier{"n": f}, metrics.New(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r.backoff = []time.Duration{time.Millisecond, time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.Run(ctx, 2)
	return r
}

func ev(reg, repo, tag, dig string) event.Event {
	return event.Event{Source: "t", Registry: reg, Repository: repo, Tag: tag, Digest: dig, PushedAt: time.Now()}
}

func wait(t *testing.T, f *fake, n int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		f.mu.Lock()
		l := len(f.got)
		f.mu.Unlock()
		if l >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected %d deliveries", n)
}

func TestMatchAndSingleDeliveryPerNotifier(t *testing.T) {
	f := &fake{}
	r := setup(t, f)
	// matches both subscriptions but the notifier must be called once
	if names := r.Submit(ev("ghcr.io", "hbenali/app", "v1", "sha256:1")); len(names) != 2 {
		t.Fatalf("names %v", names)
	}
	wait(t, f, 1)
	if names := r.Submit(ev("ghcr.io", "hbenali/other", "dev", "sha256:2")); len(names) != 0 {
		t.Fatalf("tag dev must not match: %v", names)
	}
	if names := r.Submit(ev("docker.io", "other/x", "v1", "sha256:3")); len(names) != 0 {
		t.Fatalf("other namespace must not match: %v", names)
	}
	time.Sleep(50 * time.Millisecond)
	if len(f.got) != 1 {
		t.Fatalf("got %d", len(f.got))
	}
}

func TestDedupe(t *testing.T) {
	f := &fake{}
	r := setup(t, f)
	e := ev("docker.io", "hbenali/x", "latest", "sha256:9")
	r.Submit(e)
	if len(r.Submit(e)) != 0 {
		t.Fatal("duplicate must be dropped")
	}
	wait(t, f, 1)
}

func TestRetryThenSuccess(t *testing.T) {
	f := &fake{fails: 2}
	r := setup(t, f)
	r.Submit(ev("docker.io", "hbenali/x", "latest", "sha256:7"))
	wait(t, f, 1)
	h := r.History()
	if len(h) != 1 {
		t.Fatal("history")
	}
	time.Sleep(20 * time.Millisecond)
	h = r.History()
	if len(h[0].Deliveries) != 1 || !h[0].Deliveries[0].OK {
		t.Fatalf("%+v", h[0].Deliveries)
	}
}

func TestOneLine(t *testing.T) {
	if got := oneLine("a\nb\r\nc"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("%q", got)
	}
}

func TestEnricherRunsBeforeDelivery(t *testing.T) {
	f := &fake{}
	r := setup(t, f)
	r.SetEnricher(func(_ context.Context, e event.Event) (event.Event, error) {
		e.Details = &event.Details{Signed: true}
		return e, nil
	})
	r.Submit(ev("docker.io", "hbenali/x", "latest", "sha256:e1"))
	wait(t, f, 1)
	if f.got[0].Details == nil || !f.got[0].Details.Signed {
		t.Fatalf("delivered without details: %+v", f.got[0])
	}
}

func TestEnricherFailureStillDelivers(t *testing.T) {
	f := &fake{}
	r := setup(t, f)
	r.SetEnricher(func(_ context.Context, e event.Event) (event.Event, error) { return e, errors.New("registry down") })
	r.Submit(ev("docker.io", "hbenali/x", "latest", "sha256:e2"))
	wait(t, f, 1)
	if f.got[0].Details != nil {
		t.Fatal("no details expected")
	}
}
