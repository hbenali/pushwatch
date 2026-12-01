// Package router matches events against subscriptions and delivers them to
// notifiers through a bounded worker pool with retries.
package router

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/glob"
	"github.com/hbenali/pushwatch/internal/metrics"
	"github.com/hbenali/pushwatch/internal/notify"
)

const (
	dedupeTTL   = 15 * time.Minute
	historySize = 100
	queueSize   = 1024
	maxSeen     = 10000
)

type sub struct {
	name   string
	images *glob.Matcher
	tags   *glob.Matcher
	notify []string
}

// Delivery is the outcome of one notifier attempt sequence.
type Delivery struct {
	Notifier string    `json:"notifier"`
	OK       bool      `json:"ok"`
	Error    string    `json:"error,omitempty"`
	At       time.Time `json:"at"`
}

// Record is an event with its deliveries, kept in the recent history.
type Record struct {
	Event         event.Event `json:"event"`
	Subscriptions []string    `json:"subscriptions"`
	Deliveries    []Delivery  `json:"deliveries"`
}

type job struct {
	rec      *Record
	event    event.Event
	notifier string
}

// Router is safe for concurrent use.
type Router struct {
	subs      []sub
	notifiers map[string]notify.Notifier
	queue     chan job
	log       *slog.Logger
	m         *metrics.Registry
	backoff   []time.Duration
	enrich    func(context.Context, event.Event) (event.Event, error)
	enrichSem chan struct{}

	mu      sync.Mutex
	seen    map[string]time.Time
	history []*Record
}

// New builds a router from the configuration and prepared notifiers.
func New(cfg *config.Config, notifiers map[string]notify.Notifier, m *metrics.Registry, log *slog.Logger) (*Router, error) {
	r := &Router{
		notifiers: notifiers, queue: make(chan job, queueSize), log: log, m: m,
		backoff: []time.Duration{time.Second, 5 * time.Second, 30 * time.Second},
		seen:    map[string]time.Time{},
	}
	for _, s := range cfg.Subscriptions {
		pats := make([]string, len(s.Images))
		for i, p := range s.Images {
			pats[i] = event.NormalizePattern(p)
		}
		im, err := glob.Compile(pats)
		if err != nil {
			return nil, err
		}
		tm, err := glob.Compile(s.Tags)
		if err != nil {
			return nil, err
		}
		r.subs = append(r.subs, sub{name: s.Name, images: im, tags: tm, notify: s.Notify})
	}
	m.Describe("pushwatch_events_total", "Push events received, by source and outcome.")
	m.Describe("pushwatch_notifications_total", "Notification deliveries, by notifier and result.")
	return r, nil
}

// SetEnricher makes the router inspect each matched event before delivery
// (per-platform digests, verification badges). Inspection is bounded: it runs
// off the request path, at most 16 at a time, 20 s each; an event that cannot
// be inspected is delivered without details.
func (r *Router) SetEnricher(f func(context.Context, event.Event) (event.Event, error)) {
	r.enrich = f
	r.enrichSem = make(chan struct{}, 16)
}

// Submit routes one event and returns the names of the matching
// subscriptions. Duplicates (same image, tag and digest within 15 minutes,
// e.g. a webhook retry or webhook plus poller) are dropped.
func (r *Router) Submit(e event.Event) []string {
	e = e.Sanitized()
	if !e.Valid() {
		r.m.Inc("pushwatch_events_total", "source", e.Source, "outcome", "invalid")
		r.log.Warn("dropping event with a malformed name", "source", e.Source, "registry", oneLine(trunc(e.Registry)), "repository", oneLine(trunc(e.Repository)))
		return nil
	}
	if k := e.Key(); k != "" {
		r.mu.Lock()
		now := time.Now()
		for key, t := range r.seen {
			if now.Sub(t) > dedupeTTL {
				delete(r.seen, key)
			}
		}
		_, dup := r.seen[k]
		if len(r.seen) < maxSeen { // bounded: a flood of unique digests must not grow memory
			r.seen[k] = now
		}
		r.mu.Unlock()
		if dup {
			r.m.Inc("pushwatch_events_total", "source", e.Source, "outcome", "duplicate")
			return nil
		}
	}
	var names []string
	targets := map[string]bool{}
	for _, s := range r.subs {
		if s.images.Match(e.Image()) && s.tags.Match(e.Tag) {
			names = append(names, s.name)
			for _, n := range s.notify {
				targets[n] = true
			}
		}
	}
	if len(names) == 0 {
		r.m.Inc("pushwatch_events_total", "source", e.Source, "outcome", "unmatched")
		return nil
	}
	r.m.Inc("pushwatch_events_total", "source", e.Source, "outcome", "matched")
	rec := &Record{Event: e, Subscriptions: names}
	r.mu.Lock()
	r.history = append(r.history, rec)
	if len(r.history) > historySize {
		r.history = r.history[len(r.history)-historySize:]
	}
	r.mu.Unlock()

	ns := make([]string, 0, len(targets))
	for n := range targets {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	if r.enrich != nil {
		select {
		case r.enrichSem <- struct{}{}:
			go func() {
				defer func() { <-r.enrichSem }()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				if e2, err := r.enrich(ctx, e); err != nil {
					r.log.Warn("inspection failed, delivering without details", "ref", oneLine(e.Ref()), "error", oneLine(err.Error()))
				} else {
					e = e2.Sanitized() // platform data comes from a registry anyone may push to
					r.mu.Lock()
					rec.Event = e
					r.mu.Unlock()
				}
				r.enqueue(rec, e, ns)
			}()
			return names
		default:
			r.log.Warn("too many inspections in flight, delivering without details", "ref", oneLine(e.Ref()))
		}
	}
	r.enqueue(rec, e, ns)
	return names
}

func (r *Router) enqueue(rec *Record, e event.Event, ns []string) {
	for _, n := range ns {
		select {
		case r.queue <- job{rec: rec, event: e, notifier: n}:
		default:
			r.finish(rec, n, errQueueFull)
		}
	}
}

func trunc(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// oneLine removes line breaks so registry-controlled text cannot forge log lines.
func oneLine(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}

type constErr string

func (e constErr) Error() string { return string(e) }

const errQueueFull = constErr("delivery queue full, notification dropped")

// Run starts workers and blocks until ctx is cancelled.
func (r *Router) Run(ctx context.Context, workers int) {
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case j := <-r.queue:
					r.deliver(ctx, j)
				}
			}
		}()
	}
	wg.Wait()
}

func (r *Router) deliver(ctx context.Context, j job) {
	n := r.notifiers[j.notifier]
	var err error
	for attempt := 0; ; attempt++ {
		sctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		err = n.Send(sctx, j.event)
		cancel()
		if err == nil || attempt >= len(r.backoff) {
			break
		}
		r.log.Warn("notification failed, retrying", "notifier", j.notifier, "ref", oneLine(j.event.Ref()), "error", oneLine(err.Error()), "in", r.backoff[attempt])
		select {
		case <-ctx.Done():
			r.finish(j.rec, j.notifier, ctx.Err())
			return
		case <-time.After(r.backoff[attempt]):
		}
	}
	r.finish(j.rec, j.notifier, err)
}

func (r *Router) finish(rec *Record, notifier string, err error) {
	d := Delivery{Notifier: notifier, OK: err == nil, At: time.Now().UTC()}
	res := "ok"
	if err != nil {
		d.Error = err.Error()
		res = "error"
		r.log.Error("notification failed", "notifier", notifier, "ref", oneLine(rec.Event.Ref()), "error", oneLine(err.Error()))
	} else {
		r.log.Info("notified", "notifier", notifier, "ref", oneLine(rec.Event.Ref()))
	}
	r.m.Inc("pushwatch_notifications_total", "notifier", notifier, "result", res)
	r.mu.Lock()
	rec.Deliveries = append(rec.Deliveries, d)
	r.mu.Unlock()
}

// History returns a copy of the recent records, newest first.
func (r *Router) History() []Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Record, 0, len(r.history))
	for i := len(r.history) - 1; i >= 0; i-- {
		rec := *r.history[i]
		rec.Deliveries = append([]Delivery(nil), rec.Deliveries...)
		out = append(out, rec)
	}
	return out
}
