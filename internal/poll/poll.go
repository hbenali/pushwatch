// Package poll watches registries that cannot send webhooks by listing tags
// and comparing manifest digests with the last ones seen.
package poll

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/hbenali/pushwatch/internal/config"
	"github.com/hbenali/pushwatch/internal/event"
	"github.com/hbenali/pushwatch/internal/glob"
	"github.com/hbenali/pushwatch/internal/registry"
	"github.com/hbenali/pushwatch/internal/state"
)

const maxTagsPerTarget = 200

// Poller periodically checks every configured target.
type Poller struct {
	targets  []target
	interval time.Duration
	store    *state.Store
	submit   func(event.Event)
	log      *slog.Logger
}

type target struct {
	cfg      config.Target
	registry string
	repo     string
	tags     *glob.Matcher
}

// New prepares a poller; submit receives events for changed tags.
func New(cfg config.Poll, store *state.Store, submit func(event.Event), log *slog.Logger) (*Poller, error) {
	p := &Poller{interval: cfg.Interval, store: store, submit: submit, log: log}
	for _, t := range cfg.Targets {
		tags := t.Tags
		if len(tags) == 0 {
			tags = []string{"latest"}
		}
		m, err := glob.Compile(tags)
		if err != nil {
			return nil, err
		}
		reg, repo := event.SplitImage(t.Image)
		p.targets = append(p.targets, target{cfg: t, registry: reg, repo: repo, tags: m})
	}
	return p, nil
}

// Enabled reports whether there is anything to poll.
func (p *Poller) Enabled() bool { return len(p.targets) > 0 }

// Run polls immediately, then every interval until ctx is cancelled.
func (p *Poller) Run(ctx context.Context) {
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		p.Once(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Once runs one polling cycle.
func (p *Poller) Once(ctx context.Context) {
	for _, t := range p.targets {
		if ctx.Err() != nil {
			return
		}
		p.check(ctx, t)
	}
	if err := p.store.Save(); err != nil {
		p.log.Error("saving state", "error", err)
	}
}

func (p *Poller) check(ctx context.Context, t target) {
	c := registry.New(t.registry, t.cfg.Username, t.cfg.Password, t.cfg.Insecure)
	tags, err := c.Tags(ctx, t.repo)
	// Tags are announced only once the repository has been baselined, so a
	// restart does not announce every existing tag but a tag created later
	// (even in a repository that did not exist at startup) is.
	baseKey := "baseline:" + t.registry + "/" + t.repo
	_, baselined := p.store.Get(baseKey)
	if errors.Is(err, registry.ErrNotFound) {
		p.store.Set(baseKey, "1")
		return
	}
	if err != nil {
		p.log.Warn("poll: listing tags failed", "image", t.registry+"/"+t.repo, "error", err)
		return
	}
	defer p.store.Set(baseKey, "1")
	n := 0
	for _, tag := range tags {
		if !t.tags.Match(tag) {
			continue
		}
		if n++; n > maxTagsPerTarget {
			p.log.Warn("poll: too many matching tags, ignoring the rest", "image", t.registry+"/"+t.repo, "max", maxTagsPerTarget)
			return
		}
		d, err := c.Digest(ctx, t.repo, tag)
		if err != nil {
			p.log.Warn("poll: reading digest failed", "image", t.registry+"/"+t.repo, "tag", tag, "error", err)
			continue
		}
		key := t.registry + "/" + t.repo + ":" + tag
		old, seen := p.store.Get(key)
		if seen && old == d {
			continue
		}
		p.store.Set(key, d)
		if !seen && !baselined {
			continue
		}
		p.submit(event.Event{
			Source: "poll", Registry: t.registry, Repository: t.repo, Tag: tag,
			Digest: d, PushedAt: time.Now().UTC(),
		})
	}
}
