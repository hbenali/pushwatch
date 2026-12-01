// Package metrics is a tiny Prometheus text-format counter registry.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// Registry holds labelled counters.
type Registry struct {
	mu       sync.Mutex
	help     map[string]string
	counters map[string]map[string]float64 // name -> rendered labels -> value
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{help: map[string]string{}, counters: map[string]map[string]float64{}}
}

// Describe sets the HELP text of a counter and makes it appear at 0.
func (r *Registry) Describe(name, help string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.help[name] = help
	if r.counters[name] == nil {
		r.counters[name] = map[string]float64{}
	}
}

// Inc adds 1 to the counter for the given label pairs (key, value, ...).
func (r *Registry) Inc(name string, labels ...string) {
	var b strings.Builder
	for i := 0; i+1 < len(labels); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		_, _ = fmt.Fprintf(&b, "%s=%q", labels[i], labels[i+1])
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counters[name] == nil {
		r.counters[name] = map[string]float64{}
	}
	r.counters[name][b.String()]++
}

// WriteText renders the registry in Prometheus exposition format.
func (r *Registry) WriteText(w io.Writer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := make([]string, 0, len(r.counters))
	for n := range r.counters {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if h := r.help[n]; h != "" {
			_, _ = fmt.Fprintf(w, "# HELP %s %s\n", n, h)
		}
		_, _ = fmt.Fprintf(w, "# TYPE %s counter\n", n)
		series := r.counters[n]
		if len(series) == 0 {
			_, _ = fmt.Fprintf(w, "%s 0\n", n)
			continue
		}
		keys := make([]string, 0, len(series))
		for k := range series {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == "" {
				_, _ = fmt.Fprintf(w, "%s %g\n", n, series[k])
			} else {
				_, _ = fmt.Fprintf(w, "%s{%s} %g\n", n, k, series[k])
			}
		}
	}
}
