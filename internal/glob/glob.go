// Package glob matches strings against simple wildcard patterns: "*" matches
// any run of characters (including "/") and "?" matches one. It compiles to
// RE2, so matching is linear time.
package glob

import (
	"fmt"
	"regexp"
	"strings"
)

// Matcher matches a string against a set of patterns.
type Matcher struct {
	res []*regexp.Regexp
}

// Compile builds a Matcher. An empty pattern list matches everything.
func Compile(patterns []string) (*Matcher, error) {
	m := &Matcher{}
	for _, p := range patterns {
		if p == "" {
			return nil, fmt.Errorf("empty pattern")
		}
		var b strings.Builder
		b.WriteString("^")
		for _, r := range p {
			switch r {
			case '*':
				b.WriteString(".*")
			case '?':
				b.WriteString(".")
			default:
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		b.WriteString("$")
		re, err := regexp.Compile(b.String())
		if err != nil {
			return nil, fmt.Errorf("pattern %q: %w", p, err)
		}
		m.res = append(m.res, re)
	}
	return m, nil
}

// Match reports whether s matches any pattern (or there are no patterns).
func (m *Matcher) Match(s string) bool {
	if len(m.res) == 0 {
		return true
	}
	for _, re := range m.res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
