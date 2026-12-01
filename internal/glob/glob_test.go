package glob

import "testing"

func TestMatch(t *testing.T) {
	m, err := Compile([]string{"v*", "latest", "a?c", "x.y"})
	if err != nil {
		t.Fatal(err)
	}
	for s, want := range map[string]bool{"v1": true, "latest": true, "abc": true, "x.y": true, "xzy": false, "dev": false} {
		if m.Match(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
	if all, _ := Compile(nil); !all.Match("anything") {
		t.Error("empty list must match everything")
	}
	if _, err := Compile([]string{""}); err == nil {
		t.Error("empty pattern must be rejected")
	}
}

// FuzzCompile: patterns come from the config file; matching is RE2 so it must
// stay linear and never panic.
func FuzzCompile(f *testing.F) {
	for _, s := range []string{"*", "a?b", "(((", "[", "\\", "a*b*c*d*e"} {
		f.Add(s, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab")
	}
	f.Fuzz(func(_ *testing.T, pat, s string) {
		if m, err := Compile([]string{pat}); err == nil {
			_ = m.Match(s)
		}
	})
}
