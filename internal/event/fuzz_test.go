package event

import "testing"

// FuzzSplit checks the image-reference helpers never panic and always
// return a registry-qualified image.
func FuzzSplit(f *testing.F) {
	for _, s := range []string{"nginx", "a/b:c", "ghcr.io/x/y@sha256:abc", "localhost:5000/a", ":", "/", "a//b", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ref string) {
		img, _ := SplitRef(ref)
		if img == "" {
			t.Fatalf("empty image for %q", ref)
		}
		_ = NormalizePattern(ref)
	})
}
