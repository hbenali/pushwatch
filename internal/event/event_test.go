package event

import "testing"

func TestSplitAndNormalize(t *testing.T) {
	cases := []struct{ in, image, tag string }{
		{"nginx", "docker.io/library/nginx", ""},
		{"nginx:1.27", "docker.io/library/nginx", "1.27"},
		{"hbenali/frontail:2.0", "docker.io/hbenali/frontail", "2.0"},
		{"ghcr.io/Foo/bar:v1", "ghcr.io/Foo/bar", "v1"},
		{"localhost:5000/app:dev", "localhost:5000/app", "dev"},
		{"registry.example.com/a/b@sha256:abc", "registry.example.com/a/b", ""},
	}
	for _, c := range cases {
		img, tag := SplitRef(c.in)
		if img != c.image || tag != c.tag {
			t.Errorf("SplitRef(%q) = %q,%q want %q,%q", c.in, img, tag, c.image, c.tag)
		}
	}
	for in, want := range map[string]string{
		"hbenali/*": "docker.io/hbenali/*", "ghcr.io/x/*": "ghcr.io/x/*",
		"nginx": "docker.io/library/nginx", "*": "docker.io/*", "index.docker.io/a/b": "docker.io/a/b",
	} {
		if got := NormalizePattern(in); got != want {
			t.Errorf("NormalizePattern(%q) = %q want %q", in, got, want)
		}
	}
}
