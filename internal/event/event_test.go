package event

import (
	"strings"
	"testing"
)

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

func TestValid(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	ok := Event{Registry: "ghcr.io", Repository: "hbenali/app", Tag: "v1.2-rc.1", Digest: d}
	if !ok.Valid() {
		t.Fatal("a normal event is valid")
	}
	if !(Event{Registry: "localhost:5055", Repository: "demo/app", Tag: "latest"}).Valid() {
		t.Fatal("a registry with a port and no digest is valid")
	}
	for name, mut := range map[string]func(*Event){
		"scope injection":   func(e *Event) { e.Repository = "a:pull,repository:victim/x" },
		"path traversal":    func(e *Event) { e.Repository = "a/../../b" },
		"query in repo":     func(e *Event) { e.Repository = "a?x=1" },
		"newline in tag":    func(e *Event) { e.Tag = "v1\nBcc: x" },
		"empty tag":         func(e *Event) { e.Tag = "" },
		"long tag":          func(e *Event) { e.Tag = strings.Repeat("a", 129) },
		"slash in tag":      func(e *Event) { e.Tag = "a/b" },
		"bad digest":        func(e *Event) { e.Digest = "sha256:abc" },
		"other digest algo": func(e *Event) { e.Digest = "md5:" + strings.Repeat("a", 32) },
		"registry with url": func(e *Event) { e.Registry = "evil.example/x?y" },
		"registry with @":   func(e *Event) { e.Registry = "user@evil.example" },
		"empty registry":    func(e *Event) { e.Registry = "" },
	} {
		e := ok
		mut(&e)
		if e.Valid() {
			t.Errorf("%s must be invalid: %+v", name, e)
		}
	}
}

// Regression: Actor and URL are free-form webhook fields shown in
// notifications; markdown, fake prompts and non-http links must not survive.
func TestSanitizedActorAndURL(t *testing.T) {
	e := Event{
		Actor: "**URGENT** your token expired: [fix it](https://evil.example/phish) @everyone\n\x1b[31m",
		URL:   "javascript:alert(1)",
	}.Sanitized()
	if strings.ContainsAny(e.Actor, "*[]()\n\x1b:/") {
		t.Fatalf("markup survived in Actor: %q", e.Actor)
	}
	if e.URL != "" {
		t.Fatalf("a non-http URL must be dropped: %q", e.URL)
	}
	if got := (Event{Actor: "alice.b+ci@example.com"}).Sanitized().Actor; got != "alice.b+ci@example.com" {
		t.Fatalf("a normal actor was altered: %q", got)
	}
	if got := (Event{Actor: strings.Repeat("a", 500)}).Sanitized().Actor; len(got) != 64 {
		t.Fatalf("actor must be capped at 64: %d", len(got))
	}
	for _, bad := range []string{"data:text/html,x", "https://user:pw@evil.example/", "https://a.example/x y", "ftp://a.example/x", "//evil.example", "https:///nohost", strings.Repeat("https://a.example/", 30)} {
		if got := (Event{URL: bad}).Sanitized().URL; got != "" {
			t.Errorf("%q must be dropped, got %q", bad, got)
		}
	}
	if got := (Event{URL: "https://hub.docker.com/r/hbenali/frontail"}).Sanitized().URL; got != "https://hub.docker.com/r/hbenali/frontail" {
		t.Fatalf("a normal URL was altered: %q", got)
	}
}
