package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const base = `
notifiers:
  s: {type: slack, url: "${SLACK}"}
webhooks:
  - {name: reg, format: distribution, token: "0123456789abcdef"}
subscriptions:
  - {name: a, images: ["ghcr.io/x/*"], notify: [s]}
`

func TestParseExpandsEnvAndFiles(t *testing.T) {
	t.Setenv("SLACK", "https://hooks.example.com/x")
	c, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	if c.Notifiers["s"].URL != "https://hooks.example.com/x" || c.Listen != ":8080" {
		t.Fatalf("%+v", c)
	}
	f := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(f, []byte("0123456789abcdefXYZ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Parse([]byte(strings.Replace(base, `"0123456789abcdef"`, `"${file:`+f+`}"`, 1)))
	if err != nil || c.Webhooks[0].Token != "0123456789abcdefXYZ" {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestParseRejects(t *testing.T) {
	t.Setenv("SLACK", "https://hooks.example.com/x")
	for name, mut := range map[string]func(string) string{
		"unset var":        func(s string) string { return strings.Replace(s, "${SLACK}", "${NOPE_UNSET}", 1) },
		"short token":      func(s string) string { return strings.Replace(s, "0123456789abcdef", "short", 1) },
		"unknown notifier": func(s string) string { return strings.Replace(s, "notify: [s]", "notify: [zz]", 1) },
		"unknown key":      func(s string) string { return s + "bogus: 1\n" },
		"bad format":       func(s string) string { return strings.Replace(s, "distribution", "nope", 1) },
		"bad url":          func(s string) string { return strings.Replace(s, "${SLACK}", "javascript:x", 1) },
	} {
		if _, err := Parse([]byte(mut(base))); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestVerifyConfig(t *testing.T) {
	t.Setenv("SLACK", "https://hooks.example.com/x")
	c, err := Parse([]byte(base + "verify:\n  enabled: false\n  registries:\n    - {host: reg.example.com, username: u, password: p}\n"))
	if err != nil || c.Verify.Active() || len(c.Verify.Registries) != 1 {
		t.Fatalf("%v %+v", err, c.Verify)
	}
	if c, _ = Parse([]byte(base)); !c.Verify.Active() {
		t.Fatal("verify defaults to on")
	}
	for _, bad := range []string{
		"verify:\n  registries: [{host: ''}]\n",
		"verify:\n  registries: [{host: a, username: u}]\n",
	} {
		if _, err := Parse([]byte(base + bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestVerifyTrustConfigIsValidated(t *testing.T) {
	t.Setenv("SLACK", "https://hooks.example.com/x")
	for _, bad := range []string{
		"verify:\n  cosign: {keys: [{name: k, key: 'not a key'}]}\n",
		"verify:\n  cosign: {keys: [{name: '', key: x}]}\n",
		"verify:\n  notation: {trusted_certs: ['not a cert']}\n",
	} {
		if _, err := Parse([]byte(base + bad)); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestKeylessIdentityConfig(t *testing.T) {
	t.Setenv("SLACK", "https://hooks.example.com/x")
	good := "verify:\n  cosign:\n    keyless:\n      identities:\n        - {name: ci, issuer: 'https://token.actions.githubusercontent.com', subject_regexp: 'https://github\\.com/me/app/.+'}\n"
	c, err := Parse([]byte(base + good))
	if err != nil || len(c.Verify.Cosign.Keyless.Identities) != 1 {
		t.Fatalf("%v", err)
	}
	for name, bad := range map[string]string{
		"no subject":        "verify:\n  cosign:\n    keyless:\n      identities: [{issuer: 'https://i'}]\n",
		"no issuer":         "verify:\n  cosign:\n    keyless:\n      identities: [{subject: 's'}]\n",
		"match-everything":  "verify:\n  cosign:\n    keyless:\n      identities: [{issuer: 'https://i', subject_regexp: '.*'}]\n",
		"both subject form": "verify:\n  cosign:\n    keyless:\n      identities: [{issuer: 'https://i', subject: 's', subject_regexp: 'x'}]\n",
		"bad regexp":        "verify:\n  cosign:\n    keyless:\n      identities: [{issuer: 'https://i', subject_regexp: '('}]\n",
	} {
		if _, err := Parse([]byte(base + bad)); err == nil {
			t.Errorf("%s must be rejected", name)
		}
	}
}

func TestAPITokenMustBeStrong(t *testing.T) {
	t.Setenv("SLACK", "https://hooks.example.com/x")
	if _, err := Parse([]byte("api_token: short\n" + base)); err == nil {
		t.Fatal("a short api_token must be rejected")
	}
	if _, err := Parse([]byte("api_token: 0123456789abcdef\n" + base)); err != nil {
		t.Fatal(err)
	}
}
