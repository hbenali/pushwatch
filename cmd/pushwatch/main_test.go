package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionAndUsage(t *testing.T) {
	var out, errb bytes.Buffer
	version, commit = "1.2.3", "abc1234"
	if code := run([]string{"version"}, &out, &errb); code != 0 || out.String() != "pushwatch 1.2.3 (commit abc1234)\n" {
		t.Fatalf("version: %d %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"help"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "pushwatch healthcheck") {
		t.Fatalf("help: %d %q", code, out.String())
	}
}

func TestCheckRejectsBadConfig(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"check", "-config", "/nonexistent.yaml"}, &out, &errb); code != 1 {
		t.Fatalf("code %d", code)
	}
}
