package registry

import "testing"

func TestSameSiteAndNextLink(t *testing.T) {
	if !sameSite("auth.docker.io", "registry-1.docker.io") || sameSite("evil.example.net", "ghcr.io") || sameSite("evil", "ghcr.io") {
		t.Fatal("sameSite")
	}
	if nextLink(`</v2/a/tags/list?n=1&last=x>; rel="next"`) == "" || nextLink(`<https://evil.example/v2/x>; rel="next"`) != "" {
		t.Fatal("nextLink must only follow relative /v2/ links")
	}
}
