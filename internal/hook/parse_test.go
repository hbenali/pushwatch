package hook

import (
	"net/http"
	"testing"
)

func TestDistribution(t *testing.T) {
	body := `{"events":[
	 {"action":"push","target":{"mediaType":"application/vnd.docker.distribution.manifest.v2+json","digest":"sha256:a","repository":"team/app","tag":"v1"},"request":{"host":"Reg.Example.com"},"actor":{"name":"bob"}},
	 {"action":"push","target":{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":"sha256:b","repository":"team/app"}},
	 {"action":"pull","target":{"mediaType":"application/vnd.docker.distribution.manifest.v2+json","repository":"team/app","tag":"v1"}},
	 {"action":"push","target":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:c","repository":"team/app"}}]}`
	ev, err := Parse("distribution", nil, []byte(body), "")
	if err != nil || len(ev) != 1 {
		t.Fatalf("%v %v", err, ev)
	}
	if ev[0].Ref() != "reg.example.com/team/app:v1" || ev[0].Actor != "bob" || ev[0].Digest != "sha256:a" {
		t.Fatalf("%+v", ev[0])
	}
}

func TestDockerHub(t *testing.T) {
	ev, err := Parse("dockerhub", nil, []byte(`{"push_data":{"pushed_at":1700000000,"pusher":"me","tag":"latest"},"repository":{"repo_name":"nginx"}}`), "")
	if err != nil || len(ev) != 1 || ev[0].Ref() != "docker.io/library/nginx:latest" {
		t.Fatalf("%v %v", err, ev)
	}
	if _, err := Parse("dockerhub", nil, []byte(`{}`), ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestHarbor(t *testing.T) {
	body := `{"type":"PUSH_ARTIFACT","operator":"ann","event_data":{"resources":[{"digest":"sha256:d","tag":"1.0","resource_url":"harbor.example.com/lib/img:1.0"}],"repository":{"repo_full_name":"lib/img"}}}`
	ev, err := Parse("harbor", nil, []byte(body), "")
	if err != nil || len(ev) != 1 || ev[0].Ref() != "harbor.example.com/lib/img:1.0" {
		t.Fatalf("%v %v", err, ev)
	}
	ev, _ = Parse("harbor", nil, []byte(`{"type":"PULL_ARTIFACT"}`), "")
	if len(ev) != 0 {
		t.Fatal("pull must be ignored")
	}
}

func TestGitHub(t *testing.T) {
	h := http.Header{"X-Github-Event": {"registry_package"}}
	body := `{"action":"published","registry_package":{"name":"Frontail","namespace":"HBenali","package_type":"CONTAINER","package_version":{"container_metadata":{"tag":{"name":"2.0","digest":"sha256:e"}}}},"sender":{"login":"hbenali"}}`
	ev, err := Parse("github", h, []byte(body), "")
	if err != nil || len(ev) != 1 || ev[0].Ref() != "ghcr.io/hbenali/frontail:2.0" {
		t.Fatalf("%v %v", err, ev)
	}
	ev, _ = Parse("github", http.Header{"X-Github-Event": {"ping"}}, []byte(`{}`), "")
	if len(ev) != 0 {
		t.Fatal("ping must be ignored")
	}
}

// Regression: multi-arch pushes arrive with an OCI image index or a Docker
// manifest list media type; they were dropped because only "manifest" matched.
func TestDistributionAcceptsIndexesNotBlobs(t *testing.T) {
	for mt, want := range map[string]bool{
		"application/vnd.oci.image.index.v1+json":                   true,
		"application/vnd.docker.distribution.manifest.list.v2+json": true,
		"application/vnd.oci.image.manifest.v1+json":                true,
		"application/vnd.oci.image.layer.v1.tar+gzip":               false,
		"application/vnd.oci.image.config.v1+json":                  false,
		"application/vnd.docker.container.image.v1+json":            false,
	} {
		body := `{"events":[{"action":"push","target":{"mediaType":"` + mt + `","digest":"sha256:a","repository":"a/b","tag":"v1"},"request":{"host":"r.example.com"}}]}`
		ev, err := Parse("distribution", nil, []byte(body), "")
		if err != nil || (len(ev) == 1) != want {
			t.Errorf("%s: want accepted=%v, got %d events (%v)", mt, want, len(ev), err)
		}
	}
}
