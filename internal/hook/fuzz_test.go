package hook

import (
	"net/http"
	"testing"
)

// FuzzParse feeds arbitrary bodies to every webhook parser: they run on
// untrusted input and must never panic.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`{"events":[{"action":"push","target":{"mediaType":"application/vnd.oci.image.manifest.v1+json","repository":"a/b","tag":"v1"}}]}`,
		`{"push_data":{"tag":"latest"},"repository":{"repo_name":"nginx"}}`,
		`{"type":"PUSH_ARTIFACT","event_data":{"resources":[{"tag":"1","resource_url":"h/lib/i:1"}]}}`,
		`{"action":"published","registry_package":{"name":"x","package_type":"container"}}`,
		`{}`, `[]`, `null`, ``,
	} {
		f.Add([]byte(s))
	}
	formats := []string{"distribution", "dockerhub", "harbor", "github"}
	f.Fuzz(func(_ *testing.T, body []byte) {
		h := http.Header{"X-Github-Event": {"registry_package"}}
		for _, format := range formats {
			_, _ = Parse(format, h, body, "registry.example.com")
		}
	})
}
