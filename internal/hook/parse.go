// Package hook turns inbound registry webhook payloads into events.
package hook

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hbenali/pushwatch/internal/event"
)

// Parse converts a webhook body of the given format into push events.
// defaultRegistry is used when the payload does not name the registry.
func Parse(format string, h http.Header, body []byte, defaultRegistry string) ([]event.Event, error) {
	switch format {
	case "distribution":
		return parseDistribution(body, defaultRegistry)
	case "dockerhub":
		return parseDockerHub(body)
	case "harbor":
		return parseHarbor(body, defaultRegistry)
	case "github":
		return parseGitHub(h, body)
	}
	return nil, fmt.Errorf("unknown format %q", format)
}

// Distribution (registry:2, Zot, GitLab, ...) notification envelope.
func parseDistribution(body []byte, defReg string) ([]event.Event, error) {
	var env struct {
		Events []struct {
			Timestamp time.Time `json:"timestamp"`
			Action    string    `json:"action"`
			Target    struct {
				MediaType  string `json:"mediaType"`
				Digest     string `json:"digest"`
				Repository string `json:"repository"`
				URL        string `json:"url"`
				Tag        string `json:"tag"`
			} `json:"target"`
			Request struct {
				Host string `json:"host"`
			} `json:"request"`
			Actor struct {
				Name string `json:"name"`
			} `json:"actor"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("distribution payload: %w", err)
	}
	var out []event.Event
	for _, e := range env.Events {
		// Blob pushes and tagless (by-digest) manifest pushes are not "new tag" news.
		if e.Action != "push" || !isManifestType(e.Target.MediaType) || e.Target.Tag == "" || e.Target.Repository == "" {
			continue
		}
		host := e.Request.Host
		if host == "" {
			host = defReg
		}
		reg := event.Registry(host)
		out = append(out, event.Event{
			Source: "distribution", Registry: reg,
			Repository: event.Repository(reg, e.Target.Repository),
			Tag:        e.Target.Tag, Digest: e.Target.Digest,
			Actor: e.Actor.Name, PushedAt: orNow(e.Timestamp), URL: e.Target.URL,
		})
	}
	return out, nil
}

// isManifestType accepts image manifests and multi-platform indexes (Docker
// manifest lists and OCI image indexes, i.e. every multi-arch push) but not
// blobs such as layers and configs.
func isManifestType(mt string) bool {
	return strings.Contains(mt, "manifest") || strings.Contains(mt, "image.index")
}

// Docker Hub repository webhook.
func parseDockerHub(body []byte) ([]event.Event, error) {
	var p struct {
		PushData struct {
			PushedAt int64  `json:"pushed_at"`
			Pusher   string `json:"pusher"`
			Tag      string `json:"tag"`
		} `json:"push_data"`
		Repository struct {
			RepoName string `json:"repo_name"`
			RepoURL  string `json:"repo_url"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("dockerhub payload: %w", err)
	}
	if p.Repository.RepoName == "" || p.PushData.Tag == "" {
		return nil, fmt.Errorf("dockerhub payload: missing repo_name or tag")
	}
	var at time.Time
	if p.PushData.PushedAt > 0 {
		at = time.Unix(p.PushData.PushedAt, 0).UTC()
	}
	return []event.Event{{
		Source: "dockerhub", Registry: event.DockerHub,
		Repository: event.Repository(event.DockerHub, p.Repository.RepoName),
		Tag:        p.PushData.Tag, Actor: p.PushData.Pusher,
		PushedAt: orNow(at), URL: p.Repository.RepoURL,
	}}, nil
}

// Harbor webhook (PUSH_ARTIFACT).
func parseHarbor(body []byte, defReg string) ([]event.Event, error) {
	var p struct {
		Type     string `json:"type"`
		OccurAt  int64  `json:"occur_at"`
		Operator string `json:"operator"`
		Data     struct {
			Resources []struct {
				Digest string `json:"digest"`
				Tag    string `json:"tag"`
				URL    string `json:"resource_url"`
			} `json:"resources"`
			Repository struct {
				Full string `json:"repo_full_name"`
			} `json:"repository"`
		} `json:"event_data"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("harbor payload: %w", err)
	}
	if p.Type != "PUSH_ARTIFACT" {
		return nil, nil
	}
	var at time.Time
	if p.OccurAt > 0 {
		at = time.Unix(p.OccurAt, 0).UTC()
	}
	var out []event.Event
	for _, r := range p.Data.Resources {
		if r.Tag == "" {
			continue
		}
		reg := event.Registry(defReg)
		repo := p.Data.Repository.Full
		if r.URL != "" { // "harbor.example.com/library/img:tag"
			img, _ := event.SplitRef(r.URL)
			reg, repo = splitImage(img)
		}
		if repo == "" {
			continue
		}
		out = append(out, event.Event{
			Source: "harbor", Registry: reg, Repository: repo, Tag: r.Tag,
			Digest: r.Digest, Actor: p.Operator, PushedAt: orNow(at),
		})
	}
	return out, nil
}

func splitImage(img string) (reg, repo string) {
	reg, repo, _ = strings.Cut(img, "/")
	return reg, repo
}

// GitHub "registry_package" / "package" webhook for ghcr.io containers.
func parseGitHub(h http.Header, body []byte) ([]event.Event, error) {
	kind := h.Get("X-GitHub-Event")
	if kind == "ping" {
		return nil, nil
	}
	if kind != "registry_package" && kind != "package" {
		return nil, nil
	}
	var p struct {
		Action          string `json:"action"`
		Package         *pkg   `json:"package"`
		RegistryPackage *pkg   `json:"registry_package"`
		Sender          struct {
			Login string `json:"login"`
		} `json:"sender"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("github payload: %w", err)
	}
	pk := p.Package
	if pk == nil {
		pk = p.RegistryPackage
	}
	if pk == nil || (p.Action != "published" && p.Action != "updated") || !strings.EqualFold(pk.Type, "container") {
		return nil, nil
	}
	tag := pk.Version.Container.Tag.Name
	if tag == "" || pk.Name == "" {
		return nil, nil
	}
	repo := strings.ToLower(pk.Name)
	if pk.Namespace != "" {
		repo = strings.ToLower(pk.Namespace) + "/" + repo
	}
	return []event.Event{{
		Source: "github", Registry: "ghcr.io", Repository: repo, Tag: tag,
		Digest: pk.Version.Container.Tag.Digest, Actor: p.Sender.Login,
		PushedAt: time.Now().UTC(), URL: pk.Version.HTMLURL,
	}}, nil
}

type pkg struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Type      string `json:"package_type"`
	Version   struct {
		HTMLURL   string `json:"html_url"`
		Container struct {
			Tag struct {
				Name   string `json:"name"`
				Digest string `json:"digest"`
			} `json:"tag"`
		} `json:"container_metadata"`
	} `json:"package_version"`
}

func orNow(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}
