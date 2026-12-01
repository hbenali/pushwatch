<h1 align="center">
  <img src="docs/banner.png" alt="pushwatch: get notified when container images are pushed" width="100%">
</h1>

[![Build, Lint, Test, and Release](https://github.com/hbenali/pushwatch/actions/workflows/push.yml/badge.svg)](https://github.com/hbenali/pushwatch/actions/workflows/push.yml)
[![CodeQL](https://github.com/hbenali/pushwatch/actions/workflows/codeql.yml/badge.svg)](https://github.com/hbenali/pushwatch/actions/workflows/codeql.yml)
[![Trivy](https://github.com/hbenali/pushwatch/actions/workflows/trivy.yml/badge.svg)](https://github.com/hbenali/pushwatch/actions/workflows/trivy.yml)

Subscribe to container registry image pushes and get notified by **email, Slack, Discord or a webhook**.
One static Go binary (about 10 MB), a 20 MB distroless Docker image, one YAML file.

```
registry:2 / Docker Hub / Harbor / GitHub ──webhook──▶ ┐
                                                       ├─▶ pushwatch ─▶ subscriptions ─▶ email · Slack · Discord · webhook
registries without webhooks ◀──poll (v2 API)────────── ┘
```

## Quick start

```sh
cp config.example.yaml config.yaml      # edit: notifiers, webhooks, subscriptions
docker run -d -p 8080:8080 --env-file .env \
  -v "$PWD/config.yaml:/etc/pushwatch/config.yaml:ro" -v pushwatch-data:/data \
  ghcr.io/hbenali/pushwatch:latest

docker run --rm --env-file .env -v "$PWD/config.yaml:/etc/pushwatch/config.yaml:ro" \
  ghcr.io/hbenali/pushwatch test        # send a sample notification to every notifier
```

Or build and run locally: `go build ./cmd/pushwatch && ./pushwatch serve -config config.yaml`.

## How a push reaches you

**Webhooks** (instant): point your registry at `POST https://your-host/hook/<name>` and authenticate with the webhook's token.

| `format` | Registry | Setup |
| --- | --- | --- |
| `distribution` | `registry:2`, Zot, GitLab, anything using Distribution notifications | `notifications.endpoints[].url` plus `headers: {Authorization: ["Bearer <token>"]}`. Blob and by-digest pushes are ignored: only tagged manifest pushes notify |
| `dockerhub` | Docker Hub repository webhooks | URL `https://your-host/hook/<name>?token=<token>` (Docker Hub cannot set headers) |
| `harbor` | Harbor `PUSH_ARTIFACT` | Webhook with auth header `Bearer <token>` |
| `github` | `ghcr.io` via GitHub `registry_package` / `package` events | Repo or org webhook, content type JSON, **secret = the token**; verified with `X-Hub-Signature-256` |

**Polling** (for registries or public images you can't hook): list tags and `HEAD` each matching manifest on the registry v2 API, the same calls as `curl /v2/<repo>/tags/list` and `curl -I /v2/<repo>/manifests/<tag>`. It follows the bearer-token challenge (Docker Hub, GHCR, Quay, ...), optionally with credentials. A repository is baselined on the first cycle (existing tags are not announced after a restart); any tag that appears or changes digest afterwards is.

A push seen twice (webhook retry, webhook plus poller) notifies once (same image, tag and digest within 15 minutes).

## Subscriptions

```yaml
subscriptions:
  - name: my-images
    images: ["hbenali/*", "ghcr.io/hbenali/*"]   # "*" matches anything incl. "/"; bare names mean Docker Hub
    tags: ["latest", "v*"]                       # empty = every tag
    notify: [ops-slack, mail]
```

Image names are normalised: `nginx` is `docker.io/library/nginx`. If several subscriptions match, each notifier still receives the push once.

## Notifiers

| `type` | Delivers to | Notes |
| --- | --- | --- |
| `slack` | Slack incoming webhook (also Mattermost, Rocket.Chat) | text is escaped for mrkdwn |
| `discord` | Discord webhook | `@everyone`/mentions disabled |
| `email` | SMTP | STARTTLS (default), implicit TLS or none; PLAIN auth never over an unencrypted remote connection; header-injection safe |
| `webhook` | any HTTP endpoint | JSON event body, optional `X-Pushwatch-Signature: sha256=<hmac>`, custom headers |

Slack, Discord and email accept a Go `template` (fields: `Ref`, `Image`, `Registry`, `Repository`, `Tag`, `Digest`, `Actor`, `PushedAt`, `Source`, `URL`). Failed deliveries retry three times (1 s, 5 s, 30 s).

Missing a channel (Telegram, ntfy, Teams, ...)? The `webhook` notifier covers most gateways, and a new type is one small file in `internal/notify`.

## Operations

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | liveness (`pushwatch healthcheck` uses it) |
| `GET /metrics` | Prometheus counters (`pushwatch_events_total`, `pushwatch_notifications_total`); needs `api_token` if set |
| `GET /api/events` | last 100 events and delivery results; only exists if `api_token` is set |

Commands: `serve` (default), `check` (validate config), `test [NOTIFIER...]`, `healthcheck`, `version`.

## Security

- Every webhook needs a token of at least 16 characters (constant-time comparison; unknown hook names and wrong tokens look identical). `github` hooks use HMAC signatures instead.
- Put pushwatch behind TLS (reverse proxy): tokens travel in headers or, for Docker Hub, in the query string.
- Secrets belong in env vars or `${file:...}` references, not in the YAML.
- The poller only sends credentials to the registry's own token service (same host or parent domain) and never follows absolute pagination links.
- Webhook bodies are capped at 1 MiB; the image is distroless, non-root, with no shell.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Develop

```sh
go vet ./... && go test -race -cover ./...
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [RELEASING.md](RELEASING.md). MIT licensed.
