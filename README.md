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

## Multi-arch digests and verification badges

For every matching push, pushwatch inspects the image on its registry (the manifest, the OCI referrers API and cosign's tag convention) and adds this to the notification:

```
New push: ghcr.io/hbenali/pushwatch:0.1.0
Digest: sha256:4d8c5a87...
Verification: attestations found, multi-arch
  linux/amd64  sha256:adbc0920...
  linux/arm64  sha256:d5252939...
```

| Badge | Meaning |
| --- | --- |
| `Docker Official Image` | the image lives under `docker.io/library/` |
| `signature found (unverified)` | a signature artifact (cosign tag or sigstore bundle, Notation referrer) exists for the pushed digest, but no trusted key or certificate is configured to check it |
| `signature VERIFIED (cosign key release)` | the signature verified cryptographically against a key or certificate **you** configured (see below) |
| `signature NOT verified` | a signature exists but none of your trusted keys/certificates validates it (wrong key, tampered, or made for another digest) |
| `unsigned` | you configured trusted keys/certificates and the image has no signature at all |
| `attestation VERIFIED (SLSA provenance v1, <signer>)` | an in-toto attestation (GitHub build provenance, SBOM, ...) whose signature verified against your keys or keyless identity |
| `attestations found` | provenance/SBOM attestations are attached (buildx attestation manifests, in-toto/SPDX/CycloneDX referrers, or a `.att` tag) |
| `multi-arch` | the tag is an index with more than one platform; each platform digest is listed |

Docker Hub's *Verified Publisher* and *Sponsored OSS* badges are not exposed by a stable API and are not shown.

### Cryptographic verification (cosign, keyless Sigstore, Notation)

`signature found (unverified)` only says an artifact exists. To have pushwatch check signatures and attestations, tell it what you trust:

```yaml
verify:
  cosign:
    keys:                                  # cosign.pub files; any one may match
      - {name: release, key: "${file:/keys/cosign.pub}"}
    keyless:                               # Sigstore: who may have signed, not which key
      identities:
        - name: ci
          issuer: https://token.actions.githubusercontent.com
          subject_regexp: 'https://github\.com/me/app/\.github/workflows/release\.yml@refs/tags/.+'
      # trusted_root_file: /sigstore/trusted_root.json   # default: the public-good instance via TUF
      # cache_dir: /data/tuf                              # writable; default: next to state_file
  notation:
    trusted_certs: ["${file:/certs/ca.pem}"]   # CA or self-signed signer certificate(s), PEM
```

Notifications then say `signature VERIFIED (cosign key release)`, `signature VERIFIED (cosign keyless <workflow>)`, `attestation VERIFIED (SLSA provenance v1, <workflow>)`, `signature NOT verified` or `unsigned`. By hand, from the command line (exit status 0 only when something verified):

```sh
pushwatch verify -key cosign.pub ghcr.io/me/app:1.2.3
pushwatch verify -certificate-oidc-issuer https://token.actions.githubusercontent.com \
  -certificate-identity-regexp 'https://github\.com/me/app/\.github/workflows/.+@refs/tags/.+' ghcr.io/me/app:1.2.3
pushwatch verify -cert ca.pem   registry.example.com/team/app@sha256:...
```

Pushwatch's own images can be checked this way: GitHub attaches build provenance to every release image, bound to the release workflow.

```sh
pushwatch verify -certificate-oidc-issuer https://token.actions.githubusercontent.com \
  -certificate-identity-regexp 'https://github\.com/hbenali/pushwatch/\.github/workflows/push\.yml@refs/tags/.+' \
  ghcr.io/hbenali/pushwatch:0.3.0
```

What is checked:

| | Supported | Not supported |
| --- | --- | --- |
| **cosign, key pair** | the classic `sha256-<digest>.sig` artifact (cosign 1/2: ECDSA, RSA, Ed25519 public keys) **and** sigstore bundles (what cosign 3 writes by default: a DSSE statement with the `https://sigstore.dev/cosign/sign/v1` predicate). The signed digest must be the pushed image's, so a signature cannot be replayed onto another image. Tested against the real `cosign` 2.5 and 3.0 | |
| **cosign / Sigstore, keyless** | sigstore bundles signed with a Fulcio certificate: the certificate chain, the signed certificate timestamp, transparency-log inclusion and the signer's identity (OIDC issuer and certificate subject, both required; regexps must match the **whole** identity and `.*`-style patterns are refused) are checked with [sigstore-go](https://github.com/sigstore/sigstore-go) against the Sigstore trusted root. Covers `cosign sign` bundles and **attestations** (GitHub build provenance, SLSA, SBOMs), reported separately. Tested against GitHub's real build attestations | the legacy keyless `.sig` format (certificate in layer annotations), private Sigstore instances' timestamp authorities beyond what the trusted root lists, certificate extensions other than issuer and subject |
| **Notation** | JWS signatures (ES256/384/512, PS256/384/512) found through the OCI referrers API or the tag fallback; the certificate chain must lead to one of your `trusted_certs` and the payload must name the digest. Tested against the real `notation` 1.3.2 | COSE envelopes, trust-policy scopes and identities, revocation (CRL/OCSP), timestamp countersignatures |

A signature that pushwatch cannot verify is reported as not verified, never as verified. Keyless verification needs the Sigstore trusted root: by default it is fetched through TUF (network access to `tuf-repo-cdn.sigstore.dev`, cached in `cache_dir`, refreshed every 12 hours); offline, pass a `trusted_root_file`.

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

Commands: `serve` (default), `check` (validate config), `test [NOTIFIER...]`, `inspect IMAGE[:TAG]`, `verify IMAGE[:TAG]`, `healthcheck`, `version`.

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
dev/smoke.sh        # end-to-end check against a local registry, Mailpit and a delivery sink (see dev/README.md)
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [RELEASING.md](RELEASING.md). MIT licensed.
