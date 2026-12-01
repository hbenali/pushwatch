# pushwatch

Subscribe to container registry image pushes and get notified by email, Slack, Discord or webhook

## Commands

```sh
go vet ./... && go test -race -cover ./...   # unit + HTTP/SMTP/registry fakes
go build -o pushwatch ./cmd/pushwatch
./pushwatch check -config config.example.yaml   # needs the ${VAR}s set
./pushwatch test -config config.yaml            # real delivery to every notifier
```

Run the tests, linter and type/vet checks before committing; CI runs them on every push.

## Layout

- `cmd/pushwatch/main.go`: subcommands (serve, check, test, healthcheck, version) and wiring only.
- `internal/config`: YAML load (`${VAR}` / `${file:}` expansion on the node tree, `KnownFields`), all validation.
- `internal/event`: the `Event` type and image-name canonicalisation (`docker.io/library/...`); patterns are normalised the same way.
- `internal/hook`: pure parsers `Parse(format, headers, body)` for distribution, dockerhub, harbor, github.
- `internal/server`: `POST /hook/{name}` (auth, 1 MiB cap), `/healthz`, `/metrics`, `/api/events`.
- `internal/router`: subscription matching, de-dupe (15 min), worker pool, retries, history ring.
- `internal/notify`: `Notifier` implementations (slack, discord, webhook, email).
- `dev/`: local test stack (registry:2 + pushwatch + Mailpit + a delivery sink, host networking, Linux only) and `dev/smoke.sh`, the end-to-end check that also runs in CI. It found the OCI-index bug that unit tests missed: **after changing webhook parsing, inspection or verification, run `dev/smoke.sh`**. Dev scripts must never touch `~/.config/notation` (they use `dev/keys/xdg`).
- `internal/sigverify`: cosign key signatures (classic `.sig`), Notation JWS, and `bundles.go` (sigstore bundles: key-signed and keyless, on **sigstore-go**). Keep it fail-closed.
- `internal/registry`: read-only registry v2 client (token challenge, tags, manifests, referrers); shared by `poll` and `enrich`.
- `internal/enrich`: inspects a pushed image (`event.Details`: platform digests, official/signature/attestation badges). Allowlist-only: **never contact a registry host that came from a webhook payload without checking `Allowed`** (SSRF); `TestEnrichNeverContactsUnlistedRegistry` guards it.
- `internal/poll`: registry v2 client (token auth) and the baselining poller; `internal/state`: JSON digest store.

## Conventions and gotchas

- **Webhook auth is mandatory** (no token = config error). Compare via `sha256` + `ConstantTimeCompare`; unknown hook and bad token both return 401. `server_test.go` guards it.
- **Poller credentials**: `sameSite` compares *hostnames* (strip the port); comparing `host:port` silently dropped credentials for registries on custom ports (found by the fake-registry test).
- **Poller baseline is per repository**, not per tag: a 404 repo counts as an empty baseline, so the first tag pushed later is announced; existing tags at startup are not.
- **Distribution events**: only `push` of a *manifest or image index with a tag* (`isManifestType`: OCI index and Docker manifest list count, i.e. every multi-arch push); blobs and by-digest child manifests are skipped on purpose.
- **Never log or return webhook URLs** (they embed secrets): `notify.post` redacts them from errors.
- **Email header injection**: subject goes through `oneLine` + Q-encoding; addresses are re-serialised via `net/mail`.
- Registry:2 `notifications` env vars do not work for the endpoint list; use a config file when testing end to end.
- **"signature found (unverified)" is presence, not verification.** Only `internal/sigverify` may set `Verified`; it must stay fail-closed (anything it cannot verify is "not verified"). Keyless/bundle verification delegates the crypto to sigstore-go (certificate chain, SCT, Rekor inclusion): do not hand-roll it. **sigstore-go does not anchor regexps** (substring match), so `Identity.certIdentity` anchors them with `^(?:...)$`; `TestKeylessRealGitHubProvenance` fails without that. Identities need both issuer and subject, and match-everything regexps are rejected. A cosign 3 `sign` bundle is a DSSE statement with predicate `https://sigstore.dev/cosign/sign/v1` (a signature); any other predicate (SLSA, SBOM) is an attestation, reported separately, and a bundle's kind comes from its content, never its media type. Fixtures: `testdata/keyless-github-provenance.sigstore.json` (real GitHub attestation, verified offline with the `sigstore-trusted-root.json` snapshot; certs live 10 minutes, so verification relies on the Rekor timestamp), `cosign3-key-sign.sigstore.json`. Cost: sigstore-go took the release binary from 9 MiB to ~20 MiB and ~375 modules; v1.3.0 needs Go 1.26, v1.4+ needs 1.27 (the project is on 1.27). Both are interop-tested with the real tools: cosign 2.5 (keyed `.sig` artifacts) and notation 1.3.2 (PS256 JWS, tag-schema fallback on registry:2; the signature and signer cert are kept in `internal/sigverify/testdata/`, checked at a fixed time because the test cert lives 24 h). Not implemented: keyless cosign, sigstore-bundle-only signatures, COSE, Notation trust policies/revocation.
- A cosign signature belongs to a *digest*, not a tag: two tags of the same image share it. Verification also checks that the signed payload names the digest being verified (replay guard, tested).
- Signatures are found via the OCI referrers API first (cosign v3 sigstore bundles, e.g. hbenali/frontail on Docker Hub), then the legacy `sha256-<hex>.sig` tag.
- Image is distroless: no curl or shell, hence the `healthcheck` subcommand. Tags are fetched with the Go HTTP client, not skopeo or curl, to keep it that way.

- **Security tests fail without the fix.** Every auth/injection/resource-limit fix ships with a regression test that was seen failing first.
- **Verify behaviour end to end, not just in unit tests.** Several real bugs here (an auth bypass, inverted flag defaults, an error message split across chunks) passed the unit tests; they surfaced only when running the real binary/server and a browser.
- **Library upgrades change semantics silently.** After a major bump, run the real program and compare behaviour, not just the test suite.
- **Don't trust a helper's name.** E.g. a "signed cookie" parser returns unsigned values unchanged; read what a function does for the *invalid* case.
- Keep dependencies minimal; prefer a small in-repo helper over a new package.

## Security checks and GitHub config

- Explicit CodeQL (`.github/workflows/codeql.yml` + `.github/codeql/codeql-config.yml`: the project language plus the Actions workflows, `security-extended`). GitHub's *default setup* for code scanning must be switched off, because advanced and default setup can't coexist.
- Trivy (`.github/workflows/trivy.yml`, `.trivyignore.yaml`): exceptions need a written reason.
- OpenSSF Scorecard (`.github/workflows/scorecard.yml`). Process findings that don't apply to a solo-maintained repo (code review, fuzzing, best-practices badge) are dismissed with a comment, not left open.
- Every third-party GitHub Action is pinned to a **commit SHA** (version in a comment) and the repo enforces it (`sha_pinning_required`); Dependabot keeps them current. Workflow tokens are read-only by default; give a job write access only if it needs it, with a comment saying why.
- `SECURITY.md` policy; GitHub private vulnerability reporting enabled; issue and PR templates in `.github/`.
- **Always check open Dependabot and code-scanning alerts before and after releases:**

  ```sh
  gh api repos/hbenali/pushwatch/dependabot/alerts -q '[.[]|select(.state=="open")]|length'
  gh api 'repos/hbenali/pushwatch/code-scanning/alerts?state=open' -q length
  ```

## Releasing

See `RELEASING.md`. Summary: signed tag (`git tag -s`); the tag workflow builds everything and creates a **draft** release (releases are immutable once published, so assets can't be added later); then publish it with notes: `gh release edit X.Y --title X.Y --notes-file notes.md --draft=false`.

Lessons: don't remove `contents: write` from a workflow job that pushes commits (a "least privilege" cleanup broke a release step); a workflow change that only runs on tags can't be tested without releasing, so keep such changes small and re-check them on the next release.

## Docs

`docs/wiki/` is the source of truth for the GitHub wiki (published by `.github/workflows/wiki.yml` on every change; edits made in the wiki UI are overwritten). GitHub only creates the wiki repository when its first page is created once in the web UI.
