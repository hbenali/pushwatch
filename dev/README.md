# Local test stack

A complete pipeline on your machine, to try pushwatch and to check changes end to end:

```
docker push / dev/release.sh ──▶ registry:2 ──notification──▶ pushwatch ──▶ Mailpit   (email)
                                                                  │      ├─▶ sink      (Slack-style text + JSON webhook)
                                                                  └─ inspects the image on the registry, verifies cosign / notation signatures
```

| Service | Address | Notes |
| --- | --- | --- |
| registry | `localhost:5055` | `registry:2`, sends notifications to pushwatch |
| pushwatch | http://127.0.0.1:8085 | built from this checkout; `api_token` is `dev-api-token-0123456789` |
| Mailpit | http://127.0.0.1:8025 | web UI for the caught emails (SMTP on 1025) |
| sink | http://127.0.0.1:9099/events | every Slack/JSON delivery, as JSON |

It uses host networking, because the registry reports the host it was pushed to (`localhost:5055`) and pushwatch must reach that same address to inspect the image. **Linux only** (Docker Desktop has no host network). Needs Docker with buildx, `curl`, `python3`, and network access (the stack's images come from Docker Hub, the multi-arch test image `gcr.io/distroless/static` from gcr.io).

## Use it

```sh
dev/up.sh                     # create dev signing keys, build pushwatch, start the stack
dev/release.sh v1 cosign      # stage a multi-arch image, sign it with cosign, tag it: notifications arrive
dev/release.sh v2 none        # same, unsigned: the badge says "unsigned"
dev/release.sh v3 cosign3     # cosign 3 sigstore-bundle signature (the cosign 3 default format)
dev/release.sh v4 notation    # needs the `notation` CLI; uses its own config in dev/keys/xdg
dev/verify.sh localhost:5055/demo/app:v1      # pushwatch verify, with the stack's trusted keys
dev/down.sh                   # stop and delete the registry data
```

`release.sh` mimics a release pipeline: it copies the image to `:stage` (not subscribed to), signs that digest, then tags it, so the notification for the tag already shows the signature state. Every run stages a fresh digest (a unique index annotation), because signatures bind to digests and pushwatch de-duplicates identical pushes for 15 minutes.

Watch deliveries: `docker compose -f dev/docker-compose.yml logs -f sink pushwatch`, and the history at `curl -H 'Authorization: Bearer dev-api-token-0123456789' http://127.0.0.1:8085/api/events`.

## Automated check

```sh
dev/smoke.sh           # KEEP=1 dev/smoke.sh leaves the stack running afterwards
```

Starts the stack, releases a cosign-signed (classic and cosign 3 bundle), an unsigned and (if `notation` is installed) a notation-signed image, then asserts that the email, the Slack text and the JSON webhook arrived with the platform digests and the right badges (`VERIFIED`, `unsigned`). It runs in CI on every push. It found a real bug in its first run: multi-arch pushes (OCI image indexes) were dropped by the Distribution webhook parser.

## Files

- `docker-compose.yml`, `registry.yml`, `config.yaml`: the stack. The tokens in them are for localhost only: never reuse them.
- `init.sh`: creates `dev/keys/` (git-ignored): a cosign key pair and a placeholder notation certificate.
- `notation-setup.sh`: creates a notation test key and certificate **inside `dev/keys/xdg`** (your `~/.config/notation` is never touched) and makes pushwatch trust it.
- `sink.py`: the delivery sink (`GET /events`, `DELETE /events`).
