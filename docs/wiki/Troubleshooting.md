# Troubleshooting

- **401 from `/hook/<name>`**: wrong or missing token. Registries send `Authorization: Bearer <token>`; Docker Hub needs `?token=`; GitHub needs the token set as the webhook *secret*.
- **Registry pushes arrive but nothing is sent**: no subscription matches. Image globs are matched against `registry/repo` (Docker Hub = `docker.io/...`); check the tag globs and `GET /api/events` / `pushwatch_events_total{outcome="unmatched"}`.
- **Each push notifies once only**: de-duplication (same image, tag and digest within 15 minutes) is intentional.
- **Poller announced nothing after the first start**: the first cycle only records existing tags; later pushes are announced.
- **`environment variable X is not set`**: every `${X}` in the config must exist when pushwatch starts.
- **Email fails with `unencrypted connection`**: SMTP credentials are refused over plain TCP to a remote host; use `tls: starttls` or `tls`.
- **No "Verification" lines in a notification**: the registry is not on the allowlist (add it under `verify.registries`), `verify.enabled` is false, or the registry was unreachable (see the "inspection failed" log line; the push is still delivered). `pushwatch inspect IMAGE` shows what pushwatch sees.
- **"signature found (unverified)" but I need proof**: configure `verify.cosign.keys` or `verify.notation.trusted_certs`, or run `pushwatch verify -key cosign.pub IMAGE`. Keyless cosign signatures (GitHub Actions identities) cannot be verified by pushwatch yet: use `cosign verify` with `--certificate-identity` / `--certificate-oidc-issuer`.
- **`signature NOT verified`**: a signature exists but not from a key/certificate you trust, or it was made for a different digest. `pushwatch verify` prints the reason.
- **Registry:2 config**: `notifications.endpoints` must be set in the YAML file; the list does not work through environment variables.
