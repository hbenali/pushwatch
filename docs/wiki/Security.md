# Security

Run it behind a TLS reverse proxy and expose only `/hook/`. Use long random webhook tokens (at least 16 characters are enforced) and keep secrets in environment variables or `${file:...}` references. Set `api_token` to enable and protect `/api/events` and `/metrics`. The image is distroless, runs as uid 65532 and works with a read-only root filesystem (mount a volume for `state_file`). Poller credentials are only sent to the registry's own token service. Report vulnerabilities privately: see [`SECURITY.md`](https://github.com/hbenali/pushwatch/blob/HEAD/SECURITY.md).
