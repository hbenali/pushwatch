# Installation

**Docker** (recommended): `docker run -d -p 8080:8080 --env-file .env -v $PWD/config.yaml:/etc/pushwatch/config.yaml:ro -v pushwatch-data:/data ghcr.io/hbenali/pushwatch:latest`, or use `docker-compose.yml` from the repository.

**Binary**: download the archive for your platform from the releases page, or `go install github.com/hbenali/pushwatch/cmd/pushwatch@latest`, then `pushwatch serve -config config.yaml`.

Start from `config.example.yaml`. Validate with `pushwatch check`, try the channels with `pushwatch test`. Upgrades: replace the image or binary; the state file (poller memory) is forward compatible.
