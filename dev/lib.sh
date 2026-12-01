# shellcheck shell=bash
# Shared settings for the dev scripts.
DEV_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REG="${REG:-localhost:5055}"
REPO="${REPO:-demo/app}"
COMPOSE=(docker compose -f "$DEV_DIR/docker-compose.yml")
# Images are pinned by digest (the CI smoke test runs them). Refresh with:
#   docker buildx imagetools inspect IMAGE:TAG --format '{{.Manifest.Digest}}'
COSIGN_IMAGE="${COSIGN_IMAGE:-ghcr.io/sigstore/cosign/cosign:v2.5.3@sha256:f1946d0f30fc8e3777b02f2201e02efdba9fe38f4918162f937052fac98e083f}"      # classic .sig artifacts
COSIGN3_IMAGE="${COSIGN3_IMAGE:-ghcr.io/sigstore/cosign/cosign:v3.0.2@sha256:b29487e48205d875c324c79583e2806d9d269c0fa299e0861bbec023d8430c8b}"    # sigstore bundles (cosign 3 default)
KEYS="$DEV_DIR/keys"
SINK="http://127.0.0.1:9099"
MAILPIT="http://127.0.0.1:8025"
PW="http://127.0.0.1:8085"

die() { echo "dev: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required"; }

# notation runs with its own config directory so the dev stack never touches
# (or depends on) your personal ~/.config/notation keys and trust stores.
NOTATION_HOME="$KEYS/xdg"
notation_cli() { XDG_CONFIG_HOME="$NOTATION_HOME" notation "$@"; }
