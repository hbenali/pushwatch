# shellcheck shell=bash
# Shared settings for the dev scripts.
DEV_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REG="${REG:-localhost:5055}"
REPO="${REPO:-demo/app}"
COMPOSE=(docker compose -f "$DEV_DIR/docker-compose.yml")
COSIGN_IMAGE="${COSIGN_IMAGE:-ghcr.io/sigstore/cosign/cosign:v2.5.3}"      # classic .sig artifacts
COSIGN3_IMAGE="${COSIGN3_IMAGE:-ghcr.io/sigstore/cosign/cosign:v3.0.2}"    # sigstore bundles (cosign 3 default)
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
