#!/usr/bin/env bash
# One-time: create a notation test signing key + self-signed certificate, make it
# the default key (in dev/keys/xdg, NOT your ~/.config/notation), and trust it in
# the stack (restarts pushwatch). Needs the
# `notation` CLI on PATH (https://notaryproject.dev/docs/user-guides/installation/).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need notation
"$DEV_DIR/init.sh"
notation_cli cert generate-test --default pushwatch-dev >/dev/null 2>&1 || true
CRT="$NOTATION_HOME/notation/localkeys/pushwatch-dev.crt"
[ -f "$CRT" ] || die "cannot find the generated certificate $CRT"
cp "$CRT" "$KEYS/notation-ca.crt"; chmod a+r "$KEYS/notation-ca.crt"
touch "$KEYS/.notation-ready"
"${COMPOSE[@]}" restart pushwatch >/dev/null
echo "dev: notation key ready, pushwatch now trusts $CRT"
