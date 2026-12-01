#!/usr/bin/env bash
# Runs `pushwatch verify` inside the stack, with the stack's trusted keys:
#   dev/verify.sh localhost:5055/demo/app:v1
set -euo pipefail
. "$(dirname "$0")/lib.sh"
exec "${COMPOSE[@]}" exec -T pushwatch /pushwatch verify "${1:?usage: dev/verify.sh IMAGE[:TAG]}"
