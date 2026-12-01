#!/usr/bin/env bash
# Stops the stack and deletes its volumes (the registry data).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
"${COMPOSE[@]}" down -v
