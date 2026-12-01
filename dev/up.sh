#!/usr/bin/env bash
# Builds pushwatch from this checkout and starts the stack.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
"$DEV_DIR/init.sh"
"${COMPOSE[@]}" up -d --build
ready() {
  curl -fsS "$PW/healthz" >/dev/null 2>&1 && curl -fsS "http://127.0.0.1:5055/v2/" >/dev/null 2>&1 \
    && curl -fsS "$MAILPIT/livez" >/dev/null 2>&1 && curl -fsS "$SINK/events" >/dev/null 2>&1
}
for _ in $(seq 1 60); do ready && break; sleep 1; done
ready || { "${COMPOSE[@]}" logs pushwatch | tail -20; die "pushwatch did not become healthy"; }
cat <<MSG

stack is up
  registry   $REG                      (push here)
  pushwatch  $PW   (events: curl -H 'Authorization: Bearer dev-api-token-0123456789' $PW/api/events)
  mail UI    $MAILPIT
  sink       $SINK/events          (docker compose -f dev/docker-compose.yml logs -f sink)

next:  dev/release.sh v1 cosign      # stage, sign, tag: watch the notifications arrive
       dev/smoke.sh                  # automated end-to-end check
MSG
