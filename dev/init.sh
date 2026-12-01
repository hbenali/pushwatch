#!/usr/bin/env bash
# Creates throwaway signing material in dev/keys (git-ignored):
#   cosign.key / cosign.pub   a cosign key pair (generated with the cosign image)
#   notation-ca.crt           a placeholder certificate until dev/notation-setup.sh
#                             replaces it with a real `notation cert generate-test` one
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker
mkdir -p "$KEYS"
if [ ! -f "$KEYS/cosign.pub" ]; then
  docker run --rm --user "$(id -u):$(id -g)" -v "$KEYS:/w" -w /w -e COSIGN_PASSWORD=dev "$COSIGN_IMAGE" generate-key-pair >/dev/null
  chmod a+r "$KEYS/cosign.pub"   # the stack mounts the directory read-only, as another user
  echo "dev: created cosign key pair in dev/keys"
fi
if [ ! -f "$KEYS/notation-ca.crt" ]; then
  need openssl
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null \
    -out "$KEYS/notation-ca.crt" -subj "/CN=pushwatch-dev-placeholder" -days 30 2>/dev/null
  echo "dev: wrote a placeholder notation trust certificate (see dev/notation-setup.sh)"
fi
