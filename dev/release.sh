#!/usr/bin/env bash
# Simulates a release pipeline against the local registry:
#   1. copy a multi-arch image (busybox) to REG/demo/app:stage   (not subscribed to)
#   2. sign its digest with cosign or notation (or not)
#   3. tag it as TAG                                              (this notifies)
# so the notification for TAG already shows the signature state.
#
#   dev/release.sh TAG [cosign|cosign3|notation|none]
#   cosign = classic .sig artifact (cosign 2); cosign3 = sigstore bundle (cosign 3 default)
# Re-using a TAG is fine: every run stages a new digest.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
TAG="${1:?usage: dev/release.sh TAG [cosign|cosign3|notation|none]}"
HOW="${2:-none}"
need docker
SRC="${SRC:-busybox:latest}"

# A unique annotation gives every release its own index digest, so signatures
# (which bind to a digest) and pushwatch's de-duplication never leak across releases.
docker buildx imagetools create -t "$REG/$REPO:stage" \
  --annotation "index:org.opencontainers.image.revision=$TAG-$(date +%s%N)" "$SRC" >/dev/null
DIGEST="$(docker buildx imagetools inspect "$REG/$REPO:stage" --format '{{.Manifest.Digest}}')"
echo "staged $REG/$REPO@$DIGEST"

case "$HOW" in
  cosign)
    "$DEV_DIR/init.sh"
    docker run --rm --user "$(id -u):$(id -g)" --network host -v "$KEYS:/w" -w /w -e COSIGN_PASSWORD=dev "$COSIGN_IMAGE" \
      sign --key cosign.key --tlog-upload=false --allow-http-registry --yes "$REG/$REPO@$DIGEST" >/dev/null 2>&1
    echo "signed with cosign (key dev/keys/cosign.pub)";;
  cosign3)
    "$DEV_DIR/init.sh"
    docker run --rm --user "$(id -u):$(id -g)" --network host -v "$KEYS:/w" -w /w -e COSIGN_PASSWORD=dev "$COSIGN3_IMAGE" \
      sign --key cosign.key --new-bundle-format=true --use-signing-config=false --tlog-upload=false \
      --allow-http-registry --yes "$REG/$REPO@$DIGEST" >/dev/null 2>&1
    echo "signed with cosign 3 (sigstore bundle, key dev/keys/cosign.pub)";;
  notation)
    need notation
    [ -f "$KEYS/.notation-ready" ] || "$DEV_DIR/notation-setup.sh"
    notation_cli sign --insecure-registry "$REG/$REPO@$DIGEST" >/dev/null
    echo "signed with notation";;
  none) echo "not signing";;
  *) die "unknown signing method $HOW (cosign|cosign3|notation|none)";;
esac

docker buildx imagetools create -t "$REG/$REPO:$TAG" "$REG/$REPO:stage" >/dev/null
echo "tagged $REG/$REPO:$TAG  -> pushwatch is notified now"
