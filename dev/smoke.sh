#!/usr/bin/env bash
# End-to-end check of the whole pipeline against the local stack:
#   registry push -> notification webhook -> pushwatch (inspect + verify) -> email + Slack + JSON.
# Needs docker (with buildx), network access (the test image is
# gcr.io/distroless/static, a multi-arch image) and python3. Set KEEP=1 to leave the stack running.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need docker; need curl; need python3
trap '[ "${KEEP:-0}" = 1 ] || "$DEV_DIR/down.sh" >/dev/null 2>&1 || true' EXIT

"$DEV_DIR/up.sh" >/dev/null
curl -fsS -X DELETE "$SINK/events" >/dev/null
curl -fsS -X DELETE "$MAILPIT/api/v1/messages" >/dev/null

STAMP="$(date +%s)"
SIGNED="v$STAMP-signed"; UNSIGNED="v$STAMP-unsigned"; BUNDLE="v$STAMP-cosign3"
"$DEV_DIR/release.sh" "$SIGNED" cosign >/dev/null
"$DEV_DIR/release.sh" "$BUNDLE" cosign3 >/dev/null
"$DEV_DIR/release.sh" "$UNSIGNED" none >/dev/null
if command -v notation >/dev/null 2>&1; then NOTATION="v$STAMP-notation"; "$DEV_DIR/release.sh" "$NOTATION" notation >/dev/null; fi

# wait for the deliveries (inspection + retries are asynchronous)
python3 - "$SINK" "$MAILPIT" "$REG/$REPO" "$SIGNED" "$UNSIGNED" "${NOTATION:-}" "$BUNDLE" <<'PY'
import json, sys, time, urllib.request

sink, mailpit, image, signed, unsigned, notation, bundle = sys.argv[1:8]
want_tags = [t for t in (signed, unsigned, notation, bundle) if t]

def get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.load(r)

deadline = time.time() + 60
events, mails = [], {}
while time.time() < deadline:
    events = [e["body"] for e in get(sink + "/events") if e["path"] == "/json"]
    mails = {m["Subject"]: m for m in get(mailpit + "/api/v1/messages")["messages"]}
    have = {e["tag"] for e in events}
    if all(t in have for t in want_tags) and all(f"[pushwatch] {image}:{t}" in mails for t in want_tags):
        break
    time.sleep(1)

failures = []
def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)

by_tag = {e["tag"]: e for e in events}
check(set(want_tags) <= set(by_tag), f"JSON webhook received {want_tags}")
for t in want_tags:
    check(f"[pushwatch] {image}:{t}" in mails, f"email delivered for {t}")

if signed in by_tag:
    d = by_tag[signed].get("details") or {}
    check(d.get("multi_arch") and len(d.get("platforms", [])) >= 2, "signed: multi-arch platforms listed")
    check(d.get("verified") and d.get("verified_by") == "cosign key dev", f"signed: cosign signature VERIFIED (got {d.get('verified_by')!r})")
if bundle in by_tag:
    d = by_tag[bundle].get("details") or {}
    check(d.get("verified") and d.get("verified_by") == "cosign key dev", f"cosign 3 sigstore-bundle signature VERIFIED (got {d.get('verified_by')!r})")
if unsigned in by_tag:
    d = by_tag[unsigned].get("details") or {}
    check(d.get("checked") and not d.get("verified") and not d.get("signed"), "unsigned: reported unsigned, not verified")
if notation in by_tag:
    d = by_tag[notation].get("details") or {}
    check(d.get("verified") and str(d.get("verified_by", "")).startswith("notation"), f"notation signature VERIFIED (got {d.get('verified_by')!r})")

slack = [e["body"]["text"] for e in get(sink + "/events") if e["path"] == "/slack"]
check(any("signature VERIFIED (cosign key dev)" in t and "linux/amd64" in t for t in slack), "Slack text carries the badge and platform digests")

sys.exit(1 if failures else 0)
PY
echo "smoke test passed"
