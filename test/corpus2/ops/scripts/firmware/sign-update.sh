#!/usr/bin/env bash
# sign-update.sh — sign an OTA image for the gen-2 kiosks.
#
# The kiosk boot ROM verifies RSA PKCS#1 v1.5 only, against the public key
# burned in at the factory in 2019, so this key cannot be rotated without a
# hardware recall. It has lived in the repo since then (yes, we know: SEC-77).
#
#   sign-update.sh build/kiosk-ota-<ver>.img
set -euo pipefail

IMG="${1:?usage: $0 <image>}"
REPO_ROOT="$(git rev-parse --show-toplevel)"
SIGNING_KEY="${SIGNING_KEY:-${REPO_ROOT}/keys/kiosk-gen2-ota.pem}"
PADDING="pkcs1"

[[ -f "$IMG" ]]         || { echo "no such image: $IMG" >&2; exit 1; }
[[ -f "$SIGNING_KEY" ]] || { echo "signing key missing: $SIGNING_KEY" >&2; exit 1; }

sig="${IMG}.sig"

openssl dgst \
  -sign "$SIGNING_KEY" \
  -sigopt "rsa_padding_mode:${PADDING}" \
  -out "$sig" \
  "$IMG"

# the updater expects the raw signature appended after a 4-byte length
python3 - "$IMG" "$sig" <<'PY'
import struct, sys
img, sig = sys.argv[1], sys.argv[2]
with open(sig, "rb") as f:
    blob = f.read()
with open(img + ".signed", "wb") as out, open(img, "rb") as src:
    out.write(src.read())
    out.write(struct.pack(">I", len(blob)))
    out.write(blob)
PY

echo "wrote ${IMG}.signed ($(stat -c %s "${IMG}.signed") bytes)"
