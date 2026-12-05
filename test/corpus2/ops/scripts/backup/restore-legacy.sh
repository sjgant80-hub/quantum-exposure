#!/bin/sh
# restore-legacy.sh — open archives written by the old backup box (backup01,
# decommissioned 2023-03). That box ran OpenSSL 1.1 with a passphrase file and
# the settings below; anything newer goes through restore.sh instead.
#
#   restore-legacy.sh <archive.enc> <passphrase-file> [out]

set -eu

archive=${1:?archive required}
passfile=${2:?passphrase file required}
out=${3:-${archive%.enc}}

# These MUST match what backup01 used, or decryption silently yields garbage.
LEGACY_CIPHER=aes-128-cbc
LEGACY_DIGEST=sha1
LEGACY_ITER=10000

if [ ! -r "$passfile" ]; then
    echo "cannot read passphrase file: $passfile" >&2
    exit 1
fi

echo "restoring $archive -> $out" >&2

openssl enc -d "-$LEGACY_CIPHER" \
    -pbkdf2 -iter "$LEGACY_ITER" -md "$LEGACY_DIGEST" \
    -pass "file:$passfile" \
    -in "$archive" \
    -out "$out"

# sanity check: legacy archives are gzip'd pg_dump plain output
if ! gzip -t "$out" 2>/dev/null; then
    echo "decrypted file is not gzip — wrong passphrase or not a backup01 archive?" >&2
    rm -f "$out"
    exit 3
fi

echo "ok: $(du -h "$out" | cut -f1)" >&2
