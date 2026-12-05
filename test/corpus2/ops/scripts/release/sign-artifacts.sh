#!/usr/bin/env bash
# Sign the CLI release artifacts. Run from the repo root after `make dist`.
#
#   VERSION=1.8.0 ./scripts/release/sign-artifacts.sh
#
# Produces dist/B3SUMS and dist/B3SUMS.minisig. The public key users verify
# against is ./minisign.pub (also printed on the downloads page).
set -Eeuo pipefail

: "${VERSION:?set VERSION}"
DIST="${DIST:-dist}"
SECRET_KEY="${MINISIGN_SECRET_KEY:-$HOME/.minisign/cli-release.key}"
PUBLIC_KEY="${MINISIGN_PUBLIC_KEY:-minisign.pub}"
SUMS="${DIST}/B3SUMS"

die() { echo "error: $*" >&2; exit 1; }

command -v b3sum    >/dev/null || die "b3sum not installed (cargo install b3sum)"
command -v minisign >/dev/null || die "minisign not installed"
[[ -f "$SECRET_KEY" ]] || die "no signing key at $SECRET_KEY"

shopt -s nullglob
artifacts=("$DIST"/*.tar.gz "$DIST"/*.zip "$DIST"/*.deb)
(( ${#artifacts[@]} )) || die "nothing to sign in $DIST"

echo "hashing ${#artifacts[@]} artifacts"
( cd "$DIST" && b3sum -- "${artifacts[@]##*/}" ) > "$SUMS"

echo "signing $SUMS"
minisign -S \
  -s "$SECRET_KEY" \
  -m "$SUMS" \
  -t "cli ${VERSION} $(date -u +%F)"

# verify with the published key before anything is uploaded
minisign -Vm "$SUMS" -p "$PUBLIC_KEY" >/dev/null \
  || die "signature does not verify against $PUBLIC_KEY"

echo "ok: $SUMS and ${SUMS}.minisig ready for upload"
