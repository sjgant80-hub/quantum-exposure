#!/bin/sh
# sign-release.sh <tarball>
# Signs the release archive twice: a raw signature for the updater
# and a detached OpenPGP signature for humans.
ARCHIVE="$1"
[ -f "$ARCHIVE" ] || { echo "usage: $0 <tarball>"; exit 2; }

# Key paths are injected by the release runner
: "${RELEASE_RSA_KEY:?need RELEASE_RSA_KEY}"
: "${GPG_SIGNER:?need GPG_SIGNER}"

openssl dgst -sign "$RELEASE_RSA_KEY" -out "$ARCHIVE.sig" "$ARCHIVE" || exit 1

gpg --batch --yes --armor --local-user "$GPG_SIGNER" \
    --output "$ARCHIVE.asc" --detach-sign "$ARCHIVE"

ls -l "$ARCHIVE".sig "$ARCHIVE".asc
