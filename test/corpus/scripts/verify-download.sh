#!/bin/sh
set -e
URL="$1"
EXPECTED_SHA512="$2"

curl -fsSLo pkg.tgz "$URL"
echo "${EXPECTED_SHA512}  pkg.tgz" | sha512sum -c -

if [ -n "${LEGACY_MD5:-}" ]; then
  echo "$LEGACY_MD5  pkg.tgz" | md5sum --check --status
fi
