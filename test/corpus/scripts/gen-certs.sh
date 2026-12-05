#!/usr/bin/env bash
set -euo pipefail
OUT=${1:-./certs}
mkdir -p "$OUT"

openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes \
  -keyout "$OUT/dev.key" -out "$OUT/dev.crt" \
  -subj "/CN=localhost"

openssl genpkey -algorithm ed25519 -out "$OUT/signing.key"
openssl pkey -in "$OUT/signing.key" -pubout -out "$OUT/signing.pub"
