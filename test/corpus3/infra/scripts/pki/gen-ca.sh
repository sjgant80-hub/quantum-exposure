#!/usr/bin/env bash
# Bootstraps the internal lab CA. Run once per environment.
set -euo pipefail

CA_DIR="${CA_DIR:-/var/lib/labpki/ca}"
CA_SUBJ="/C=GB/O=Brindle Works Ltd/CN=Brindle Lab Root"
DAYS=3650

mkdir -p "$CA_DIR"
umask 077

if [[ -f "$CA_DIR/ca.key" ]]; then
  echo "CA already exists in $CA_DIR, refusing to overwrite" >&2
  exit 1
fi

openssl genpkey -algorithm RSA \
  -pkeyopt rsa_keygen_bits:4096 \
  -out "$CA_DIR/ca.key"

openssl req -x509 -new \
  -key "$CA_DIR/ca.key" \
  -days "$DAYS" \
  -subj "$CA_SUBJ" \
  -out "$CA_DIR/ca.crt"

echo "wrote $CA_DIR/ca.crt"
