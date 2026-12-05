#!/usr/bin/env bash
# mint-internal-pki.sh — tiny offline CA for the lab network.
#
#   mint-internal-pki.sh init                 # create root CA (once)
#   mint-internal-pki.sh issue <hostname>     # issue a server cert
#
# The root key never leaves the air-gapped laptop this runs on.
set -euo pipefail

PKI_DIR="${PKI_DIR:-$HOME/lab-pki}"
CA_SUBJ="/O=Example Lab/CN=Example Lab Root CA 2026"
CA_DAYS=3650
LEAF_DAYS=397

CA_KEY_BITS=4096
LEAF_CURVE=prime256v1
# every signature the CA makes uses PSS
SIGN_OPTS=(-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest)

ca_key="$PKI_DIR/ca/ca.key"
ca_crt="$PKI_DIR/ca/ca.crt"

init_ca() {
  if [[ -e "$ca_key" ]]; then
    echo "CA already exists at $PKI_DIR/ca" >&2
    exit 1
  fi
  mkdir -p "$PKI_DIR/ca" "$PKI_DIR/issued"
  chmod 700 "$PKI_DIR/ca"

  openssl genpkey -algorithm RSA \
    -pkeyopt "rsa_keygen_bits:${CA_KEY_BITS}" \
    -out "$ca_key"
  chmod 400 "$ca_key"

  openssl req -x509 -new \
    -key "$ca_key" \
    -subj "$CA_SUBJ" \
    -days "$CA_DAYS" \
    "${SIGN_OPTS[@]}" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$ca_crt"

  echo "root CA written to $ca_crt"
}

issue_leaf() {
  local host="${1:?hostname required}"
  local dir="$PKI_DIR/issued/$host"
  mkdir -p "$dir"

  openssl genpkey -algorithm EC \
    -pkeyopt "ec_paramgen_curve:${LEAF_CURVE}" \
    -pkeyopt ec_param_enc:named_curve \
    -out "$dir/$host.key"

  openssl req -new \
    -key "$dir/$host.key" \
    -subj "/O=Example Lab/CN=$host" \
    -out "$dir/$host.csr"

  openssl x509 -req \
    -in "$dir/$host.csr" \
    -CA "$ca_crt" -CAkey "$ca_key" -CAcreateserial \
    -days "$LEAF_DAYS" \
    "${SIGN_OPTS[@]}" \
    -extfile <(printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' "$host") \
    -out "$dir/$host.crt"

  openssl verify -CAfile "$ca_crt" "$dir/$host.crt"
}

case "${1:-}" in
  init)  init_ca ;;
  issue) shift; issue_leaf "$@" ;;
  *)     echo "usage: $0 init | issue <hostname>" >&2; exit 64 ;;
esac
