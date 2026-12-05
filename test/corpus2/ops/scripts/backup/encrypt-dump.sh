#!/usr/bin/env bash
# Nightly logical backup of the orders database.
#
# Envelope scheme: a fresh random data key per dump encrypts the dump; the data
# key itself is wrapped for the escrow key (held offline by security) and stored
# next to the archive. Without the escrow private key nobody can restore, which
# is the point.
#
# Usage: encrypt-dump.sh <database> [output-dir]
set -euo pipefail

DB="${1:?usage: $0 <database> [output-dir]}"
OUT_DIR="${2:-/var/backups/pg}"
ESCROW_PUB="${ESCROW_PUB:-/etc/backup/escrow.pub.pem}"
BUCKET="${BACKUP_BUCKET:-s3://example-db-backups}"

# keep the cipher in one place so restore.sh can match it
DUMP_CIPHER="aes-256-cbc"
DATA_KEY_BYTES=32
IV_BYTES=16

log() { printf '%s [encrypt-dump] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

cleanup() {
  [[ -n "${dek_hex:-}" ]] && unset dek_hex
  [[ -n "${tmp:-}" && -d "$tmp" ]] && rm -rf "$tmp"
}
trap cleanup EXIT

wrap_data_key() {
  local key_hex="$1" dest="$2"
  printf '%s' "$key_hex" | xxd -r -p \
    | openssl pkeyutl -encrypt -pubin -inkey "$ESCROW_PUB" \
        -pkeyopt rsa_padding_mode:oaep \
        -pkeyopt rsa_oaep_md:sha256 \
        -out "$dest"
}

main() {
  [[ -r "$ESCROW_PUB" ]] || { log "escrow public key not readable: $ESCROW_PUB"; exit 2; }
  mkdir -p "$OUT_DIR"
  tmp="$(mktemp -d)"

  local stamp out
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  out="${OUT_DIR}/${DB}-${stamp}.sql.enc"

  dek_hex="$(openssl rand -hex "$DATA_KEY_BYTES")"
  local iv_hex
  iv_hex="$(openssl rand -hex "$IV_BYTES")"

  log "dumping ${DB}"
  pg_dump --format=custom --no-owner "$DB" \
    | openssl enc "-${DUMP_CIPHER}" -K "$dek_hex" -iv "$iv_hex" -out "$out"

  wrap_data_key "$dek_hex" "${out}.dek"
  printf '%s\n' "$iv_hex" > "${out}.iv"

  log "uploading $(basename "$out")"
  aws s3 cp --only-show-errors "$out"       "${BUCKET}/${DB}/"
  aws s3 cp --only-show-errors "${out}.dek" "${BUCKET}/${DB}/"
  aws s3 cp --only-show-errors "${out}.iv"  "${BUCKET}/${DB}/"

  find "$OUT_DIR" -name "${DB}-*.sql.enc*" -mtime +7 -delete
  log "done"
}

main "$@"
