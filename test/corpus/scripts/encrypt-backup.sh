#!/usr/bin/env bash
set -euo pipefail
pg_dump "$DATABASE_URL" | gzip > /tmp/db.sql.gz
openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000 -md sha256 \
  -in /tmp/db.sql.gz -out "/backups/db-$(date +%F).sql.gz.enc" \
  -pass env:BACKUP_PASSPHRASE
shred -u /tmp/db.sql.gz
