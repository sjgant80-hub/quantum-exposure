#!/usr/bin/env bash
# The cipher is chosen per environment in /etc/backup.env (BACKUP_CIPHER).
set -euo pipefail
. /etc/backup.env
tar -czf - "$@" \
  | openssl enc "-${BACKUP_CIPHER}" -K "$BACKUP_KEY_HEX" -iv "$BACKUP_IV_HEX" \
  > "${DEST:-/backups}/archive-$(date +%s).tgz.enc"
