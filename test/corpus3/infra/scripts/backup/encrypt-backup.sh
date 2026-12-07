#!/bin/bash
# nightly dump -> encrypted file for offsite copy
STAMP=$(date +%Y%m%d)
SRC=/srv/dumps/pg-$STAMP.sql.gz
DEST=/srv/offsite/pg-$STAMP.sql.gz.enc
PASSFILE=/root/.backup-pass

openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -salt \
    -in "$SRC" -out "$DEST" -pass file:"$PASSFILE"
rc=$?
if [ $rc -ne 0 ]; then
    logger -t backup "encryption failed rc=$rc"
    exit $rc
fi
logger -t backup "wrote $DEST"
