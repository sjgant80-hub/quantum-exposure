"""One-off: move card-on-file records out of the 2009 ``vault_v1`` table.

vault_v1 stored each card number CBC-encrypted under a single key that lived
in the old app's config. This command decrypts each row, re-encrypts it through
the current PII vault and writes it to ``payments_card``. Run with --dry-run
first; it prints masked numbers only.
"""
from __future__ import annotations

import binascii
import os

from Crypto.Cipher import DES
from Crypto.Util.Padding import unpad
from django.core.management.base import BaseCommand, CommandError
from django.db import connection, transaction

from billing_api.payments.models import Card
from billing_api.storage.pii_vault import vault

BATCH = 500


def _legacy_key() -> bytes:
    raw = os.environ.get("VAULT_V1_KEY_HEX", "")
    try:
        key = binascii.unhexlify(raw)
    except binascii.Error as exc:
        raise CommandError("VAULT_V1_KEY_HEX is not hex") from exc
    if len(key) != DES.key_size:
        raise CommandError(f"expected a {DES.key_size}-byte key, got {len(key)}")
    return key


def decrypt_v1(key: bytes, blob: bytes) -> str:
    iv, ciphertext = blob[: DES.block_size], blob[DES.block_size :]
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    return unpad(cipher.decrypt(ciphertext), DES.block_size).decode("ascii")


def mask(pan: str) -> str:
    return f"{pan[:6]}{'*' * (len(pan) - 10)}{pan[-4:]}"


class Command(BaseCommand):
    help = "Migrate vault_v1 card records into payments_card (re-encrypted)."

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true")

    def handle(self, *args, dry_run: bool = False, **options):
        key = _legacy_key()
        moved = skipped = 0
        with connection.cursor() as cur:
            cur.execute(
                "SELECT id, customer_id, pan_enc, exp_month, exp_year "
                "FROM vault_v1 WHERE migrated_at IS NULL ORDER BY id"
            )
            while rows := cur.fetchmany(BATCH):
                with transaction.atomic():
                    for row_id, customer_id, pan_enc, exp_month, exp_year in rows:
                        try:
                            pan = decrypt_v1(key, bytes(pan_enc))
                        except ValueError:
                            self.stderr.write(f"row {row_id}: bad padding, skipped")
                            skipped += 1
                            continue
                        if dry_run:
                            self.stdout.write(f"{row_id}: {mask(pan)}")
                            continue
                        Card.objects.create(
                            customer_id=customer_id,
                            pan_encrypted=vault.encrypt(pan),
                            last4=pan[-4:],
                            exp_month=exp_month,
                            exp_year=exp_year,
                            legacy_id=row_id,
                        )
                        moved += 1
        self.stdout.write(self.style.SUCCESS(f"moved {moved} cards, skipped {skipped}"))
