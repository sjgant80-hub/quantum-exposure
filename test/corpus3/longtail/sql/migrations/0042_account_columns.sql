-- 0042_account_columns.sql
-- Hardening pass for the accounts schema (ticket OPS-2291)

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS pw_hash        text,
    ADD COLUMN IF NOT EXISTS avatar_sum     text,
    ADD COLUMN IF NOT EXISTS webhook_sig    text;

-- passwords: replace the old plaintext-ish column
UPDATE accounts
   SET pw_hash = crypt(legacy_password, gen_salt('bf', 12))
 WHERE pw_hash IS NULL
   AND legacy_password IS NOT NULL;

-- uploads are deduplicated by content
UPDATE accounts
   SET avatar_sum = encode(digest(avatar_blob, 'sha256'), 'hex')
 WHERE avatar_blob IS NOT NULL;

-- outbound webhook signatures, secret kept in a session setting by the migrator
UPDATE accounts
   SET webhook_sig = encode(hmac(webhook_payload, current_setting('app.webhook_secret'), 'sha1'), 'hex')
 WHERE webhook_payload IS NOT NULL;

ALTER TABLE accounts DROP COLUMN legacy_password;

CREATE INDEX IF NOT EXISTS accounts_avatar_sum_idx ON accounts (avatar_sum);

COMMIT;
