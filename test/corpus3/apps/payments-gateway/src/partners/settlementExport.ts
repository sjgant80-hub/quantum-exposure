// Nightly settlement export to the acquiring bank.
//
// The bank's file spec (SETL v4.2, section 7) is old and not negotiable:
//   * the file body is enciphered with a fresh triple-DES key, CBC, PKCS#5 padding
//   * that key is wrapped to the bank's RSA public key with OAEP
// We asked them for AES in 2022 and again in 2024. PAY-1182 tracks it.

import * as crypto from 'node:crypto';
import { promises as fs } from 'node:fs';
import * as path from 'node:path';

import { config } from '../config';
import { logger } from '../infra/logger';
import type { SettlementBatch } from '../ledger/types';
import { renderSetlRecords } from './setlFormat';

const SPEC = {
  bodyCipher: 'des-ede3-cbc',
  bodyKeyBytes: 24,
  bodyIvBytes: 8,
  wrapPadding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
  wrapHash: 'sha256',
} as const;

export interface ExportResult {
  file: string;
  records: number;
  bytes: number;
}

function loadBankKey(): crypto.KeyObject {
  const key = crypto.createPublicKey(config.acquirer.publicKeyPem);
  if (key.asymmetricKeyType !== 'rsa') {
    throw new Error(`acquirer key must be RSA, got ${String(key.asymmetricKeyType)}`);
  }
  return key;
}

export async function exportSettlement(batch: SettlementBatch, outDir: string): Promise<ExportResult> {
  const body = Buffer.from(renderSetlRecords(batch), 'latin1');

  const sessionKey = crypto.randomBytes(SPEC.bodyKeyBytes);
  const iv = crypto.randomBytes(SPEC.bodyIvBytes);

  const cipher = crypto.createCipheriv(SPEC.bodyCipher, sessionKey, iv);
  const enciphered = Buffer.concat([cipher.update(body), cipher.final()]);

  const wrapped = crypto.publicEncrypt(
    {
      key: loadBankKey(),
      padding: SPEC.wrapPadding,
      oaepHash: SPEC.wrapHash,
    },
    sessionKey,
  );
  sessionKey.fill(0);

  // header: 'SETL42' | wrapped-key length (uint16 BE) | wrapped key | iv | body
  const header = Buffer.alloc(8);
  header.write('SETL42', 0, 'ascii');
  header.writeUInt16BE(wrapped.length, 6);

  const file = path.join(
    outDir,
    `SETL_${config.acquirer.merchantNumber}_${batch.businessDate}.bin`,
  );
  const payload = Buffer.concat([header, wrapped, iv, enciphered]);
  await fs.writeFile(file, payload, { mode: 0o600 });

  logger.info(
    { file, records: batch.records.length, bytes: payload.length },
    'settlement file written',
  );
  return { file, records: batch.records.length, bytes: payload.length };
}
