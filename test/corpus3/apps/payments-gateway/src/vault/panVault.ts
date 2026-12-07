/**
 * PAN vault: card numbers are sealed before they touch Postgres.
 *
 * Layout of a sealed value (v2): { v, kid, iv, tag, ct }, all base64url.
 * v1 values (pre-2024) were moved by scripts/migrate-pan-v1.ts and no longer exist.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';

import { assertLuhn } from '../cards/luhn';
import type { KmsClient } from '../infra/kms';
import { logger } from '../infra/logger';

const VAULT_CIPHER = 'aes-256-gcm';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const DERIVE = { digest: 'sha256', info: 'copperline/pan-vault/v2' } as const;

export interface SealedPan {
  v: 2;
  kid: string;
  iv: string;
  tag: string;
  ct: string;
}

export class VaultError extends Error {
  constructor(message: string, readonly cause?: unknown) {
    super(message);
    this.name = 'VaultError';
  }
}

export class PanVault {
  private root: Buffer | null = null;
  private readonly perMerchant = new Map<string, Buffer>();

  constructor(
    private readonly kms: KmsClient,
    private readonly kid: string,
  ) {}

  /** One key per merchant, so a leaked merchant key can never open another merchant's cards. */
  private async merchantKey(merchantId: string): Promise<Buffer> {
    const cached = this.perMerchant.get(merchantId);
    if (cached) return cached;

    if (!this.root) {
      this.root = await this.kms.unwrapDataKey(this.kid);
      logger.info({ kid: this.kid }, 'pan vault: root key unwrapped');
    }

    const okm = hkdfSync(
      DERIVE.digest,
      this.root,
      Buffer.from(merchantId, 'utf8'), // salt
      DERIVE.info,
      KEY_BYTES,
    );
    const key = Buffer.from(okm);
    this.perMerchant.set(merchantId, key);
    return key;
  }

  private aad(merchantId: string): Buffer {
    return Buffer.from(`${merchantId}:${this.kid}`, 'utf8');
  }

  async seal(merchantId: string, pan: string): Promise<SealedPan> {
    assertLuhn(pan);
    const key = await this.merchantKey(merchantId);
    const iv = randomBytes(IV_BYTES);

    const cipher = createCipheriv(VAULT_CIPHER, key, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(this.aad(merchantId));
    const ct = Buffer.concat([cipher.update(pan, 'ascii'), cipher.final()]);

    return {
      v: 2,
      kid: this.kid,
      iv: iv.toString('base64url'),
      tag: cipher.getAuthTag().toString('base64url'),
      ct: ct.toString('base64url'),
    };
  }

  async open(merchantId: string, sealed: SealedPan): Promise<string> {
    if (sealed.v !== 2) {
      throw new VaultError(`unsupported sealed PAN version ${String(sealed.v)}`);
    }
    if (sealed.kid !== this.kid) {
      throw new VaultError(`sealed under ${sealed.kid}, vault holds ${this.kid}`);
    }

    const key = await this.merchantKey(merchantId);
    try {
      const decipher = createDecipheriv(VAULT_CIPHER, key, Buffer.from(sealed.iv, 'base64url'), {
        authTagLength: TAG_BYTES,
      });
      decipher.setAAD(this.aad(merchantId));
      decipher.setAuthTag(Buffer.from(sealed.tag, 'base64url'));
      return Buffer.concat([
        decipher.update(Buffer.from(sealed.ct, 'base64url')),
        decipher.final(),
      ]).toString('ascii');
    } catch (err) {
      logger.warn({ merchantId, kid: sealed.kid }, 'pan vault: open failed');
      throw new VaultError('could not open sealed PAN', err);
    }
  }

  /** Drop cached keys, e.g. on SIGHUP or after a rotation. */
  forget(): void {
    this.root?.fill(0);
    this.root = null;
    for (const k of this.perMerchant.values()) k.fill(0);
    this.perMerchant.clear();
  }
}
