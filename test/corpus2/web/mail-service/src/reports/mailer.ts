import * as openpgp from 'openpgp';
import type { Transporter } from 'nodemailer';

import type { KeyDirectory } from '../keys/directory';
import { metrics } from '../metrics';

/**
 * Monthly compliance reports contain personal data, so they only ever go out
 * encrypted to the recipient's published OpenPGP key. No key, no email.
 */

const KEY_CACHE_TTL_MS = 60 * 60 * 1000;

interface CachedKey {
  key: openpgp.Key;
  fetchedAt: number;
}

export class MissingRecipientKeyError extends Error {
  constructor(readonly recipient: string) {
    super(`no published OpenPGP key for ${recipient}`);
    this.name = 'MissingRecipientKeyError';
  }
}

export class ReportMailer {
  private readonly cache = new Map<string, CachedKey>();

  constructor(
    private readonly directory: KeyDirectory,
    private readonly smtp: Transporter,
    private readonly from: string,
  ) {}

  private async recipientKey(email: string): Promise<openpgp.Key> {
    const hit = this.cache.get(email);
    if (hit && Date.now() - hit.fetchedAt < KEY_CACHE_TTL_MS) return hit.key;

    const armoredKey = await this.directory.lookup(email);
    if (!armoredKey) throw new MissingRecipientKeyError(email);

    const key = await openpgp.readKey({ armoredKey });
    this.cache.set(email, { key, fetchedAt: Date.now() });
    return key;
  }

  async sendReport(to: string, period: string, body: string): Promise<void> {
    const encryptionKeys = await this.recipientKey(to);
    const message = await openpgp.createMessage({ text: body });
    const armored = await openpgp.encrypt({ message, encryptionKeys, format: 'armored' });

    await this.smtp.sendMail({
      from: this.from,
      to,
      subject: `Compliance report ${period}`,
      text: armored as string,
    });
    metrics.increment('reports.sent', { period });
  }
}
