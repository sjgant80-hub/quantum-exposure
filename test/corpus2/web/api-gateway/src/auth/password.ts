import argon2 from 'argon2';
import bcrypt from 'bcryptjs';

// OWASP baseline for argon2id: m = 19 MiB, t = 2, p = 1.
const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
} as const;

const MIN_LENGTH = 8;
const MAX_LENGTH = 1024; // refuse absurd inputs before they reach the hasher

// Accounts created before the 2024 migration still carry these.
const LEGACY_PREFIXES = ['$2a$', '$2b$', '$2y$'] as const;

export interface VerifyResult {
  ok: boolean;
  /** set when the caller should persist a fresh hash for this user */
  upgradedHash?: string;
}

function assertAcceptable(plain: string): void {
  if (plain.length < MIN_LENGTH) throw new RangeError('password too short');
  if (plain.length > MAX_LENGTH) throw new RangeError('password too long');
}

export async function hashPassword(plain: string): Promise<string> {
  assertAcceptable(plain);
  return argon2.hash(plain, ARGON2_OPTIONS);
}

function isLegacy(stored: string): boolean {
  return LEGACY_PREFIXES.some((prefix) => stored.startsWith(prefix));
}

export async function verifyPassword(stored: string, plain: string): Promise<VerifyResult> {
  if (!stored || plain.length > MAX_LENGTH) return { ok: false };

  if (isLegacy(stored)) {
    // re-hash on a successful login so the old hashes drain away over time
    const ok = await bcrypt.compare(plain, stored);
    return ok ? { ok, upgradedHash: await hashPassword(plain) } : { ok };
  }

  const ok = await argon2.verify(stored, plain);
  if (ok && argon2.needsRehash(stored, ARGON2_OPTIONS)) {
    return { ok, upgradedHash: await hashPassword(plain) };
  }
  return { ok };
}
