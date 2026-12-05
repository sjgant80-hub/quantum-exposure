import { createHash } from 'node:crypto';

const ALGORITHMS = {
  content: 'sha512',
  legacyId: 'md5',
} as const;

export function contentDigest(buf: Buffer): string {
  return createHash(ALGORITHMS.content).update(buf).digest('base64url');
}

export function legacyId(name: string): string {
  return createHash(ALGORITHMS.legacyId).update(name).digest('hex').slice(0, 12);
}

export function manifestDigest(json: string): string {
  const h = createHash(
    'SHA384'
  );
  h.update(json, 'utf8');
  return h.digest('hex');
}
