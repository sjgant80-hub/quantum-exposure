import { describe, it, expect } from 'vitest';
import { isAllowedAlgorithm, nextRotation } from '../lib/policy.js';

describe('algorithm policy', () => {
  it('rejects md5', () => {
    expect(isAllowedAlgorithm('md5')).toBe(false);
  });
  it('rejects SHA-1 in any spelling', () => {
    expect(isAllowedAlgorithm('SHA1')).toBe(false);
    expect(isAllowedAlgorithm('sha-1')).toBe(false);
  });
  it('accepts sha256', () => expect(isAllowedAlgorithm('sha256')).toBe(true));
});

describe('RSA key rotation reminder', () => {
  it('schedules the next rotation 90 days out', () => {
    expect(nextRotation(new Date('2026-01-01')).toISOString().slice(0, 10)).toBe('2026-04-01');
  });
});
