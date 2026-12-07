import clsx from 'clsx';

import './AlgorithmBadge.css';

/**
 * Shows one entry of a vehicle's crypto inventory, as reported by the tracker on
 * GET /api/vehicles/:id/inventory. Display only: the portal never runs any of these.
 */
export type Tone = 'ok' | 'warn' | 'danger' | 'unknown';

interface KnownAlgorithm {
  label: string;
  tone: Tone;
  hint: string;
}

const KNOWN: Record<string, KnownAlgorithm> = {
  'aes-256-gcm': { label: 'AES-256-GCM', tone: 'ok', hint: 'Current standard.' },
  'aes-128-cbc': { label: 'AES-128-CBC', tone: 'warn', hint: 'Due for replacement in tracker firmware 5.' },
  'chacha20-poly1305': { label: 'ChaCha20-Poly1305', tone: 'ok', hint: 'Used on the low-power trackers.' },
  'rsa-2048': { label: 'RSA-2048', tone: 'warn', hint: 'Not quantum-safe. Plan the move to ML-DSA.' },
  'ecdsa-p256': { label: 'ECDSA P-256', tone: 'warn', hint: 'Not quantum-safe.' },
  sha1: { label: 'SHA-1', tone: 'danger', hint: 'Collisions are practical. Replace now.' },
  md5: { label: 'MD5', tone: 'danger', hint: 'Broken. Replace now.' },
  'ml-kem-768': { label: 'ML-KEM-768', tone: 'ok', hint: 'Post-quantum key exchange.' },
};

const RISK_ORDER: Record<Tone, number> = { danger: 0, warn: 1, unknown: 2, ok: 3 };

export interface AlgorithmBadgeProps {
  id: string;
  count?: number;
  compact?: boolean;
}

export function AlgorithmBadge({ id, count, compact = false }: AlgorithmBadgeProps) {
  const entry = KNOWN[id.toLowerCase()];
  const tone: Tone = entry?.tone ?? 'unknown';

  return (
    <span
      className={clsx('algo-badge', `algo-badge--${tone}`, { 'algo-badge--compact': compact })}
      title={entry?.hint ?? 'Not recognised: check the tracker firmware notes.'}
      data-algorithm={id}
    >
      {entry?.label ?? id}
      {count !== undefined && <span className="algo-badge__count">{count}</span>}
    </span>
  );
}

export function sortByRisk(ids: string[]): string[] {
  const toneOf = (id: string): Tone => KNOWN[id.toLowerCase()]?.tone ?? 'unknown';
  return [...ids].sort((a, b) => RISK_ORDER[toneOf(a)] - RISK_ORDER[toneOf(b)]);
}
