import { useState } from 'react';

import styles from './TrustBadges.module.css';

type BadgeId = 'tls' | 'cards' | 'accounts' | 'returns';

interface Badge {
  id: BadgeId;
  label: string;
  detail: string;
  icon: 'lock' | 'card' | 'key' | 'box';
}

// Wording approved by Legal (LEGAL-118). Do not change it without a ticket.
const BADGES: readonly Badge[] = [
  {
    id: 'tls',
    label: 'Secure checkout',
    detail: 'Your connection to us is protected with TLS 1.3 (look for the padlock).',
    icon: 'lock',
  },
  {
    id: 'cards',
    label: 'We never see your card',
    detail:
      'Card details go straight to our PCI DSS Level 1 payment provider, which protects them with RSA-2048 and AES-256 on its side.',
    icon: 'card',
  },
  {
    id: 'accounts',
    label: 'Passwords are hashed',
    detail: 'We keep passwords only as salted bcrypt hashes, never in plain text, and staff cannot read them.',
    icon: 'key',
  },
  {
    id: 'returns',
    label: '30-day returns',
    detail: 'Changed your mind? Send it back within 30 days for a full refund.',
    icon: 'box',
  },
];

export interface TrustBadgesProps {
  compact?: boolean;
  only?: BadgeId[];
}

export function TrustBadges({ compact = false, only }: TrustBadgesProps) {
  const [open, setOpen] = useState<BadgeId | null>(null);
  const visible = only ? BADGES.filter((b) => only.includes(b.id)) : BADGES;

  return (
    <ul className={compact ? styles.rowCompact : styles.row} aria-label="Why shopping here is safe">
      {visible.map((badge) => {
        const expanded = open === badge.id;
        return (
          <li key={badge.id} className={`${styles.badge} badge--${badge.id}`}>
            <button
              type="button"
              className={styles.toggle}
              aria-expanded={expanded}
              aria-controls={`badge-detail-${badge.id}`}
              onClick={() => setOpen(expanded ? null : badge.id)}
            >
              <span className={`icon icon-${badge.icon}`} aria-hidden="true" />
              {badge.label}
            </button>
            {expanded && (
              <p id={`badge-detail-${badge.id}`} className={styles.detail}>
                {badge.detail}
              </p>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export default TrustBadges;
