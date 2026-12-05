// Shapes for the "Keys" settings page. Display only: nothing here signs or verifies.
export interface KeyRow {
  id: string;
  label: string;
  fingerprint: string;
  addedAt: string;
}

export const KEY_TYPE_LABELS: Record<string, string> = {
  ed25519: 'Ed25519 (recommended)',
  rsa: 'RSA (legacy)',
  ecdsa: 'ECDSA',
};

export type SortKey = 'label' | 'addedAt';
