// English strings. Referenced as t('security.encryptionNote') and so on.
// Keep sentences short; they are shown in narrow side panels.

const en = {
  onboarding: {
    title: 'Create your vault',
    masterPasswordLabel: 'Master password',
    masterPasswordHint: 'Use at least 12 characters. We cannot reset it for you.',
    confirm: 'Create vault',
  },
  security: {
    heading: 'How your vault is protected',
    encryptionNote: 'Every item is encrypted on this device with AES-256-GCM before it leaves.',
    kdfNote:
      'Your master password is stretched with PBKDF2-SHA256 (600,000 iterations), so guessing it is slow.',
    recoveryNote:
      'Recovery kits are wrapped with RSA-OAEP, so only the holder of your recovery key can open them.',
    offlineNote: 'The offline app checks the SHA-256 fingerprint of every file before it is cached.',
    quantumNote:
      'We are testing ML-KEM for key exchange and will switch once every supported browser has it.',
  },
  settings: {
    autoLock: 'Lock the vault after',
    autoLockOptions: {
      '1m': '1 minute',
      '5m': '5 minutes',
      '1h': '1 hour',
      never: 'Never (not recommended)',
    },
    clipboardClear: 'Clear copied passwords after 30 seconds',
    recoveryKit: 'Download recovery kit',
  },
  errors: {
    wrongPassword: 'That master password did not unlock the vault.',
    corruptItem: 'This item could not be decrypted. It may have been saved by an older version.',
    offline: 'You are offline. Changes will sync when you reconnect.',
  },
} as const;

export type Messages = typeof en;
export default en;
