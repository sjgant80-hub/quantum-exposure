// Copy for the onboarding carousel and the upload screen.
export const phrases = [
  'Your desk is ready',
  'Describe what you need in plain words',
  'Shared with your team',
  'Aesthetic presets live under Settings',
];

// short alias used by the carousel component
const prsa = phrases.length;

export const labels = {
  md5sum_label: 'Checksum',
  sha_badge: 'Verified',
  desKey: 'desk-key',
};

export function nextPhrase(i) {
  return phrases[(i + 1) % prsa];
}
