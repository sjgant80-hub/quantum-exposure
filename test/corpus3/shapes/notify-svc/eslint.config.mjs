// ESLint flat config for notify-svc.
// The no-restricted-* rules below exist because of the 2025 audit (SEC-77): weak hashes and
// legacy ciphers kept creeping back in through copy-pasted snippets. They only forbid; the
// approved helpers live in src/lib/ and are reviewed separately.
import js from '@eslint/js';
import globals from 'globals';
import nodePlugin from 'eslint-plugin-n';

const BANNED_HASHES = ['md5', 'md4', 'sha1', 'ripemd160'];
const BANNED_CIPHER_PREFIX = '^(des|des-ede3|rc4|bf|aes-128-ecb)';

const bannedHashSelectors = BANNED_HASHES.map((name) => ({
  selector: `CallExpression[callee.property.name=/^(createHash|createHmac)$/][arguments.0.value='${name}']`,
  message: `${name.toUpperCase()} is banned (SEC-77). Use digest() from src/lib/digest.js.`,
}));

export default [
  js.configs.recommended,
  nodePlugin.configs['flat/recommended-module'],
  {
    files: ['src/**/*.js', 'scripts/**/*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'module',
      globals: { ...globals.node },
    },
    rules: {
      'no-console': ['warn', { allow: ['warn', 'error'] }],
      'no-unused-vars': ['error', { argsIgnorePattern: '^_' }],
      'no-restricted-syntax': [
        'error',
        ...bannedHashSelectors,
        {
          selector: `CallExpression[callee.property.name=/^create(De)?[Cc]ipheriv$/][arguments.0.value=/${BANNED_CIPHER_PREFIX}/i]`,
          message: 'Legacy cipher modes are banned (SEC-77). Use seal()/open() from src/lib/seal.js.',
        },
      ],
      'no-restricted-imports': [
        'error',
        {
          paths: [
            { name: 'md5', message: 'Banned (SEC-77). Use src/lib/digest.js.' },
            { name: 'sha1', message: 'Banned (SEC-77). Use src/lib/digest.js.' },
            { name: 'crypto-js', message: 'Use node:crypto through src/lib/ instead.' },
            { name: 'jsonwebtoken', message: 'Use src/lib/tokens.js, which pins the algorithm.' },
          ],
        },
      ],
    },
  },
  {
    files: ['test/**/*.js'],
    languageOptions: { globals: { ...globals.node, ...globals.mocha } },
    rules: { 'n/no-unpublished-import': 'off' },
  },
  {
    ignores: ['dist/', 'coverage/', 'node_modules/'],
  },
];
