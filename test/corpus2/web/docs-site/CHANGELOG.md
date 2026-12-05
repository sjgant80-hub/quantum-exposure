# Changelog

All notable changes to the developer docs site. Dates are publish dates.

## 1.4.0 (2024-09-12)

### Added
- New guide: "Rotating API signing keys", covering the move from RS256 to ES256 for
  access tokens and how long to keep the old key in the JWKS.
- New guide: "Post-quantum readiness", a plain-language explainer on ML-KEM and ML-DSA
  and what changes for integrators (nothing yet).
- Glossary entries for HMAC-SHA256, Argon2id and X25519.

### Changed
- The webhook guide now recommends HMAC-SHA256 only; the HMAC-SHA1 section moved to
  "Legacy integrations".
- Rewrote "Storing passwords" to recommend Argon2id first and bcrypt second, and to say
  plainly that MD5 and SHA-1 are not password hashes.

### Fixed
- Broken anchor links on the TLS configuration page.

## 1.3.2 (2024-07-30)

### Fixed
- Search no longer lists "Rotating your Ed25519 deploy keys" twice.
- Typo in the title of "Configuring AES-256-GCM at rest" ("AES-265").
- Code blocks on the SSH page wrapped badly on mobile.

## 1.3.0 (2024-06-04)

### Added
- New guide: "End-to-end encryption with X25519 and ChaCha20-Poly1305".
- Dark mode.

### Removed
- The old "Generating a 1024-bit RSA key" page, replaced by a redirect to the
  current key-management guide.

## 1.2.0 (2024-03-18)

### Changed
- Moved the site from Jekyll to markdown-it + gray-matter.
- Front-matter now supports `deprecated: true`, which renders a banner.
