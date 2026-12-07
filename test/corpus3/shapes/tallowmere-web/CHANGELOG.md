# Changelog

All notable changes to tallowmere-web are recorded here. The format follows
"Keep a Changelog" and the project uses semantic versioning.

## [3.6.1] - 2026-11-21

### Fixed
- Statement export no longer times out for accounts with more than 40k ledger rows (#812).
- The "Download CSV" button is disabled while an export is already running.

### Security
- Session tokens are now verified by the auth service only; the web tier no longer
  carries the RS256 public key at all (#806).
- Removed the last MD5-based ETag fallback from the static file handler. ETags now
  come from the CDN.

## [3.6.0] - 2026-10-30

### Added
- Settings > Security shows which signing key type each API key uses
  (Ed25519, ECDSA P-256 or RSA) with a badge, so admins can spot legacy keys.
- Copy-to-clipboard for the SHA-256 checksum shown on the export download page.

### Changed
- Moved password hashing out of the web tier entirely; it was bcrypt (cost 10) here
  and is now Argon2id inside the auth service. See docs/adr/0031-auth-boundary.md.
- Upgraded dayjs to 1.11.13.

### Deprecated
- `GET /api/v1/keys?alg=rsa` - use `GET /api/v2/keys` and filter client-side.

## [3.5.2] - 2026-09-12

### Fixed
- Corrected the help text that still said exports were "encrypted with AES-128";
  exports are not encrypted by this service at all, the storage layer handles it.
- Typo in the Welsh translation of "Two-factor codes".

## [3.5.1] - 2026-08-27

### Removed
- Dropped the `sha1` npm package and the `crypto-js` shim; nothing imported them
  after the 3.4 refactor.

## [3.5.0] - 2026-08-02

### Added
- Dark mode.
- Keyboard shortcuts for the ledger table (`j`/`k`, `?` for help).

[3.6.1]: https://git.example.internal/tallowmere/web/compare/v3.6.0...v3.6.1
[3.6.0]: https://git.example.internal/tallowmere/web/compare/v3.5.2...v3.6.0
[3.5.2]: https://git.example.internal/tallowmere/web/compare/v3.5.1...v3.5.2
[3.5.1]: https://git.example.internal/tallowmere/web/compare/v3.5.0...v3.5.1
[3.5.0]: https://git.example.internal/tallowmere/web/releases/tag/v3.5.0
