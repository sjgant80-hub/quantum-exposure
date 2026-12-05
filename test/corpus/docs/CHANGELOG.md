# Changelog

## 3.0.0 - 2026-09-14
### Security
- Removed RSA-1024 signing keys; all tokens are now issued by the new key service.
- ETags no longer use MD5. The `md5` column in `uploads` stays read-only for one release.
- Dropped `node-forge` and `crypto-js` from the dependencies.
- SHA-1 fingerprints are no longer shown on the account page.

## 2.7.3 - 2026-05-02
### Fixed
- The "AES-256 encrypted" badge now only shows when encryption at rest is on.
- Typo in the TLS troubleshooting guide.
- DES-era import path removed from the docs.
