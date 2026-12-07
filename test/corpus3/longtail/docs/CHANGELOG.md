# Changelog

All notable changes to the Quillpost Mail client are listed here.

## 3.2.0

- Settings: the "Encryption" dropdown now shows plain-language names instead of
  identifiers such as AES-256 or RSA-2048.
- Fixed a typo in the help text that said "SHA-1 is secure".
- Docs: added a glossary entry explaining what MD5 and SHA-256 checksums are.
- The old "Blowfish" label in the import dialog was removed.

## 3.1.4

- Release notes: we used to publish an MD5 next to each download. The download
  page now lists the file size only; checksums moved to the support wiki.
- Renamed the CSS class `.sig-ed25519` to `.sig-badge` (cosmetic).
- Translated "Elliptic curve" and "Diffie-Hellman" in the glossary (fr, de).

## 3.1.0

- New onboarding tour. The tour mentions TLS and PGP in one slide; no behaviour
  change.
- Removed the unused `hmac_sha1_label` string from the language files.
