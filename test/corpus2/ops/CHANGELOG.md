# Changelog — ops repository

All notable changes to the infrastructure configs in this repository.
Format loosely follows Keep a Changelog; dates are deploy dates (UTC).

## [2026.11.2] — 2026-11-21

### Changed
- API edge now offers the X25519MLKEM768 hybrid group first (nginx 1.27 +
  OpenSSL 3.5 on the edge nodes). Plain X25519 kept as fallback for now.
- SSH baseline: key exchange restricted to the ML-KEM and sntrup761 hybrids;
  OpenSSH 9.9 is now the minimum on every managed host.

### Removed
- Dropped the last RSA-2048 leaf from the payments namespace (now RSA-3072
  until the card-network terminator is replaced).

## [2026.10.1] — 2026-10-08

### Security
- Replaced `md5sum` verification in three Dockerfiles with SHA-256 checks.
  The scanner SDK image still has an MD5 check because upstream publishes
  nothing else; tracked in INFRA-388.
- HAProxy no longer offers RC4 or 3DES suites (they were already disabled on
  the nginx side). TLS 1.0 and 1.1 removed everywhere.
- Rotated the WireGuard keys on vpn-gw01 after the laptop loss in September.

### Added
- Session-recording MAC key (KMS, HMAC) for the bastion module.
- PQ signing keys (ML-DSA-65, SLH-DSA) in the signing module for the firmware
  pipeline trial.

## [2026.08.0] — 2026-08-14

### Changed
- Release artifacts are now checksummed with SHA-512 and the checksum file is
  signed with the release PGP key, instead of per-file SHA-1 sums.
- Deploy keys: ECDSA by default; no new RSA deploy keys.

### Deprecated
- The Leeds branch IKEv1 tunnel (3DES / SHA-1 / modp1024). To be removed when
  the replacement firewall lands (INFRA-412).
