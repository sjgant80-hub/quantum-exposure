# ADR-0007: Post-quantum key exchange for the sync channel

Status: accepted (2026-08-30)

## Context
The sync channel negotiates keys with ECDH over P-256 and signs handshakes with ECDSA.
Both fall to Shor's algorithm on a large enough quantum computer.

## Decision
Move the handshake to the X25519MLKEM768 hybrid group and sign with ML-DSA-65.
Keep SHA-256 and AES-256-GCM, which Grover only weakens by a margin we accept.

## Consequences
- Handshakes grow by about 1.1 KB.
- The RSA fallback for v1 clients is removed.
- Ed25519 device keys stay until the hardware supports ML-DSA.
