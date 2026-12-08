**Live: https://sjgant80-hub.github.io/quantum-exposure/**

# The Quantum Map

Which of our locks would a quantum computer open? A future quantum computer breaks one kind of lock: public-key
cryptography built on factoring or the discrete logarithm (RSA, Diffie-Hellman, and every elliptic curve, Ed25519 and
X25519 included). Hashes, AES and the new post-quantum schemes survive. This repository reads code and the services it
calls, finds the locks it knows (95% of the planted uses on its round-3 blind test; it read one lock as safe, which fails its own bar), sorts each into GREEN (survives), RED (broken) or AMBER (check it), on three separate questions (can it be
changed unseen, faked, or read), and orders the fixes by what can be recorded today and read later.

It measures the boundary too: every outside service the code calls is sent one real TLS handshake that offers the
post-quantum hybrid (X25519MLKEM768) first, and what the service agrees is recorded.

## What is here

| | |
| --- | --- |
| `src/primitives.mjs` | the table: one ruling for each of 70 kinds of lock, with the reason and the fix |
| `src/detect.mjs` | the scanner: reads code for crypto calls (not words) and the hosts it calls |
| `src/boundary.mjs` | reads a TLS handshake: the key agreement, the cipher, the certificate |
| `src/triage.mjs` | the order: years of secrecy per kind of data × whether it can be recorded today |
| `src/map.mjs` | the map: one row per lock, the headline from the rows, a hash-chained record, the gate |
| `src/agility.mjs` | the swap list: each lock a system uses named in one place, so a broken one is one change away |
| `src/claims.mjs` | the claims, registered and sealed before the run |
| `tools/` | the hands: scan a folder, probe a host, prove the post-quantum suite, make the sealed run, gate a build |
| `action.yml` | the gate as a GitHub Action for any repository |

## Use it

```
node tools/scan.mjs <folder>                  # the locks it finds in a repository, and the hosts it calls
node tools/probe.mjs <host> [<host> ...]      # what each host's TLS handshake agrees (needs OpenSSL 3.5+)
node tools/agility.mjs                        # ML-KEM-768, ML-DSA-65, SLH-DSA and AES-256-GCM, on this machine
node tools/gate.mjs <folder>                  # fail on a new RED lock (accept one in data/accepted.json, with a reason)
```

As a GitHub Action:

```yaml
- uses: sjgant80-hub/quantum-exposure@<commit>   # pin to a commit you have read
  with: { path: '.', skip: 'test/' }               # accepted: defaults to <path>/data/accepted.json
```

**On day one the gate flags its own pin.** A commit id is a SHA-1 (git's object name), and the gate reports every lock
resting on SHA-1. Pinning an action by commit is still what GitHub's hardening guide advises, so write the pin into your
accepted list with its reason, in `data/accepted.json`:

```json
[{ "path": ".github/workflows/quantum.yml", "primitive": "git-sha1", "why": "GitHub Actions pinned by commit id, as GitHub's hardening guide advises" }]
```

Every accepted entry needs a reason of at least ten characters, and covers that one file and that one lock.

## How it is held to itself

The claims (`CLAIMS.md`) and every file that can change a result (`src/`, `tools/`, the blind test files) are sealed in
`SEAL.json` before the run. CI checks nothing sealed has changed, runs the tests, runs the quantum gate on this
repository, and runs a mutation gate on every kernel that must be CLEAN with the counts in `data/gates.json`.

Sources: NIST FIPS 203, 204, 205; NIST IR 8547 (final, 2026); RFC 10024; RFC 6151; OpenSSL 3.5 notes. Checked
5 December 2026 (`data/sources.json`).

Built by Kar. MIT licence, holder Simon Gant. Supplied by AI Native Solutions. Powered by the Konomi architecture,
created by Thomas Frumkin.
