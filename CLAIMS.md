# The Quantum Map: the claims, registered before the sealed run

This file is committed, with the seal (`SEAL.json`), before the run is made. The seal freezes the code that judges
(`src/`), the tools that measure (`tools/`), the blind test files (`test/corpus/`) and this file. The verdicts are worked
out by `src/claims.mjs` from the recorded run, and its bars are the bars below. A claim that fails stays on the page,
failed, in red. No bar is moved after the run.

## What is measured

The smallest seal first, as the brief asks: one repository and every outside host its code calls.

- **The repository:** konomium-vault, the estate's encrypted accounts vault. It holds financial records, so its data is
  scored as `financial` (ten years: UK records are kept six years and stay sensitive after).
- **Its boundary:** every outside host its code calls, each probed on the day with one real TLS handshake that offers
  the post-quantum hybrid (X25519MLKEM768) first. What the host agrees is recorded as it came back.
- **The scanner's honesty:** a blind set of planted files, written by someone who never saw the scanner, with its answer
  key. The scanner is scored on it only in this run.

## The claims

**Q1 · The classifier says what the brief says.** Every primitive the brief names is ruled as the brief rules it: RSA,
DSA, DH, ECDSA, ECDH, P-256, secp256k1, Ed25519, X25519, SHA-1 and MD5 RED; SHA-256/384/512, SHA-3, AES-256,
HMAC-SHA256, ML-KEM, ML-DSA and SLH-DSA GREEN; AES-128, the one-way seam and anything unknown AMBER.

**Q2 · It finds what was planted by someone who never saw it.** On the blind files: at least 90% of planted uses found
(by primitive, counting names of the same thing, such as an RSA signature found as RSA); no planted RED or AMBER use
reported as GREEN; at least 90% of the decoy files left clean. How many also have the right axis is reported, not barred.

**Q3 · The boundary is measured, not assumed.** Every outside host the repository calls was probed on the day, and every
host not reached is AMBER, never GREEN.

**Q4 · The map is one ledger a browser re-derives.** Every row of the map is hashed with the one before it, and
re-deriving the chain gives the recorded head.

**Q5 · The headline is worked out, not typed.** The counts and the sentence on the page are what the code gives from
the rows.

**Q6 · The seam is settled, not assumed.** The one-way seam is AMBER unless its own sealed run is recorded as passed. It
is never GREEN on faith.

**Q7 · Post-quantum works here, today.** On this machine, ML-KEM-768 agrees one secret on both sides, an ML-DSA-65
signature verifies and a changed message does not, and the agility organ refuses a RED gene that has no end date.

**Q8 · It stands at the gate.** The gate passes this repository's own code and fails when a RED use is planted in it.

## Choices made before the run, and why

- **AES-128 is AMBER by policy, not because it is broken.** NIST says AES-128 stays secure for decades and that Grover's
  algorithm gives little real advantage against it. The brief holds secrets meant to last to AES-256, so AES-128 is AMBER:
  verify it, and move long-lived secrets. AES-192 is GREEN (NIST security category 3).
- **HMAC-MD5 and HMAC-SHA1 are AMBER.** Neither is practically broken as a MAC (RFC 6151), but both carry a broken hash.
- **A host's certificate is RED on identity, and scored 0 for harvest.** A signature is checked live; a forged one later
  does not reopen a session that was recorded. What can be harvested is the key exchange.
- **Years of secrecy per kind of data** are fixed in `src/triage.mjs` before the run, each with its reason.

## What is not claimed

One sealed run is one repository, its hosts, on one day. A host can change what it agrees tomorrow. The scanner reads
code; it cannot see what a library does at run time, what a hosted service does behind its door, or which key exchange a
client that is not this machine's will offer. Every number here is the repository's own measurement; no outside party has
re-run it yet.

## Round 2: registered after round 1 failed Q2, before the scanner changed

**What round 1 found.** The sealed run of 5 December 2026 (seal commit `0a98caa`) passed Q1 and Q3 to Q8 and failed Q2:
the scanner found 78 of 128 planted uses (60%, bar 90%), and reported 4 planted RED or AMBER uses as GREEN. It read
JavaScript well and most else badly (shell, configuration, Python's `hmac`, Go, Rust, manifests). That run stays on the
record as it came out, and on the page in red.

**What round 2 changes, and in what order.**
1. A second blind corpus, `test/corpus2/`, is written and checked by agents that never see the scanner, round 1's corpus
   or the run record: three writers (web code, other languages, operations and configuration) and one adversarial checker
   each. Its files and answer key are committed and pushed **before any change to the scanner**, so GitHub's clock shows
   the corpus came first. The scanner's author does not open it before the run.
2. The scanner is then improved using round 1's corpus, which is now seen and is training material, nothing more.
3. The kernels, tools, both corpora and this file are sealed again, and the sealed run is made on `test/corpus2/`.

**The bars are unchanged.** Q2 is judged on `test/corpus2/` with the same bars: at least 90% of planted uses found, no
planted RED or AMBER use reported as GREEN, at least 90% of decoy files clean. Q1 and Q3 to Q8 are judged again as
written above. The scanner's score on round 1's corpus after the changes is recorded too, labelled as seen: it is not
evidence and is not judged.

**What round 2 cannot show.** A corpus written by language models has their habits; a real codebase has others. Passing
round 2 means the scanner reads the kinds of code these writers produce, not every codebase. A round 3 on real
repositories, scored by hand, would be the next honest test.

**Added before the round-2 seal: a red-team round.** After the five rule modules were written, three more agents wrote
fresh code and decoy files of their own (never round 2's corpus, never round 1's) and reported where the scanner went
wrong: 22 of their 40 decoy files drew hits (round 1's rules read strings, other languages and docs as uses), and a
handful of uses were missed or mislabelled. Those faults were fixed and their cases became tests. The red team's files
are not part of any score. One labelling choice was settled then, in line with this file's own definition: a TLS
group list that offers an ML-KEM hybrid is a post-quantum offer (`tls-pq-hybrid`), even with a classic fallback beside
it; round 1's answer key had listed `tls-classic` too for one such file, so the seen score on round 1 counts it missed.
