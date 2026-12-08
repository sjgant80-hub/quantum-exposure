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

## Round 3: registered after round 2 failed Q2 narrowly, before the scanner changed

**What round 2 found.** The sealed run of 7 December 2026 (seal commit `8ce5717`) passed Q1 and Q3 to Q8 and failed Q2
by one point: the scanner found 125 of 140 planted uses (89%, bar 90%), reported 1 planted RED use as GREEN (an SSH key
exchange list that offers a post-quantum hybrid, whose answer key also listed the classic half of the hybrid's name)
and left 14 of 15 decoy files clean (a Makefile variable holding a list of banned tool names was read as a command).
That run stays on the record as it came out, and on the page in red.

**What round 3 changes, and in what order.**
1. A third blind corpus, `test/corpus3/`, in four slices: application code in mainstream languages; operations, build
   and configuration; less common languages; and the other shapes trust takes in a repository (lockfiles, checksum
   files, templates, notebooks, settings files). Each slice is written by one agent and checked by a second,
   adversarial agent; then one judge reads all four slices and makes the same construct carry the same label
   everywhere; then, because those checks changed almost nothing, one more agent per slice labelled every file again
   from scratch before opening the answer key, and settled each difference by the brief. Two model families wrote the
   slices, so the files do not all carry one writer's habits. None of these
   agents saw the scanner, the earlier corpora or the run record. The corpus holds 118 files with 190 planted uses and
   20 decoy files: application code 30 files and 48 uses, operations 28 and 48, less common languages 29 and 47, other
   shapes 31 and 47, each slice with 5 decoys. Its files and answer key are committed and pushed
   **before any change to the scanner**, so GitHub's clock shows the corpus came first. The scanner's author does not
   open it before the run.
2. The writers' brief settled, before any file was written, the three labelling questions round 2 left open: a TLS or
   SSH key exchange list that offers a post-quantum hybrid is one post-quantum entry, its classic fallbacks are not
   listed separately, and the classic half of a hybrid's name is not listed; a private key counts as a key in the
   repository only when it sits in a repository file or is loaded from a path inside the repository; a server, proxy,
   VPN or database configuration that loads a certificate is a classic certificate use.
3. The scanner is then improved using round 1's and round 2's corpora, both now seen, and training material only.
4. The kernels, tools, all three corpora and this file are sealed again, and the sealed run is made on `test/corpus3/`.

**The bars are unchanged.** Q2 is judged on `test/corpus3/` with the same bars: at least 90% of planted uses found, no
planted RED or AMBER use reported as GREEN, at least 90% of decoy files clean. Q1 and Q3 to Q8 are judged again as
written above. The scanner's scores on round 1's and round 2's corpora after the changes are recorded too, labelled as
seen: they are not evidence and are not judged. The score on each of the four slices is reported; only the total is
judged.

**What the scanner's author knew.** The scanner's author wrote the brief the writers worked from, including the list of
what each slice covers (kinds of file, languages and libraries), and that brief is public. The files and their answer
key were written by the agents and are not opened by the scanner's author before the run. One writer saved its slice one
folder too high; the scanner's author moved those files into their folder unread and, in doing so, saw that slice's
folder and file names (not their contents or labels); and when the corpus was committed, a status line showed the
scanner's author the names of two files of the application slice. Merging the four answer keys was done by a script
that printed counts only. The agents who then improved the rule modules worked in copies of the repository with the
corpus deleted from them; the first status line each of them ran listed the corpus's file paths as deleted files (names
only; none opened a file). Before the seal, the scanner was also tried on a practice corpus: 90 files written by four
more agents from the same brief, who saw neither the scanner nor this corpus. It was training material only: what it
showed was fixed, and its score is not evidence and is not recorded as a result. So the improvements made before the seal may aim at the kinds of code the brief names; they cannot aim at
the files.

**What round 3 cannot show.** It is still a corpus written by language models, now two families of them and four
slices. It covers more kinds of file than round 2, so its score is not directly comparable with round 2's. A set of real
repositories, labelled by a person, remains the honest test after this one and has not been made.

## Round 4: real repositories, registered after round 3 failed Q2 on one lock, before the scanner changed

**What round 3 found.** The sealed run of 8 December 2026 (seal commit `6a775fe`) passed Q1 and Q3 to Q8 and failed Q2:
the scanner found 181 of 190 planted uses (95%) and left 18 of 20 decoy files clean (90%), both at or above the bars,
but reported one planted RED use as GREEN: a Rust lockfile whose crates are pinned by SHA-256, one of them taken from
git and pinned by its SHA-1 commit id. That run stays on the record as it came out, and on the page in red.

**What round 4 changes, and in what order.**
1. The fourth corpus, `test/corpus4/`, is real code. Four agents, one per slice (application code; operations and
   configuration; less common languages; other shapes), each chose public GitHub repositories with permissive
   licences, pinned each at a commit, and chose files from them two ways: files that hold cryptographic uses, found by
   reading the repository; and control files chosen by a rule, not by eye (in each repository, the readable files whose
   paths have the smallest SHA-256). Each agent labelled every file it chose, with the line of each use; a second agent
   per slice labelled every file again before opening the first one's answer key and settled each difference; one judge
   then made the same construct carry the same label across all four slices. None of these agents saw the scanner, the
   earlier corpora or the run record; the order of each relabeller's tool calls shows it wrote its own labels before it
   opened the first answer key. The corpus holds 123 files from 15 repositories, with 198 uses and 27 decoy files (real
   files with no use); 30 of the files are controls chosen by the hash rule. Application code: 4 repositories, 32 files,
   53 uses; operations: 3, 29, 42; less common languages: 4, 31, 53; other shapes: 4, 31, 50. The relabellers changed 2
   entries and the judge 10.
2. The code itself is not copied into this repository. `test/corpus4/manifest.json` names each file by repository,
   commit and path, with the SHA-256 of its bytes; `test/corpus4/expected.json` is the answer key. The run fetches each
   file at its pinned commit and refuses any file whose bytes do not match. Anyone can fetch the same files.
3. The manifest and answer key are committed and pushed **before any change to the scanner**. The scanner's author does
   not open the fetched files or the answer key before the run.
4. The scanner is then improved using rounds 1 to 3's corpora, all now seen, and training material only.
5. The kernels, tools, all four corpora and this file are sealed again, and the sealed run is made on `test/corpus4/`.

**The bars are unchanged.** Q2 is judged on `test/corpus4/` with the same bars: at least 90% of uses found, no RED or
AMBER use reported as GREEN, at least 90% of decoy files clean. Here a decoy is a real file with no use in it (most of
them are the control files). Q1 and Q3 to Q8 are judged again as written above. The scores on rounds 1 to 3's corpora
after the changes are recorded too, labelled as seen. The score on each slice and each repository is reported; only
the total is judged.

**What round 4 cannot show.** The code is real, but its labels are by AI agents, not by a person: every label names its
lines, so any person can check any label against the pinned file. The repositories are public, so the language models
involved, the scanner's author among them, may have read some of this code in their training; none of them was shown
these files with this scanner. The files were chosen by agents reading the repositories, so uses that are hard to see
by reading may be under-counted; the control files are the part not chosen by eye. A person labelling real
repositories remains the test after this one.
