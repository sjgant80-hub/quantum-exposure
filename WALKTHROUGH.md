# The buyer walkthrough

Kept with the build, as the house rule asks: buyer personas open the live page cold, read every number and explainer,
and list every reason they would not buy. Every item is fixed or answered on the page.

## Walk 1 · 7 December 2026, after round 2's run and the first brochure

Five personas, each reading the live page and the files it links: a finance director (regulated, about 60 repositories),
a CTO/CISO (financial services), a chief operating officer (professional services), an owner-manager (25-person agency)
and a procurement and vendor-risk officer (public-sector supplier). **All five would not proceed.** 130 gaps between them;
the ones that mattered most:

| What they found | What changed on the page |
|---|---|
| The page said "people" wrote the blind test; CLAIMS.md says AI agents did | Said plainly: AI agents wrote and checked it, and the scanner has not yet been tested on real repositories scored by hand |
| The cost case set reading code against 78 rows, 74 of them service handshakes; rows could not be changed | Code compared with code: rows per repository is an input (measured default 4), services left out |
| The minutes per row, the one input that decides the result, had no source | The break-even minutes per row is shown beside the result |
| Every line read 16 times over four years; nobody does that | One inventory by default; later checks cover only the changed share of the code |
| A straw-man baseline: teams search first, or use a scanner | Said: put in the lines your people would actually read; keyword search and other scanners named, with what this adds |
| Costs left out of both sides were not said | Listed: set-up, any fee for help, fixing, and covering the misses |
| The 15 misses and the hand-derived hours were not disclosed | The misses are listed by kind; the hours are said to be derived from FS-ISAC's review rate |
| "Every lock" and "the discovery step the NCSC asks for" overclaimed | Withdrawn: it covers code and the services that code calls, the code part of NCSC discovery |
| The repository was never named; 78 rows read as code findings | Named (our own accounts vault); 4 code rows and 74 service rows split; 24 of the 27 RED said to be certificates |
| The first fixes are vendor servers the buyer cannot change | What a buyer can do: ask the vendor for a date, contract for it, choose a provider that offers it, or use a gateway |
| "78 → 56%" read as before and after | Receipts read "56% of 78", "21 of 26" |
| "See the map" led to four numbers | The full 78-row map is on the page |
| No command, prerequisites or warn-only start | The command, the GitHub Action pinned to a commit, warn-only first, Node and OpenSSL needs |
| The probe's outbound traffic, and the GitHub re-run beside "your code never leaves" | One handshake per service declared; the GitHub re-checks are for this public demonstration; the map is sensitive |
| Supplier facts missing | Named as not published yet: company number, address, insurance, certifications, support terms, references, pilot terms, disclosure policy, signed releases |
| Jargon (gene, seam, swap organ, head, trust-point, decoy, axis) | Explained in the words section; Q6's pass explained as "held AMBER, as its bar asks", not a proof |
| Pasting keys into a web page; only five file kinds | A warning not to paste real private keys; sixteen file kinds |
| sources.json still disagreed with the table on three primitives | Each records how it was settled before round 1's seal |

What only Simon can answer (left to him, never invented): the company number, registered address, insurance,
certifications, standard support terms, references, pilot terms and what an engagement delivers.

## Walk 2 · the finance director and the procurement officer re-read the fixed page

Both checked each of their earlier gaps against the live page. **Both moved from "would not proceed" to "would proceed
with questions".** Finance: 11 fixed, 5 answered, 5 open. Procurement: 9 fixed, 11 answered, 6 open. Twenty new gaps
between them, mostly minor. Fixed after walk 2:

- the gateway option was wrong (a gateway protects only the leg you control): removed
- the whole map now gives a vendor's lock as the vendor's change, an unreached service as "probe it again", and marks a
  strong cipher on a session whose key agreement can be recorded; the headline is said to count parts
- the calculator shows the first inventory apart from later checks, the break-even in rows as well as minutes, and the
  inputs it used; the day rate is said to be a contractor's (use a loaded staff cost for your own people); FS-ISAC's 400
  lines an hour is said to be a recommended ceiling for accurate review, not a measured speed; upkeep and training are
  listed as left out
- operations: report format, the gate never makes a network call (only the full run probes, public addresses written in
  the code), GitHub-hosted runners are GitHub's machines, Node 24 LTS named as untested
- "stopped at the door" now says "a lock it recognises"; the misses are counted by colour (5 RED, 6 AMBER, 4 GREEN);
  round 1 is 61% (the claims file rounds down); "the brief", "classifier" and "ledger" explained; why 2 years for a
  key that does not expire; the README no longer says it finds every lock, and pins the Action to a commit

Still open, and Simon's to answer: the supplier's company details, insurance, certifications, standard support and pilot
terms, a disclosure policy and signed releases, what an engagement delivers, and a mention of this product on the
supplier site. Sealed wording that cannot change without a new seal: Q2's title says "someone"; the page says AI agents.

## Walk 3 · 8 December 2026, after round 3's run

Two personas (a CISO at a UK financial firm; a procurement and risk lead) read the live page cold and checked every
statement about the blind tests against `data/run.json` and `CLAIMS.md` at the run commit `962f424`. Both: **yes, with
questions.** Every number and verdict matched the record; nothing invented. What they found, and what changed:

- The claims file promised a score per slice; the run tool recorded totals only. Now `data/slices.json` gives each slice,
  scored again from the sealed files (a test checks it adds up to the recorded totals), and the page shows it.
- The blueprint said six rule sets; the sealed scanner has eight. Fixed.
- "Both clear the bar": the decoys sat exactly on it (18 of 20 is 90%). Said plainly now. Round 2 also read a lock as safe.
- "Blind": blind to the files, not to their kinds (the public brief names them). Said on the page; CLAIMS.md lists the rest.
- "A lock it cannot place is AMBER": a kind of file it does not read gives no row at all. Said where it was claimed.
- "It reads uses, not words": it still slips (2 of 20 decoys). Said.
- Added: how sure the numbers are (about 91% to 97% for 181 of 190; twenty decoys cannot pin a false-alarm rate), the
  severity of the 9 misses (5 RED, 1 AMBER, 3 GREEN), the seen scores, how to re-score the blind set yourself, the push log
  as the time evidence, the failed claim named in the status line and on its tile, and what "read as safe" means.
- Open, as both said: no test yet on real code labelled by a person.
