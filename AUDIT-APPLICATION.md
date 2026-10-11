# AUDIT-APPLICATION — airgap-toolkit (sec-003)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## R-1 (instance-only fix claims; one book)
**Applied (fix lane, 2026-10-10).** F-RT3 fix-verification:
`compute/falsification.jsonl` seq 259 (`kind=fix-verification`,
`class_scope=instance-only`), linking probe
`redteam/tests/reattack_wave2.rs::w2_a7_airgap_splice_mutated` and the
seq-258 defect entry (`kind=claim-supersede`). Scope is INSTANCE-ONLY:
class closure needs a fresh adversarial wave (not this lane). Original
A7 instance receipt preserved untouched.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches (splice, truncation, reorder,
per-chunk and whole-payload corruption — all fail closed, zero partial
output) vs residuals (NO authentication — internally-consistent-but-forged
chunk sets import cleanly; layer signing on top for adversarial transports;
human handling; size side-channel).

## R-3 (out-of-band head)
N/A — no hash-chained log. Marker in `oob-heads/airgap-toolkit.json`.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Backlog empty.

## R-5 (signature games best-effort)
N/A — chunk hashing is integrity verification, not a denylist game.

## R-6 (detector + consumer + gate)
**Applied (verified, not changed).** Every verification is a gate:
`import_armored` returns `Err` on any inconsistency and yields NO partial
reassembly. There is no advisory-only check in this crate — the R-6
positive example for a pure-verification library.

## R-7 (property vs change-detection tests)
**Partially applied.** Policy in `TEST-POLICY.md`. This repo's 9 tests are
property tests over `import_armored` (splice/truncation/corruption rejected).
Individual `// PROPERTY:` annotation is a LOW backlog item; no expectation
rewritten.

## R-8 (honest signing / unsigned provenance)
**Applied (documentation).** The crate does NOT sign chunks; BOUNDS.md now
states this explicitly so the integrity checks are never misread as
authentication (the R-8 "declare honestly-unsigned" option).

## R-9 (frozen schemas)
N/A — `AirgapError` is a closed enum; no claim log.

## R-10 (record in the same motion)
N/A — pure computation; no event log. (Import failures are returned, not
logged — fail-closed API.)

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: QR error-correction interaction untested; 800-byte default is
an estimate.

## R-12 (no unsourced footnotes)
**Applied.** "QR-friendly" was an unsourced-sounding claim — now qualified
in BOUNDS.md as an estimate, not a measurement.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10, fix lane)
`cargo test -p airgap-toolkit`: 12 passed, 0 failed (9 lib + 3 organelle).
`cargo test -p redteam --test reattack_wave2`: 17 passed, 0 failed
(15 HELD, 1 RESIDUAL-CONFIRMED, 1 FINDING-CONFIRMED; probe a7 HELD).

## F-RT3 fix lane (2026-10-10, brutal-audit rollout round 2)
`src/lib.rs::chunk_tag` — per-chunk tag binds the full header
(`AIRGAP1-chunk-v2` domain, name, index u64 LE, total u64 LE, payload hash,
raw bytes); `import_armored` verifies the tag against the chunk's own
header. Index permutation now fails closed with `ChunkHashMismatch`.
Wire format v2: pre-fix exports are rejected by the new verifier
(re-export to migrate). Also fixed in this lane: pre-existing organelle
test compile break (`CallOk` no longer indexable — use `.output`), and the
`forged_payload_hash` test now expects `ChunkHashMismatch` (header forgery
is caught at the tag line, before reassembly).

## Wont-fix list (R-4)
None. No standing findings.

## Re-attack wave, lane 2 (2026-10-10, brutal-audit rollout round 2) — F-RT3
`redteam/tests/reattack_wave2.rs::w2_a7_airgap_splice_mutated` found a
class-level bypass of the A7 "reordering caught" claim: permuting the
embedded chunk indices (2,1,0,3) and recomputing the unkeyed payload hash
imports cleanly with a corrupted payload (per-chunk hash does not bind the
header index). Filed HIGH: dogfood/_product-defects.md;
falsification.jsonl seq 258 (kind=claim-supersede; A7 original instance —
cross-export splice → InconsistentHeader — still holds, receipt preserved).
Probe pins the gap (panics BYPASSED; panics "F-RT3 appears FIXED" if behavior
changes). BOUNDS.md corrected in the same motion (R-10): the "Reordering
caught" bullet removed, F-RT3 gap section added. Fix direction (not applied
in this lane): bind index into chunk hash.
