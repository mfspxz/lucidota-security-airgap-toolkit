# BOUNDS — airgap-toolkit (sec-003)

**Date:** 2026-10-10 (brutal-audit R-2). Printable, numbered, hashed chunks
for sneakernet/QR transport.

## What this crate catches

- Chunk splice across exports (A7): inconsistent headers rejected.
- Truncation / missing chunks (A8): `MissingChunk`, no partial reassembly.
- Per-chunk corruption, whole-payload hash mismatch, duplicate chunks.
- Shuffled chunk STRINGS (indices intact): reassembled correctly by design.
- Index permutation / rewritten headers: CAUGHT (F-RT3 fix 2026-10-10) —
  the per-chunk tag binds the full header (name, index, total, payload hash)
  to the raw bytes; permuted or re-typed indices fail with
  `ChunkHashMismatch`.
- Anything wrong → fail closed, no partial output returned.

## Known gap (F-RT3, found 2026-10-10, re-attack wave lane 2) — FIXED 2026-10-10 (fix lane)

- ~~Index permutation is NOT caught~~ — fixed: the per-chunk tag is now
  `BLAKE3("AIRGAP1-chunk-v2" || name || index u64 LE || total u64 LE ||
  payload_hash || raw)` (`src/lib.rs::chunk_tag`), binding the full header
  to the raw bytes. Rewriting embedded `i/total` indices now invalidates the
  tag line and import fails closed with `ChunkHashMismatch` (probe a7 HELD,
  re-attack wave 17/17 green). The "Reordering caught" bullet is reinstated
  above: a permuted-index set no longer imports.
- Wire-format consequence: exports made BEFORE this fix (tag = BLAKE3(raw)
  only) are REJECTED by the new verifier. Re-export with the new code to
  migrate. This is deliberate: silently accepting both tag schemes would
  re-open the bypass (an attacker could ship old-scheme tags).
- Scope: CLASS CLOSED 2026-10-11 (brutal-audit round 3 lane 1): fresh
  adversarial wave with a scheme-knowing attacker (recomputed v2 tags on
  permuted indices, cross-export splice, tag truncation/extension,
  total-field manipulation, name collision) — all HELD; original
  reproducer replays fail-closed; independent sampling sweep 200/200
  fail-closed. Falsification seq 262 (`kind=class-closure`), 4 policy
  gates evidenced. No bypass found.

## What it does NOT catch (documented residuals)

- **No authentication:** chunks are integrity-checked (BLAKE3), not signed.
  An internally-consistent chunk set that is NOT the original export imports
  cleanly. If the transport is adversarial (not just lossy), layer signing
  on top — out of scope here.
- **Human handling errors:** wrong chunk order typed by hand is caught, but
  the crate cannot verify the human transcribed the right export.
- **Chunk-count/size side channel:** the number and size of chunks leak the
  approximate payload size.

## UNKNOWN (R-11)

- QR-code error-correction interaction: untested; the chunk size default
  (800 bytes) is QR-friendly by estimate, not by measurement.
