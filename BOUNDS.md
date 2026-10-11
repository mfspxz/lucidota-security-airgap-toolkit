# BOUNDS — airgap-toolkit (sec-003)

**Date:** 2026-10-10 (brutal-audit R-2). Printable, numbered, hashed chunks
for sneakernet/QR transport.

## What this crate catches

- Chunk splice across exports (A7): inconsistent headers rejected.
- Truncation / missing chunks (A8): `MissingChunk`, no partial reassembly.
- Per-chunk corruption, whole-payload hash mismatch, duplicate chunks.
- Shuffled chunk STRINGS (indices intact): reassembled correctly by design.
- Anything wrong → fail closed, no partial output returned.

## Known gap (F-RT3, found 2026-10-10, re-attack wave lane 2)

- **Index permutation is NOT caught:** the per-chunk BLAKE3 covers the raw
  bytes only, not the header index. Rewriting embedded `i/total` indices and
  recomputing the unkeyed payload hash yields an "internally-consistent" set
  that imports cleanly with a corrupted payload. The old "Reordering caught"
  bullet was wrong and has been removed. Fix direction: bind the index into
  the per-chunk hash. Until fixed, treat adversarial transport as requiring
  the out-of-band signature layer (see residual below).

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
