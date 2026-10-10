# airgap-toolkit (sec-003) — organelle mapping decisions

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 259 lines)

| Unit | Source | Organelle op(s) | Decision |
|---|---|---|---|
| Armor a payload into numbered, hashed, printable chunks (QR/sneakernet friendly) | `export_armored` | `export` | **Bespoke** (`at`). Justification: the AIRGAP1 wire protocol — magic bytes, `name index/total payload_hash` headers, per-chunk BLAKE3, base64 at 64-col — is a domain protocol, not a generic transform. `ref-text-transform` does generic text operations with no protocol semantics; adopting it would lose the chunk-ordering and hashing guarantees. |
| Verify and reassemble chunks, fail-closed (magic, order, per-chunk hash, count, payload hash — any failure yields NO partial output) | `import_armored` | `import` | **Bespoke** (`at`). Justification: `ref-file-cas` stores blobs by content hash; this MOVES bytes across an air gap with ordered, per-chunk verification. `ref-hash-seal`'s seal/verify is a standalone attestation op; here hash verification is embedded protocol logic (the fail-closed ordering — verify EVERYTHING before returning anything — is the capability). Different computation. |

## Why one organelle, not two

`export` and `import` are two directions of one indivisible protocol: they
share the AIRGAP1 wire format, the BLAKE3 chunk hashing, and the
fail-closed verification ordering. Splitting them would duplicate the
protocol definition across two manifests. One organelle (`at`), two
ReadOnly ops.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-text-transform`: generic text ops; no protocol, no hashing, no
  fail-closed reassembly. Different computation.
- `ref-file-cas`: content-addressed storage; this is ordered armored
  transport. Different computation.
- `ref-hash-seal`: standalone seal/verify attestation; import's hash checks
  are embedded in a chunk protocol. Different computation.
- `ref-json-validate`, `ref-kv-store`, `ref-ledger-append`, `ref-notify`,
  `ref-time-oracle`, `ref-geo-point`, `ref-http-fetch`, `ref-scrape-extract`,
  `ref-model-call`: no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Deliberate exclusions

- `DEFAULT_CHUNK_BYTES` (800) is a constant, not a callable capability —
  exposed as the `chunk_bytes` input default, not an op. Recorded so the
  omission is visible.

## Execution facts

- ReadOnly, Proven (pure deterministic transform; import fully verifies).
- No fs, no network, no secrets. Stateless: suspend = no-op, kill = drop.
- Envelope: 1 cpu / 256 MB / 120 s wall-time (large payloads chunk slowly).
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
- Red-team coverage: A7 (chunk splice across exports) and A8 (truncation)
  pin the fail-closed import behavior — see `redteam` (sec-014).
