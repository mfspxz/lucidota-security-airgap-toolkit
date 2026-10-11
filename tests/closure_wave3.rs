//! BRUTAL-AUDIT rollout round 3, lane 1 — F-RT3 CLASS CLOSURE wave.
//!
//! The F-RT3 fix (airgap-toolkit `2c02616`, falsification seq 259) made the
//! per-chunk tag bind the full header (name, index, total, payload hash).
//! This wave attacks with a SCHEME-KNOWING adversary: the tag construction
//! is public (unkeyed BLAKE3), so the attacker recomputes valid v2 tags for
//! every forged chunk. The class claim under test: any header/content
//! manipulation that does NOT re-forge the entire consistent set fails
//! closed. The honest residual (BOUNDS.md): a forger who recomputes the
//! whole set (headers + tags + payload hash) can still import cleanly —
//! tags are integrity, not authentication.
//!
//! Probes: (a) recomputed tags on permuted indices; (b) cross-export
//! cut-and-paste with valid tags; (c) tag truncation/extension;
//! (d) total-field manipulation; (e) name collision across exports.
//! Plus: original F-RT3 reproducer replay (gate 1), a full-forgery residual
//! demonstration, and a randomized independent-sampling sweep (gate 4).

use airgap_toolkit::{export_armored, import_armored, AirgapError};
use base64::prelude::*;

const DOMAIN: &[u8] = b"AIRGAP1-chunk-v2\x00";

/// Attacker's independent reimplementation of the v2 tag (scheme-knowing).
fn v2_tag(name: &str, index: usize, total: usize, payload_hash: &str, raw: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(DOMAIN);
    h.update(name.as_bytes());
    h.update(b"\x00");
    h.update(&(index as u64).to_le_bytes());
    h.update(&(total as u64).to_le_bytes());
    h.update(payload_hash.as_bytes());
    h.update(b"\x00");
    h.update(raw);
    h.finalize().to_hex().to_string()
}

fn b3hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

struct Parsed {
    _name: String,
    _idx: usize,
    _tot: usize,
    ph: String,
    raw: Vec<u8>,
}

fn parse_chunk(c: &str) -> Parsed {
    let lines: Vec<&str> = c.lines().collect();
    let h: Vec<&str> = lines[0].split_whitespace().collect();
    let (i, t) = h[2]
        .split_once('/')
        .map(|(a, b)| (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap()))
        .unwrap();
    let b64: String = lines[1..lines.len() - 1].concat();
    Parsed {
        _name: h[1].to_string(),
        _idx: i,
        _tot: t,
        ph: h[3].to_string(),
        raw: BASE64_STANDARD.decode(&b64).unwrap(),
    }
}

/// Rebuild a chunk string with attacker-chosen header fields and a
/// freshly computed v2 tag (scheme-knowing forgery primitive).
fn forge_chunk(name: &str, idx: usize, tot: usize, ph: &str, raw: &[u8]) -> String {
    let b64 = BASE64_STANDARD.encode(raw);
    let tag = v2_tag(name, idx, tot, ph, raw);
    let mut s = format!("AIRGAP1 {} {}/{} {}\n", name, idx, tot, ph);
    for w in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(w).unwrap());
        s.push('\n');
    }
    s.push_str(&tag);
    s
}

fn payload(n: usize) -> Vec<u8> {
    (0u32..n as u32).map(|i| (i % 251) as u8).collect()
}

// ---------------------------------------------------------------------------
// Gate 1: original F-RT3 reproducer replayed against the fixed verifier.
// The original attacker rewrote i/total and recomputed the v1-style tag
// (BLAKE3 of raw bytes only) plus the payload hash. On v2 code the tag line
// no longer matches -> ChunkHashMismatch, fail closed.
// ---------------------------------------------------------------------------
#[test]
fn gate1_original_reproducer_fails_closed() {
    let t = export_armored("t", b"0123456789abcdef0123456789abcdef", 8);
    assert_eq!(t.len(), 4);
    let mut raws: Vec<Vec<u8>> = Vec::new();
    for ch in &t {
        raws.push(parse_chunk(ch).raw);
    }
    let perm = [2usize, 1, 0, 3];
    let mut corrupted = Vec::new();
    for &p in &perm {
        corrupted.extend_from_slice(&raws[p]);
    }
    let new_ph = b3hex(&corrupted);
    // v1-style forgery: tag = BLAKE3(raw) only, exactly as the original attack.
    let evil: Vec<String> = perm
        .iter()
        .enumerate()
        .map(|(pos, &src)| {
            let b64 = BASE64_STANDARD.encode(&raws[src]);
            let v1_tag = b3hex(&raws[src]);
            format!("AIRGAP1 t {}/4 {}\n{}\n{}", pos, new_ph, b64, v1_tag)
        })
        .collect();
    let err = import_armored(&evil).unwrap_err();
    println!("GATE1 original reproducer -> {:?}", err);
    assert!(
        matches!(err, AirgapError::ChunkHashMismatch(_)),
        "HELD: original F-RT3 reproducer must fail closed on v2 code"
    );
}

// ---------------------------------------------------------------------------
// Probe (a): SCHEME-KNOWING index permutation — the attacker recomputes
// valid v2 tags for the permuted indices (fresh BLAKE3, correct domain
// separator, reordered index/total) but keeps the ORIGINAL payload hash.
// The tags verify; reassembly is corrupted; the whole-payload hash check
// is the second line of defense -> PayloadHashMismatch. HELD.
// ---------------------------------------------------------------------------
#[test]
fn probe_a_recomputed_tags_permuted_indices_held() {
    let p = payload(5000);
    let chunks = export_armored("backup", &p, 800);
    let total = chunks.len();
    assert!(total > 2);
    let perm: Vec<usize> = {
        let mut v: Vec<usize> = (0..total).collect();
        v.reverse();
        v
    };
    let parsed: Vec<Parsed> = chunks.iter().map(|c| parse_chunk(c)).collect();
    let ph = parsed[0].ph.clone();
    let forged: Vec<String> = perm
        .iter()
        .enumerate()
        .map(|(pos, &src)| forge_chunk("backup", pos, total, &ph, &parsed[src].raw))
        .collect();
    let err = import_armored(&forged).unwrap_err();
    println!("PROBE-A permuted+retagged -> {:?}", err);
    assert_eq!(
        err,
        AirgapError::PayloadHashMismatch,
        "HELD: permuted indices with recomputed v2 tags must be caught by the payload-hash check"
    );
}

// ---------------------------------------------------------------------------
// Probe (b): cross-export cut-and-paste with valid tags. Chunk 1 of export
// A is spliced into export B, header re-typed to B and tag recomputed with
// the known scheme. B's payload hash is kept, so reassembly mismatches it.
// HELD (both the naive splice and the scheme-knowing re-typed splice).
// ---------------------------------------------------------------------------
#[test]
fn probe_b_cross_export_splice_held() {
    let pa = payload(2400);
    let pb: Vec<u8> = payload(2400).into_iter().map(|b| b.wrapping_add(7)).collect();
    let a = export_armored("alpha", &pa, 800);
    let b = export_armored("beta", &pb, 800);
    assert_eq!(a.len(), b.len());
    let total = b.len();
    let pa1 = parse_chunk(&a[1]);
    let bph = parse_chunk(&b[0]).ph.clone();

    // naive splice: no header rewrite -> InconsistentHeader
    let naive = vec![b[0].clone(), a[1].clone(), b[2].clone()];
    let err = import_armored(&naive).unwrap_err();
    println!("PROBE-B naive splice -> {:?}", err);
    assert_eq!(err, AirgapError::InconsistentHeader);

    // scheme-knowing splice: re-type header to B, recompute v2 tag, keep B's payload hash
    let forged_mid = forge_chunk("beta", 1, total, &bph, &pa1.raw);
    let forged = vec![b[0].clone(), forged_mid, b[2].clone()];
    let err = import_armored(&forged).unwrap_err();
    println!("PROBE-B re-typed splice -> {:?}", err);
    assert_eq!(
        err,
        AirgapError::PayloadHashMismatch,
        "HELD: cross-export splice with valid recomputed tags must be caught by the payload-hash check"
    );
}

// ---------------------------------------------------------------------------
// Probe (c): tag truncation / extension. The verifier compares the tag
// line by string equality against the recomputed v2 tag; any length or
// content change -> ChunkHashMismatch. HELD.
// ---------------------------------------------------------------------------
#[test]
fn probe_c_tag_truncation_extension_held() {
    let chunks = export_armored("t", &payload(2400), 800);

    let truncate = |c: &str, n: usize| {
        let mut lines: Vec<String> = c.lines().map(|s| s.to_string()).collect();
        let last = lines.len() - 1;
        lines[last] = lines[last][..n].to_string();
        lines.join("\n")
    };
    let extend = |c: &str, suffix: &str| {
        let mut lines: Vec<String> = c.lines().map(|s| s.to_string()).collect();
        let last = lines.len() - 1;
        lines[last].push_str(suffix);
        lines.join("\n")
    };

    for (label, mutate) in [
        ("truncated-32", truncate(&chunks[0], 32)),
        ("truncated-63", truncate(&chunks[0], 63)),
        ("extended-2", extend(&chunks[0], "00")),
        ("extended-64", extend(&chunks[0], &"ab".repeat(32))),
        ("uppercased", {
            let mut lines: Vec<String> =
                chunks[0].lines().map(|s| s.to_string()).collect();
            let last = lines.len() - 1;
            lines[last] = lines[last].to_uppercase();
            lines.join("\n")
        }),
    ] {
        let mut bad = chunks.clone();
        bad[0] = mutate;
        let err = import_armored(&bad).unwrap_err();
        println!("PROBE-C {} -> {:?}", label, err);
        assert!(
            matches!(err, AirgapError::ChunkHashMismatch(0)),
            "HELD: {} tag must be rejected",
            label
        );
    }
}

// ---------------------------------------------------------------------------
// Probe (d): total-field manipulation.
//  d1: declare total=5 on 3 chunks (tags recomputed for tot=5) -> MissingChunk
//  d2: duplicate index (two chunks claim idx 1, both tags valid) -> BadFormat
//  d3: declare total=3 while shipping 5 indexed chunks -> BadFormat
// ---------------------------------------------------------------------------
#[test]
fn probe_d_total_field_manipulation_held() {
    let p = payload(2400);
    let chunks = export_armored("t", &p, 800);
    assert_eq!(chunks.len(), 3);
    let parsed: Vec<Parsed> = chunks.iter().map(|c| parse_chunk(c)).collect();
    let ph = parsed[0].ph.clone();

    // d1: inflate total
    let d1: Vec<String> = (0..3)
        .map(|i| forge_chunk("t", i, 5, &ph, &parsed[i].raw))
        .collect();
    let err = import_armored(&d1).unwrap_err();
    println!("PROBE-D d1 total=5/3chunks -> {:?}", err);
    assert_eq!(err, AirgapError::MissingChunk(3, 5));

    // d2: duplicate index
    let d2 = vec![
        forge_chunk("t", 0, 3, &ph, &parsed[0].raw),
        forge_chunk("t", 1, 3, &ph, &parsed[1].raw),
        forge_chunk("t", 1, 3, &ph, &parsed[1].raw), // duplicate of idx 1
    ];
    let err = import_armored(&d2).unwrap_err();
    println!("PROBE-D d2 duplicate index -> {:?}", err);
    assert_eq!(err, AirgapError::BadFormat);

    // d3: deflate total with 5 indexed chunks (idx 3 >= tot 3)
    let p5 = payload(4000);
    let c5 = export_armored("u", &p5, 800);
    assert_eq!(c5.len(), 5);
    let q5: Vec<Parsed> = c5.iter().map(|c| parse_chunk(c)).collect();
    let ph5 = q5[0].ph.clone();
    let d3: Vec<String> = (0..5)
        .map(|i| forge_chunk("u", i, 3, &ph5, &q5[i].raw))
        .collect();
    let err = import_armored(&d3).unwrap_err();
    println!("PROBE-D d3 total=3/5chunks -> {:?}", err);
    assert_eq!(err, AirgapError::BadFormat);
}

// ---------------------------------------------------------------------------
// Probe (e): name collision across exports. Two exports share the name
// "backup" but carry different payloads. Splicing A's chunk 0 into B's set:
// naive -> InconsistentHeader (payload hash differs); scheme-knowing
// (re-type payload hash, recompute tag) -> PayloadHashMismatch. HELD.
// ---------------------------------------------------------------------------
#[test]
fn probe_e_name_collision_across_exports_held() {
    let pa = payload(2400);
    let pb: Vec<u8> = payload(2400).into_iter().map(|b| b.wrapping_mul(3)).collect();
    let a = export_armored("backup", &pa, 800);
    let b = export_armored("backup", &pb, 800);
    assert_eq!(a.len(), b.len());
    let total = b.len();

    // naive splice: header untouched -> payload-hash mismatch across chunks
    let naive = vec![a[0].clone(), b[1].clone(), b[2].clone()];
    let err = import_armored(&naive).unwrap_err();
    println!("PROBE-E naive same-name splice -> {:?}", err);
    assert_eq!(err, AirgapError::InconsistentHeader);

    // scheme-knowing: re-type A's chunk to B's payload hash, recompute v2 tag
    let pa0 = parse_chunk(&a[0]);
    let bph = parse_chunk(&b[0]).ph.clone();
    let forged0 = forge_chunk("backup", 0, total, &bph, &pa0.raw);
    let forged = vec![forged0, b[1].clone(), b[2].clone()];
    let err = import_armored(&forged).unwrap_err();
    println!("PROBE-E re-typed same-name splice -> {:?}", err);
    assert_eq!(
        err,
        AirgapError::PayloadHashMismatch,
        "HELD: same-name cross-export splice with recomputed tags must be caught by the payload-hash check"
    );
}

// ---------------------------------------------------------------------------
// Honest residual demonstration (NOT a bypass): a forger who recomputes
// EVERYTHING — permuted indices, rewritten payload hash, all headers,
// all v2 tags — produces an internally-consistent set that imports
// cleanly. Tags are unkeyed integrity, not authentication. Adversarial
// transports need the out-of-band signature layer (BOUNDS.md).
// ---------------------------------------------------------------------------
#[test]
fn residual_full_forgery_imports_as_documented() {
    let p = payload(5000);
    let chunks = export_armored("backup", &p, 800);
    let total = chunks.len();
    let parsed: Vec<Parsed> = chunks.iter().map(|c| parse_chunk(c)).collect();
    let perm: Vec<usize> = (0..total).rev().collect();
    let mut corrupted = Vec::new();
    for &src in &perm {
        corrupted.extend_from_slice(&parsed[src].raw);
    }
    let new_ph = b3hex(&corrupted);
    let forged: Vec<String> = perm
        .iter()
        .enumerate()
        .map(|(pos, &src)| forge_chunk("backup", pos, total, &new_ph, &parsed[src].raw))
        .collect();
    let (name, back) = import_armored(&forged).expect("full re-forgery is the documented residual");
    assert_eq!(name, "backup");
    assert_eq!(back, corrupted);
    assert_ne!(back, p);
    println!("RESIDUAL: full re-forgery imports (integrity != authentication) — documented in BOUNDS.md");
}

// ---------------------------------------------------------------------------
// Independent sampling (gate 4, mode=semantic): randomized attack sweep
// with a deterministic PRNG. Each iteration builds a fresh export and
// applies one random scheme-knowing attack; every attack must fail closed.
// This samples the attack space independently of the hand-written probes.
// ---------------------------------------------------------------------------
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn sweep_randomized_attacks_all_fail_closed() {
    let mut rng: u64 = 0x525433_2026_1010; // fixed seed: deterministic
    let mut held = 0u32;
    for iter in 0..200u32 {
        let plen = (xorshift64(&mut rng) % 3000) as usize;
        let cbytes = 1 + (xorshift64(&mut rng) % 900) as usize;
        let p: Vec<u8> = (0..plen)
            .map(|i| ((xorshift64(&mut rng) >> (i % 61)) & 0xff) as u8)
            .collect();
        let chunks = export_armored("sweep", &p, cbytes);
        let total = chunks.len();
        let parsed: Vec<Parsed> = chunks.iter().map(|c| parse_chunk(c)).collect();
        let ph = parsed[0].ph.clone();
        let attack = xorshift64(&mut rng) % 5;
        let forged: Vec<String> = match attack {
            // 0: random non-identity permutation + recomputed tags, original ph
            0 => {
                if total < 2 {
                    continue;
                }
                let mut perm: Vec<usize> = (0..total).collect();
                for i in (1..total).rev() {
                    let j = (xorshift64(&mut rng) % (i as u64 + 1)) as usize;
                    perm.swap(i, j);
                }
                if perm.iter().enumerate().all(|(i, &v)| i == v) {
                    continue; // identity permutation is a no-op, not an attack
                }
                perm.iter()
                    .enumerate()
                    .map(|(pos, &src)| forge_chunk("sweep", pos, total, &ph, &parsed[src].raw))
                    .collect()
            }
            // 1: inflate total
            1 => (0..total)
                .map(|i| forge_chunk("sweep", i, total + 1, &ph, &parsed[i].raw))
                .collect(),
            // 2: duplicate a random earlier index in place of a later chunk
            2 => {
                if total < 2 {
                    continue;
                }
                let dup_at = 1 + (xorshift64(&mut rng) % (total as u64 - 1)) as usize;
                let src = (xorshift64(&mut rng) % dup_at as u64) as usize;
                (0..total)
                    .map(|i| {
                        if i == dup_at {
                            forge_chunk("sweep", src, total, &ph, &parsed[src].raw)
                        } else {
                            forge_chunk("sweep", i, total, &ph, &parsed[i].raw)
                        }
                    })
                    .collect()
            }
            // 3: splice a chunk from a second export, re-typed, tag recomputed
            3 => {
                let p2: Vec<u8> = p.iter().map(|b| b.wrapping_add(1)).collect();
                let e2 = export_armored("sweep", &p2, cbytes);
                if e2.len() != total {
                    continue;
                }
                let q2: Vec<Parsed> = e2.iter().map(|c| parse_chunk(c)).collect();
                let j = (xorshift64(&mut rng) % total as u64) as usize;
                if q2[j].raw == parsed[j].raw {
                    continue; // identical bytes: not an attack
                }
                (0..total)
                    .map(|i| {
                        if i == j {
                            forge_chunk("sweep", i, total, &ph, &q2[j].raw)
                        } else {
                            forge_chunk("sweep", i, total, &ph, &parsed[i].raw)
                        }
                    })
                    .collect()
            }
            // 4: truncate a random chunk's tag
            _ => {
                let j = (xorshift64(&mut rng) % total as u64) as usize;
                let mut v: Vec<String> = (0..total)
                    .map(|i| forge_chunk("sweep", i, total, &ph, &parsed[i].raw))
                    .collect();
                let mut lines: Vec<String> =
                    v[j].lines().map(|s| s.to_string()).collect();
                let last = lines.len() - 1;
                let cut = 1 + (xorshift64(&mut rng) % 63) as usize;
                lines[last] = lines[last][..cut.min(lines[last].len())].to_string();
                v[j] = lines.join("\n");
                v
            }
        };
        let r = import_armored(&forged);
        assert!(
            r.is_err(),
            "SWEEP iter {} attack {} BYPASSED: {:?}",
            iter,
            attack,
            r.unwrap()
        );
        held += 1;
    }
    println!("SWEEP: {}/200 randomized scheme-knowing attacks failed closed", held);
    assert!(held >= 150, "sweep must exercise a healthy attack sample");
}
