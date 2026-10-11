//! sec-003 Airgap toolkit.
//!
//! Move bytes across an air gap as printable, numbered, hashed chunks
//! (QR-friendly, sneakernet-friendly). Import verifies everything:
//! magic, chunk order, per-chunk hash, total count, whole-payload hash.
//! Anything wrong -> fail closed, no partial reassembly returned.

use base64::prelude::*;
use thiserror::Error;

pub mod organelle;

const MAGIC: &str = "AIRGAP1";
/// Max raw bytes per chunk (base64 expands ~4/3; keeps chunks QR-sized).
pub const DEFAULT_CHUNK_BYTES: usize = 800;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum AirgapError {
    #[error("bad chunk format")]
    BadFormat,
    #[error("chunk hash mismatch at index {0}")]
    ChunkHashMismatch(usize),
    #[error("payload hash mismatch")]
    PayloadHashMismatch,
    #[error("missing chunk {0} of {1}")]
    MissingChunk(usize, usize),
    #[error("inconsistent header across chunks")]
    InconsistentHeader,
    #[error("no chunks provided")]
    Empty,
}

fn b3hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Per-chunk authentication tag (F-RT3 fix, 2026-10-10).
///
/// Binds the chunk's full header (magic domain, name, index, total,
/// payload hash) to the raw bytes. Before this fix the tag covered the
/// raw bytes only, so rewriting the embedded `i/total` indices and
/// recomputing the unkeyed payload hash produced an "internally-consistent"
/// permuted set that imported cleanly with a corrupted payload.
/// A chunk tag is now valid only for the exact (name, index, total,
/// payload-hash) header it was exported with: permuting indices or
/// re-typing a header invalidates the tag line, and import fails closed
/// with `ChunkHashMismatch`.
///
/// Residual (documented in BOUNDS.md): the tag is an unkeyed BLAKE3, so it
/// is integrity, not authentication. An attacker who knows this v2 scheme
/// can recompute a fully consistent forged set; adversarial transports
/// still need the out-of-band signature layer.
fn chunk_tag(name: &str, index: usize, total: usize, payload_hash: &str, raw: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"AIRGAP1-chunk-v2\x00");
    h.update(name.as_bytes());
    h.update(b"\x00");
    h.update(&(index as u64).to_le_bytes());
    h.update(&(total as u64).to_le_bytes());
    h.update(payload_hash.as_bytes());
    h.update(b"\x00");
    h.update(raw);
    h.finalize().to_hex().to_string()
}

/// Export `payload` as armored chunks. Each chunk:
///
/// ```text
/// AIRGAP1 <name> <index>/<total> <payload_hash_hex>
/// <base64 lines, 64 cols>
/// <chunk_tag_hex>   # BLAKE3 over (domain, name, index, total, payload_hash, raw)
/// ```
///
/// Format note (2026-10-10, F-RT3 fix): the tag line is v2 — exports from
/// before this fix (tag = BLAKE3(raw) only) are REJECTED by the new
/// verifier. Re-export with the new code to migrate.
pub fn export_armored(name: &str, payload: &[u8], chunk_bytes: usize) -> Vec<String> {
    assert!(!name.contains(|c: char| c.is_whitespace()), "name must be a single token");
    let chunk_bytes = chunk_bytes.max(1);
    let payload_hash = b3hex(payload);
    let total = (payload.len() + chunk_bytes - 1) / chunk_bytes.max(1);
    let total = total.max(1);
    (0..total)
        .map(|i| {
            let start = i * chunk_bytes;
            let end = (start + chunk_bytes).min(payload.len());
            let raw = &payload[start..end];
            let b64 = BASE64_STANDARD.encode(raw);
            let chunk_tag = chunk_tag(name, i, total, &payload_hash, raw);
            let mut lines = vec![format!(
                "{} {} {}/{} {}",
                MAGIC, name, i, total, payload_hash
            )];
            for w in b64.as_bytes().chunks(64) {
                // base64 output is pure ASCII: char conversion is infallible by construction
                lines.push(w.iter().map(|&b| b as char).collect());
            }
            lines.push(chunk_tag);
            lines.join("\n")
        })
        .collect()
}

/// Import and verify armored chunks. Returns (name, payload).
pub fn import_armored(chunks: &[String]) -> Result<(String, Vec<u8>), AirgapError> {
    if chunks.is_empty() {
        return Err(AirgapError::Empty);
    }
    let mut name: Option<String> = None;
    let mut total: Option<usize> = None;
    let mut payload_hash: Option<String> = None;
    let mut slots: Vec<Option<Vec<u8>>> = Vec::new();

    for chunk in chunks {
        let mut lines: Vec<&str> = chunk.lines().collect();
        if lines.len() < 2 {
            return Err(AirgapError::BadFormat);
        }
        let header: Vec<&str> = lines[0].split_whitespace().collect();
        if header.len() != 4 || header[0] != MAGIC {
            return Err(AirgapError::BadFormat);
        }
        let (idx, tot) = header[2]
            .split_once('/')
            .and_then(|(a, b)| Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?)))
            .ok_or(AirgapError::BadFormat)?;
        if tot == 0 || idx >= tot {
            return Err(AirgapError::BadFormat);
        }
        match (&name, &total, &payload_hash) {
            (None, None, None) => {
                name = Some(header[1].to_string());
                total = Some(tot);
                payload_hash = Some(header[3].to_string());
                slots = vec![None; tot];
            }
            _ => {
                if name.as_deref() != Some(header[1])
                    || total != Some(tot)
                    || payload_hash.as_deref() != Some(header[3])
                {
                    return Err(AirgapError::InconsistentHeader);
                }
            }
        }
        let given_chunk_tag = lines.pop().ok_or(AirgapError::BadFormat)?;
        let b64: String = lines[1..].concat();
        let raw = BASE64_STANDARD.decode(&b64).map_err(|_| AirgapError::BadFormat)?;
        // F-RT3: the tag binds the chunk's own header (index included), so a
        // rewritten index invalidates the tag even when the bytes are intact.
        if chunk_tag(header[1], idx, tot, header[3], &raw) != given_chunk_tag {
            return Err(AirgapError::ChunkHashMismatch(idx));
        }
        if slots[idx].is_some() {
            return Err(AirgapError::BadFormat); // duplicate chunk
        }
        slots[idx] = Some(raw);
    }

    let tot = total.ok_or(AirgapError::Empty)?;
    let mut payload = Vec::new();
    for (i, slot) in slots.iter().enumerate() {
        match slot {
            Some(b) => payload.extend_from_slice(b),
            None => return Err(AirgapError::MissingChunk(i, tot)),
        }
    }
    let payload_hash = payload_hash.ok_or(AirgapError::Empty)?;
    if b3hex(&payload) != payload_hash {
        return Err(AirgapError::PayloadHashMismatch);
    }
    let name = name.ok_or(AirgapError::Empty)?;
    Ok((name, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload() -> Vec<u8> {
        (0u32..5000).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn roundtrip() {
        let p = payload();
        let chunks = export_armored("backup", &p, 800);
        assert!(chunks.len() > 1);
        let (name, back) = import_armored(&chunks).unwrap();
        assert_eq!(name, "backup");
        assert_eq!(back, p);
    }

    #[test]
    fn roundtrip_empty_payload() {
        let chunks = export_armored("empty", &[], 800);
        assert_eq!(chunks.len(), 1);
        let (name, back) = import_armored(&chunks).unwrap();
        assert_eq!((name, back), ("empty".to_string(), vec![]));
    }

    #[test]
    fn tampered_chunk_body_detected() {
        let chunks = export_armored("t", &payload(), 800);
        let mut bad: Vec<String> = chunks.clone();
        // flip a base64 char in the body of chunk 1
        let mut lines: Vec<String> = bad[1].lines().map(|s| s.to_string()).collect();
        let body = lines[1].clone();
        let mut chars: Vec<char> = body.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        lines[1] = chars.into_iter().collect();
        bad[1] = lines.join("\n");
        assert!(matches!(
            import_armored(&bad).unwrap_err(),
            AirgapError::ChunkHashMismatch(1)
        ));
    }

    #[test]
    fn tampered_chunk_hash_line_detected() {
        let chunks = export_armored("t", &payload(), 800);
        let mut bad = chunks.clone();
        let mut lines: Vec<String> = bad[0].lines().map(|s| s.to_string()).collect();
        let last = lines.len() - 1;
        lines[last] = "0".repeat(64);
        bad[0] = lines.join("\n");
        assert!(matches!(
            import_armored(&bad).unwrap_err(),
            AirgapError::ChunkHashMismatch(0)
        ));
    }

    #[test]
    fn missing_chunk_detected() {
        let chunks = export_armored("t", &payload(), 800);
        let short = &chunks[..chunks.len() - 1];
        assert!(matches!(
            import_armored(short).unwrap_err(),
            AirgapError::MissingChunk(_, _)
        ));
    }

    #[test]
    fn duplicate_chunk_rejected() {
        let chunks = export_armored("t", &payload(), 800);
        let mut dup = chunks.clone();
        dup.push(chunks[0].clone());
        assert_eq!(import_armored(&dup).unwrap_err(), AirgapError::BadFormat);
    }

    #[test]
    fn mixed_payloads_rejected() {
        let a = export_armored("a", b"aaa", 800);
        let b = export_armored("b", b"bbb", 800);
        let mixed = vec![a[0].clone(), b[0].clone()];
        assert_eq!(
            import_armored(&mixed).unwrap_err(),
            AirgapError::InconsistentHeader
        );
    }

    #[test]
    fn garbage_rejected() {
        assert_eq!(import_armored(&[]).unwrap_err(), AirgapError::Empty);
        assert_eq!(
            import_armored(&["hello".to_string()]).unwrap_err(),
            AirgapError::BadFormat
        );
        assert_eq!(
            import_armored(&["WRONGMAGIC x 0/1 abcdef".to_string()]).unwrap_err(),
            AirgapError::BadFormat
        );
    }

    #[test]
    fn forged_payload_hash_detected() {
        // attacker rewrites header payload-hash consistently but can't forge chunk content.
        // F-RT3 fix: the chunk tag binds the header payload_hash, so this forgery is now
        // caught at the tag line (ChunkHashMismatch) before reassembly even runs.
        let chunks = export_armored("t", b"real data here", 4);
        let fake_hash = b3hex(b"something else");
        let forged: Vec<String> = chunks
            .iter()
            .map(|c| {
                let mut lines: Vec<String> = c.lines().map(|s| s.to_string()).collect();
                let parts: Vec<&str> = lines[0].split_whitespace().collect();
                lines[0] = format!("{} {} {} {}", MAGIC, parts[1], parts[2], fake_hash);
                lines.join("\n")
            })
            .collect();
        assert!(matches!(
            import_armored(&forged).unwrap_err(),
            AirgapError::ChunkHashMismatch(_)
        ));
    }
}
