//! airgap-toolkit as an organelle (Tier A native migration).
//!
//! Two ReadOnly ops over armored chunked export/import:
//!   export {name, payload_b64, chunk_bytes?} -> armored chunks + payload hash
//!   import {chunks}                          -> name + reassembled payload
//!
//! Execution personality: pure in-memory computation (BLAKE3 + base64), no fs,
//! no network, no secrets. Stateless: suspend = no-op, kill = drop in-flight.
//! Resource envelope: 1 cpu, 256 MB, 120 s wall-time.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::sync::Arc;

use base64::prelude::*;
use crate::{import_armored, DEFAULT_CHUNK_BYTES};

fn b64d(s: &str) -> Result<Vec<u8>, OrganelleError> {
    BASE64_STANDARD
        .decode(s)
        .map_err(|e| OrganelleError::failed(format!("bad base64: {e}")))
}

fn str_field(input: &Value, name: &str) -> Result<String, OrganelleError> {
    input
        .get(name)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| OrganelleError::failed(format!("missing string field '{name}'")))
}

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "airgap-toolkit".to_string(),
        codon: "at".to_string(),
        version: "0.1.0".to_string(),
        description: "armored chunked export/import for air-gap transfer (organelle)".to_string(),
        contracts: vec![
            Contract {
                op: "export".to_string(),
                description: "armor a payload into numbered, hashed, printable chunks".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["name", "payload_b64"],
                    "properties": {
                        "name": {"type": "string"},
                        "payload_b64": {"type": "string"},
                        "chunk_bytes": {"type": "integer", "minimum": 1}
                    }
                }),
                mutation_class: None, // organelle-level ReadOnly
                required_capability: None,
            },
            Contract {
                op: "import".to_string(),
                description: "verify and reassemble armored chunks (fail-closed)".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["chunks"],
                    "properties": {
                        "chunks": {"type": "array", "items": {"type": "string"}}
                    }
                }),
                mutation_class: None,
                required_capability: None,
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Proven, // deterministic transform, fully verified on import
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct AirgapOrganelle {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(AirgapOrganelle { manifest: manifest() })
}

impl Organelle for AirgapOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "export" => {
                let name = str_field(&input, "name")?;
                if name.chars().any(|c| c.is_whitespace()) {
                    return Err(OrganelleError::failed("name must be a single token"));
                }
                let payload = b64d(&str_field(&input, "payload_b64")?)?;
                let chunk_bytes = input
                    .get("chunk_bytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| n.max(1) as usize)
                    .unwrap_or(DEFAULT_CHUNK_BYTES);
                let chunks = crate::export_armored(&name, &payload, chunk_bytes);
                let payload_hash = blake3::hash(&payload).to_hex().to_string();
                Ok(serde_json::json!({
                    "name": name,
                    "chunks": chunks.clone(),
                    "chunk_count": chunks.len(),
                    "payload_hash": payload_hash,
                    "payload_bytes": payload.len(),
                }))
            }
            "import" => {
                let chunks: Vec<String> = input
                    .get("chunks")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| OrganelleError::failed("missing array field 'chunks'"))?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.to_string())
                            .ok_or_else(|| OrganelleError::failed("chunks must be strings"))
                    })
                    .collect::<Result<_, _>>()?;
                let (name, payload) = import_armored(&chunks)
                    .map_err(|e| OrganelleError::failed(format!("import rejected: {e}")))?;
                Ok(serde_json::json!({
                    "name": name,
                    "payload_b64": BASE64_STANDARD.encode(&payload),
                    "payload_bytes": payload.len(),
                    "payload_hash": blake3::hash(&payload).to_hex().to_string(),
                }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/airgap-toolkit.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "airgap-toolkit");
        assert_eq!(m.codon, "at");
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let ctx = CallContext::new("airgap-test", vec![]);

        let payload_b64 = BASE64_STANDARD.encode(b"move me across the gap");
        let exported = host
            .call(&ctx, "at", "export", serde_json::json!({"name": "payload1", "payload_b64": payload_b64}))
            .expect("export call");
        let chunks: Vec<String> = serde_json::from_value(exported.output["chunks"].clone()).unwrap();
        assert!(!chunks.is_empty());

        let imported = host
            .call(&ctx, "at", "import", serde_json::json!({"chunks": chunks}))
            .expect("import call");
        assert_eq!(imported.output["payload_b64"], serde_json::json!(payload_b64));
        assert_eq!(imported.output["name"], serde_json::json!("payload1"));
        assert_eq!(imported.output["payload_hash"], exported.output["payload_hash"]);

        // tampered chunk set -> clean failure, still receipted
        let mut bad = chunks.clone();
        bad.pop();
        assert!(host.call(&ctx, "at", "import", serde_json::json!({"chunks": bad})).is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 4, "register + 3 calls = >=4 receipts, got {n}");
    }
}
