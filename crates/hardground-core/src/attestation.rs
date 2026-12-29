//! Portable `in-toto` / DSSE Ed25519 attestation envelopes.
//!
//! Emits offline-verifiable DSSE v1 envelopes wrapping `in-toto` Statement v1 JSON payloads,
//! binding a `VtbBundle`, `PreLoopGateReport`, and optional `EvalCone` and
//! `ReferenceQuarantine` into a single standard supply-chain receipt.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crypto::key_id_from_verifying_key;
use crate::error::HardgroundError;
use crate::eval_cone::EvalCone;
use crate::gate::{PreLoopGateReport, verify_gate_report};
use crate::quarantine::ReferenceQuarantine;
use crate::schema::VtbBundle;

/// Standard DSSE payload type for `in-toto` Statement v1 documents.
pub const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Standard `in-toto` Statement v1 type URI.
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Hardground pre-loop attestation predicate URI.
pub const HARDGROUND_PREDICATE_TYPE: &str = "https://hardground.dev/attestation/pre-loop-gate/v1";

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Pure-Rust RFC 4648 standard Base64 encoder (padded).
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Result<u32, HardgroundError> {
    match b {
        b'A'..=b'Z' => Ok((b - b'A') as u32),
        b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
        b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(HardgroundError::InvalidInput(format!(
            "invalid base64 byte: 0x{b:02x}"
        ))),
    }
}

/// Pure-Rust RFC 4648 standard Base64 decoder (strict padding validation).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, HardgroundError> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(HardgroundError::InvalidInput(
            "invalid base64 length (must be multiple of 4)".to_string(),
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        if (pad1 && !pad2) || ((pad1 || pad2) && !is_last) {
            return Err(HardgroundError::InvalidInput(
                "invalid base64 padding".to_string(),
            ));
        }
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let v2 = if pad1 { 0 } else { b64_val(chunk[2])? };
        let v3 = if pad2 { 0 } else { b64_val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

/// One DSSE signature entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Short BLAKE3 prefix identifying the signing Ed25519 key.
    pub keyid: String,
    /// Standard Base64-encoded 64-byte Ed25519 signature over the DSSE PAE.
    pub sig: String,
}

/// Portable DSSE v1 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    /// Payload media type (`application/vnd.in-toto+json`).
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Standard Base64-encoded payload bytes.
    pub payload: String,
    /// List of detached signatures over the DSSE PAE.
    pub signatures: Vec<DsseSignature>,
}

/// Subject entry inside an `in-toto` Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubject {
    /// Logical artifact name.
    pub name: String,
    /// Algorithm -> lowercase hex digest mapping.
    pub digest: BTreeMap<String, String>,
}

/// `in-toto` Statement v1 document carried inside a `DsseEnvelope`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InTotoStatement {
    /// Statement schema URI (`https://in-toto.io/Statement/v1`).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Covered artifact subjects and digests.
    pub subject: Vec<InTotoSubject>,
    /// Predicate schema URI.
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Structured predicate payload.
    pub predicate: Value,
}

/// Build canonical DSSE v1 Pre-Authentication Encoding (PAE) bytes.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Create an Ed25519-signed DSSE `in-toto` attestation binding a bundle, gate report,
/// and optional eval cone and reference quarantine manifest.
pub fn create_dsse_attestation(
    bundle: &VtbBundle,
    gate_report: &PreLoopGateReport,
    eval_cone: Option<&EvalCone>,
    quarantine: Option<&ReferenceQuarantine>,
    signing_key: &SigningKey,
) -> Result<DsseEnvelope, HardgroundError> {
    verify_gate_report(gate_report, None)?;
    if gate_report.bundle_id != bundle.bundle_id {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "gate report bundle_id '{}' does not match bundle '{}'",
            gate_report.bundle_id, bundle.bundle_id
        )));
    }
    if gate_report.bundle_sha256 != bundle.integrity.manifest_sha256 {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "gate report bundle_sha256 '{}' does not match bundle '{}'",
            gate_report.bundle_sha256, bundle.integrity.manifest_sha256
        )));
    }

    let mut bundle_digest = BTreeMap::new();
    bundle_digest.insert(
        "sha256".to_string(),
        bundle.integrity.manifest_sha256.clone(),
    );
    bundle_digest.insert(
        "blake3".to_string(),
        bundle.integrity.manifest_blake3.clone(),
    );
    let mut subjects = vec![InTotoSubject {
        name: format!("vtb:{}", bundle.bundle_id),
        digest: bundle_digest,
    }];

    let mut gate_digest = BTreeMap::new();
    gate_digest.insert("sha256".to_string(), gate_report.report_sha256.clone());
    gate_digest.insert("blake3".to_string(), gate_report.report_blake3.clone());
    subjects.push(InTotoSubject {
        name: format!("pre_loop_gate:{}", bundle.bundle_id),
        digest: gate_digest,
    });

    if let Some(cone) = eval_cone {
        let mut cone_digest = BTreeMap::new();
        cone_digest.insert("blake3".to_string(), cone.eval_cone_blake3.clone());
        subjects.push(InTotoSubject {
            name: format!("eval_cone:{}", cone.task),
            digest: cone_digest,
        });
    }

    if let Some(q) = quarantine {
        let mut q_digest = BTreeMap::new();
        q_digest.insert("sha256".to_string(), q.quarantine_sha256.clone());
        q_digest.insert("blake3".to_string(), q.quarantine_blake3.clone());
        subjects.push(InTotoSubject {
            name: format!("quarantine:{}", q.task_suite),
            digest: q_digest,
        });
    }

    let predicate = json!({
        "bundle_id": bundle.bundle_id,
        "task_suite": bundle.task_suite,
        "schema_version": bundle.schema_version,
        "tasks_merkle_blake3": bundle.integrity.tasks_merkle_blake3,
        "human_golden_ratio": bundle.provenance_summary.human_golden_ratio,
        "total_tasks": bundle.provenance_summary.total_tasks,
        "gate_passed": gate_report.passed,
        "blocking_reasons": gate_report.blocking_reasons,
        "grader_report_sha256": gate_report.grader_report_sha256,
        "decontam_report_sha256": gate_report.decontam_report_sha256,
        "eval_cone_blake3": eval_cone.map(|c| c.eval_cone_blake3.as_str()),
        "reference_audit_blake3": quarantine.map(|q| q.quarantine_blake3.as_str()),
    });

    let statement = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE.to_string(),
        subject: subjects,
        predicate_type: HARDGROUND_PREDICATE_TYPE.to_string(),
        predicate,
    };
    let payload_bytes = serde_json::to_vec(&statement)?;
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &payload_bytes);
    let sig: Signature = signing_key.sign(&pae);
    let vk = signing_key.verifying_key();

    Ok(DsseEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE.to_string(),
        payload: base64_encode(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid: key_id_from_verifying_key(&vk),
            sig: base64_encode(&sig.to_bytes()),
        }],
    })
}

/// Verify a DSSE `in-toto` envelope against `verifying_key` and return the decoded `InTotoStatement`.
pub fn verify_dsse_attestation(
    envelope: &DsseEnvelope,
    verifying_key: &VerifyingKey,
) -> Result<InTotoStatement, HardgroundError> {
    if envelope.payload_type != DSSE_PAYLOAD_TYPE {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported DSSE payloadType '{}', expected '{DSSE_PAYLOAD_TYPE}'",
            envelope.payload_type
        )));
    }
    if envelope.signatures.is_empty() {
        return Err(HardgroundError::InvalidSignature(
            "DSSE envelope contains no signatures".to_string(),
        ));
    }
    let payload_bytes = base64_decode(&envelope.payload)?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);
    let expected_keyid = key_id_from_verifying_key(verifying_key);

    let mut matched = false;
    for entry in &envelope.signatures {
        if entry.keyid != expected_keyid {
            continue;
        }
        let sig_bytes = base64_decode(&entry.sig)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            HardgroundError::InvalidSignature("DSSE signature must be 64 bytes".to_string())
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        if verifying_key.verify(&pae, &sig).is_ok() {
            matched = true;
            break;
        }
    }
    if !matched {
        return Err(HardgroundError::InvalidSignature(format!(
            "no valid DSSE signature found for key_id '{expected_keyid}'"
        )));
    }

    let statement: InTotoStatement = serde_json::from_slice(&payload_bytes)?;
    if statement.statement_type != IN_TOTO_STATEMENT_TYPE {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported in-toto statement _type '{}'",
            statement.statement_type
        )));
    }
    Ok(statement)
}
