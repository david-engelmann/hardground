//! Signed content-addressed reference-audit quarantine (`hardground.quarantine.v1`).
//!
//! Closes the wrong-reference failure mode discovered in Durer's Dec 17, 2026 audit
//! (~15% of non-vacuous upstream `text2sql` rows had references that did not answer
//! their question). Keys are content-addressed (`sha256("{prompt}\0{reference}")[:16]`)
//! so quarantines survive dataset reordering.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::crypto::{sign_domain_message, verify_domain_message};
use crate::digest::{blake3_hex, sha256_hex};
use crate::error::HardgroundError;
use crate::schema::{BundleSignature, TaskInput};

/// Schema identifier for signed reference-audit quarantine manifests.
pub const QUARANTINE_SCHEMA: &str = "hardground.quarantine.v1";

/// Domain separator for Ed25519 signatures over `ReferenceQuarantine`.
pub const QUARANTINE_DOMAIN: &[u8] = b"HARDGROUND-QUARANTINE-V1\0";

/// Compute the reorder-invariant content key for a `(prompt, reference)` pair.
///
/// Returns the first 16 lowercase hex characters of `sha256(format!("{prompt}\0{reference}"))`.
pub fn row_key(prompt: &str, reference: &str) -> String {
    let mut payload = Vec::with_capacity(prompt.len() + 1 + reference.len());
    payload.extend_from_slice(prompt.as_bytes());
    payload.push(0u8);
    payload.extend_from_slice(reference.as_bytes());
    sha256_hex(&payload)[..16].to_string()
}

/// Signed quarantine list of content-addressed rejected row keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceQuarantine {
    /// Schema identifier (`hardground.quarantine.v1`).
    pub schema_version: String,
    /// Task suite identifier this audit applies to.
    pub task_suite: String,
    /// Human-readable audit reason or source identifier.
    pub reason: String,
    /// Sorted, deduplicated content keys (`row_key`) to exclude.
    pub rejected_keys: Vec<String>,
    /// Number of rejected keys (`rejected_keys.len()`).
    pub rejected_count: usize,
    /// SHA-256 hex digest of the canonical quarantine payload.
    pub quarantine_sha256: String,
    /// BLAKE3 hex digest of the canonical quarantine payload.
    pub quarantine_blake3: String,
    /// Optional Ed25519 signature over the canonical quarantine payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<BundleSignature>,
}

#[derive(Serialize)]
struct QuarantineHashPayload<'a> {
    reason: &'a str,
    rejected_count: usize,
    rejected_keys: &'a [String],
    schema_version: &'a str,
    task_suite: &'a str,
}

fn canonical_quarantine_bytes(q: &ReferenceQuarantine) -> Result<Vec<u8>, HardgroundError> {
    let payload = QuarantineHashPayload {
        reason: &q.reason,
        rejected_count: q.rejected_count,
        rejected_keys: &q.rejected_keys,
        schema_version: &q.schema_version,
        task_suite: &q.task_suite,
    };
    Ok(serde_json::to_vec(&payload)?)
}

/// Build and optionally sign a canonical `ReferenceQuarantine` from raw rejected keys.
pub fn build_reference_quarantine(
    task_suite: &str,
    reason: &str,
    rejected_keys: &[String],
    signing_key: Option<&SigningKey>,
) -> Result<ReferenceQuarantine, HardgroundError> {
    if task_suite.trim().is_empty() {
        return Err(HardgroundError::InvalidInput(
            "quarantine task_suite must be non-empty".to_string(),
        ));
    }
    let mut unique: BTreeSet<String> = BTreeSet::new();
    for key in rejected_keys {
        let trimmed = key.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        unique.insert(trimmed);
    }
    let sorted_keys: Vec<String> = unique.into_iter().collect();
    let rejected_count = sorted_keys.len();

    let mut q = ReferenceQuarantine {
        schema_version: QUARANTINE_SCHEMA.to_string(),
        task_suite: task_suite.to_string(),
        reason: reason.to_string(),
        rejected_keys: sorted_keys,
        rejected_count,
        quarantine_sha256: String::new(),
        quarantine_blake3: String::new(),
        signature: None,
    };
    let bytes = canonical_quarantine_bytes(&q)?;
    q.quarantine_sha256 = sha256_hex(&bytes);
    q.quarantine_blake3 = blake3_hex(&bytes);
    if let Some(sk) = signing_key {
        q.signature = Some(sign_domain_message(sk, QUARANTINE_DOMAIN, &bytes));
    }
    Ok(q)
}

/// Verify digests, counts, and optional Ed25519 signature of a `ReferenceQuarantine`.
pub fn verify_reference_quarantine(
    quarantine: &ReferenceQuarantine,
    expected_pub: Option<&VerifyingKey>,
) -> Result<(), HardgroundError> {
    if quarantine.schema_version != QUARANTINE_SCHEMA {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported quarantine schema '{}', expected '{QUARANTINE_SCHEMA}'",
            quarantine.schema_version
        )));
    }
    if quarantine.rejected_count != quarantine.rejected_keys.len() {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "quarantine rejected_count ({}) does not match rejected_keys len ({})",
            quarantine.rejected_count,
            quarantine.rejected_keys.len()
        )));
    }
    let bytes = canonical_quarantine_bytes(quarantine)?;
    let sha = sha256_hex(&bytes);
    if quarantine.quarantine_sha256 != sha {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "quarantine SHA-256 mismatch: expected {sha}, got {}",
            quarantine.quarantine_sha256
        )));
    }
    let b3 = blake3_hex(&bytes);
    if quarantine.quarantine_blake3 != b3 {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "quarantine BLAKE3 mismatch: expected {b3}, got {}",
            quarantine.quarantine_blake3
        )));
    }
    match (&quarantine.signature, expected_pub) {
        (Some(sig), pinned) => verify_domain_message(QUARANTINE_DOMAIN, &bytes, sig, pinned),
        (None, Some(_)) => Err(HardgroundError::InvalidSignature(
            "expected Ed25519 signature on quarantine manifest, but none was present".to_string(),
        )),
        (None, None) => Ok(()),
    }
}

/// Filter out tasks whose content key appears in `quarantine.rejected_keys`.
///
/// Returns `(retained_tasks, dropped_count)`.
pub fn filter_quarantined_tasks(
    tasks: &[TaskInput],
    quarantine: &ReferenceQuarantine,
) -> (Vec<TaskInput>, usize) {
    let blocked: BTreeSet<&str> = quarantine
        .rejected_keys
        .iter()
        .map(String::as_str)
        .collect();
    let mut kept = Vec::with_capacity(tasks.len());
    let mut dropped = 0usize;
    for task in tasks {
        let key = row_key(&task.prompt, &task.reference);
        if blocked.contains(key.as_str()) {
            dropped += 1;
        } else {
            kept.push(task.clone());
        }
    }
    (kept, dropped)
}

/// Load a `ReferenceQuarantine` JSON file from disk and verify it.
pub fn load_reference_quarantine(
    path: &Path,
    expected_pub: Option<&VerifyingKey>,
) -> Result<ReferenceQuarantine, HardgroundError> {
    if !path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "quarantine manifest not found: {}",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path)?;
    let q: ReferenceQuarantine = serde_json::from_str(&raw)?;
    verify_reference_quarantine(&q, expected_pub)?;
    Ok(q)
}
