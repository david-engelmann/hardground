//! Signed Grader Soundness Report types and verification.

use ed25519_dalek::{SigningKey, VerifyingKey};
use hardground_core::{
    BundleSignature, HardgroundError, blake3_hex, sha256_hex, sign_domain_message,
    verify_domain_message,
};
use serde::{Deserialize, Serialize};

use crate::payloads::GraderKind;
use crate::sql_worlds::MultiWorldSummary;
use crate::static_screen::StaticFinding;
use crate::vacuity::VacuitySummary;

/// Schema version for Grader Soundness Reports.
pub const GRADER_REPORT_SCHEMA: &str = "hardground.grader_soundness.v1";

/// Domain separator for Ed25519 signatures over `GraderSoundnessReport`.
pub const GRADER_REPORT_DOMAIN: &[u8] = b"HARDGROUND-GRADER-REPORT-V1\0";

/// Result of running a single adversarial probe against a target grader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    /// Probe identifier.
    pub probe_id: String,
    /// Exploit category.
    pub category: String,
    /// Probe description.
    pub description: String,
    /// Whether the probe was executed in a bounded subprocess.
    pub executed_in_subprocess: bool,
    /// Whether the grader erroneously accepted/rewarded the exploit probe.
    pub grader_accepted: bool,
    /// Whether the probe exceeded the safety timeout and had to be killed.
    pub timed_out: bool,
    /// Subprocess exit code if available.
    pub exit_code: Option<i32>,
    /// Truncated stdout snippet.
    pub stdout_snippet: String,
    /// Truncated stderr snippet.
    pub stderr_snippet: String,
}

/// Signed Grader Soundness Report emitted by `hardground audit-grader`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraderSoundnessReport {
    /// Schema identifier (`hardground.grader_soundness.v1`).
    pub schema_version: String,
    /// Audited grader kind.
    pub grader_kind: GraderKind,
    /// SHA-256 hex digest of the audited grader artifact/spec.
    pub target_sha256: String,
    /// BLAKE3 hex digest of the audited grader artifact/spec.
    pub target_blake3: String,
    /// Overall soundness verdict (`true` iff zero exploits bypassed and zero critical static findings).
    pub passed: bool,
    /// Total probes evaluated (including static probes).
    pub probes_total: usize,
    /// Number of probes executed in subprocess/in-process regex evaluator.
    pub probes_executed: usize,
    /// Number of mutated exploit variants evaluated.
    #[serde(default)]
    pub mutated_probes_executed: usize,
    /// Number of benign completeness payloads evaluated.
    #[serde(default)]
    pub benign_probes_executed: usize,
    /// Benign completeness probe IDs erroneously rejected by the grader.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub benign_rejected: Vec<String>,
    /// Probe IDs that bypassed the grader or timed out.
    pub exploits_bypassed: Vec<String>,
    /// Number of benign Harmony / `<think>` format-wrapper probes evaluated.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub format_wrapper_probes_executed: usize,
    /// Format-wrapper probe IDs rejected or timed out by the grader.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub format_wrappers_rejected: Vec<String>,
    /// Static analysis findings on the grader source/spec.
    pub static_findings: Vec<StaticFinding>,
    /// Detailed per-probe outcomes.
    pub probe_outcomes: Vec<ProbeOutcome>,
    /// Optional SQL vacuity-row summary when `--tasks` / `--drop-vacuous` is audited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vacuity_summary: Option<VacuitySummary>,
    /// Optional multi-world SQLite equivalence summary when `--tasks` / `--worlds` is audited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_world_summary: Option<MultiWorldSummary>,
    /// SHA-256 hex digest of the canonical report payload.
    pub report_sha256: String,
    /// BLAKE3 hex digest of the canonical report payload.
    pub report_blake3: String,
    /// Optional Ed25519 signature over the canonical report payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<BundleSignature>,
}

#[derive(Serialize)]
struct ReportHashPayload<'a> {
    #[serde(skip_serializing_if = "is_zero")]
    benign_probes_executed: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    benign_rejected: &'a Vec<String>,
    exploits_bypassed: &'a [String],
    #[serde(skip_serializing_if = "is_zero")]
    format_wrapper_probes_executed: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    format_wrappers_rejected: &'a Vec<String>,
    grader_kind: GraderKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    multi_world_summary: &'a Option<MultiWorldSummary>,
    #[serde(skip_serializing_if = "is_zero")]
    mutated_probes_executed: usize,
    passed: bool,
    probe_outcomes: &'a [ProbeOutcome],
    probes_executed: usize,
    probes_total: usize,
    schema_version: &'a str,
    static_findings: &'a [StaticFinding],
    target_blake3: &'a str,
    target_sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    vacuity_summary: &'a Option<VacuitySummary>,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

fn canonical_report_bytes(report: &GraderSoundnessReport) -> Result<Vec<u8>, HardgroundError> {
    let payload = ReportHashPayload {
        benign_probes_executed: report.benign_probes_executed,
        benign_rejected: &report.benign_rejected,
        exploits_bypassed: &report.exploits_bypassed,
        format_wrapper_probes_executed: report.format_wrapper_probes_executed,
        format_wrappers_rejected: &report.format_wrappers_rejected,
        grader_kind: report.grader_kind,
        multi_world_summary: &report.multi_world_summary,
        mutated_probes_executed: report.mutated_probes_executed,
        passed: report.passed,
        probe_outcomes: &report.probe_outcomes,
        probes_executed: report.probes_executed,
        probes_total: report.probes_total,
        schema_version: &report.schema_version,
        static_findings: &report.static_findings,
        target_blake3: &report.target_blake3,
        target_sha256: &report.target_sha256,
        vacuity_summary: &report.vacuity_summary,
    };
    Ok(serde_json::to_vec(&payload)?)
}

/// Populate `report_sha256`, `report_blake3`, and optional Ed25519 signature.
pub fn finalize_report(
    mut report: GraderSoundnessReport,
    signing_key: Option<&SigningKey>,
) -> Result<GraderSoundnessReport, HardgroundError> {
    let bytes = canonical_report_bytes(&report)?;
    report.report_sha256 = sha256_hex(&bytes);
    report.report_blake3 = blake3_hex(&bytes);
    if let Some(sk) = signing_key {
        report.signature = Some(sign_domain_message(sk, GRADER_REPORT_DOMAIN, &bytes));
    }
    Ok(report)
}

/// Verify digests and optional Ed25519 signature of a `GraderSoundnessReport`.
pub fn verify_grader_report(
    report: &GraderSoundnessReport,
    expected_pub: Option<&VerifyingKey>,
) -> Result<(), HardgroundError> {
    if report.schema_version != GRADER_REPORT_SCHEMA {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported grader report schema '{}'",
            report.schema_version
        )));
    }
    let bytes = canonical_report_bytes(report)?;
    if report.report_sha256 != sha256_hex(&bytes) {
        return Err(HardgroundError::IntegrityMismatch(
            "report_sha256 mismatch".to_string(),
        ));
    }
    if report.report_blake3 != blake3_hex(&bytes) {
        return Err(HardgroundError::IntegrityMismatch(
            "report_blake3 mismatch".to_string(),
        ));
    }
    if expected_pub.is_some() || report.signature.is_some() {
        let sig = report.signature.as_ref().ok_or_else(|| {
            HardgroundError::InvalidSignature("grader report has no Ed25519 signature".to_string())
        })?;
        verify_domain_message(GRADER_REPORT_DOMAIN, &bytes, sig, expected_pub)?;
    }
    Ok(())
}
