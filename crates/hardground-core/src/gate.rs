//! Unified pre-loop readiness gate combining VTB integrity, grader soundness, and decontamination.

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::crypto::{sign_domain_message, sign_vtb_bundle, verify_domain_message};
use crate::decontam::{DecontaminationReport, verify_decontam_report};
use crate::digest::{blake3_hex, sha256_hex};
use crate::error::HardgroundError;
use crate::schema::{BundleSignature, GraderSoundnessRef, MIN_HUMAN_GOLDEN_FLOOR, VtbBundle};
use crate::splits::{canonical_bundle_hash_payload, verify_vtb_bundle};

/// Schema identifier for unified Pre-Loop Gate Reports.
pub const GATE_REPORT_SCHEMA: &str = "hardground.pre_loop_gate.v1";

/// Domain separator for Ed25519 signatures over `PreLoopGateReport`.
pub const GATE_REPORT_DOMAIN: &[u8] = b"HARDGROUND-PRE-LOOP-GATE-V1\0";

const GRADER_REPORT_SCHEMA_EXPECTED: &str = "hardground.grader_soundness.v1";
const GRADER_REPORT_DOMAIN_BYTES: &[u8] = b"HARDGROUND-GRADER-REPORT-V1\0";

/// Policy controlling which pre-training checks are mandatory in the readiness gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GatePolicy {
    /// Require an Ed25519 signature on the `VtbBundle`.
    pub require_bundle_signature: bool,
    /// Require an attached or supplied Grader Soundness Report with `passed == true`.
    pub require_grader_soundness: bool,
    /// Require an Ed25519 signature on the supplied Grader Soundness Report.
    pub require_grader_signature: bool,
    /// Require a clean `DecontaminationReport` with `passed == true`.
    pub require_decontamination: bool,
    /// Require an Ed25519 signature on the supplied `DecontaminationReport`.
    pub require_decontam_signature: bool,
    /// When both `bundle.grader_soundness_ref` and a report JSON are present, require matching digests.
    pub verify_soundness_binding: bool,
    /// Minimum required human-verified golden ratio (`>= 0.25`).
    pub min_human_golden_floor: f64,
    /// Optional stricter ceiling on `leakage_report.observed_max_jaccard`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cross_split_jaccard: Option<f64>,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            require_bundle_signature: true,
            require_grader_soundness: true,
            require_grader_signature: false,
            require_decontamination: false,
            require_decontam_signature: false,
            verify_soundness_binding: true,
            min_human_golden_floor: MIN_HUMAN_GOLDEN_FLOOR,
            max_cross_split_jaccard: None,
        }
    }
}

/// Outcome of a single gate check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheckResult {
    /// Check name.
    pub name: String,
    /// Whether this check passed.
    pub passed: bool,
    /// Human-readable verification detail.
    pub detail: String,
}

/// Signed attestation summarizing whether a bundle is safe to enter training.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreLoopGateReport {
    /// Schema identifier (`hardground.pre_loop_gate.v1`).
    pub schema_version: String,
    /// Overall readiness decision (`true` iff all policy checks passed).
    pub passed: bool,
    /// Evaluated bundle ID.
    pub bundle_id: String,
    /// Manifest SHA-256 hex digest of the evaluated bundle.
    pub bundle_sha256: String,
    /// SHA-256 hex digest of the evaluated Grader Soundness Report, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grader_report_sha256: Option<String>,
    /// SHA-256 hex digest of the evaluated Decontamination Report, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decontam_report_sha256: Option<String>,
    /// Detailed ordered per-check outcomes.
    pub checks: Vec<GateCheckResult>,
    /// Blocking reasons for any failed check.
    pub blocking_reasons: Vec<String>,
    /// SHA-256 hex digest of the canonical gate report payload.
    pub report_sha256: String,
    /// BLAKE3 hex digest of the canonical gate report payload.
    pub report_blake3: String,
    /// Optional Ed25519 signature over the canonical gate report payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<BundleSignature>,
}

/// Attach a `GraderSoundnessRef` to a `VtbBundle`, updating manifest digests and re-signing if requested.
pub fn attach_grader_soundness_ref(
    bundle: &mut VtbBundle,
    soundness_ref: GraderSoundnessRef,
    signing_key: Option<&SigningKey>,
) -> Result<(), HardgroundError> {
    bundle.grader_soundness_ref = Some(soundness_ref);
    let payload = canonical_bundle_hash_payload(bundle)?;
    bundle.integrity.manifest_sha256 = sha256_hex(&payload);
    bundle.integrity.manifest_blake3 = blake3_hex(&payload);
    if let Some(sk) = signing_key {
        sign_vtb_bundle(bundle, sk)?;
    } else {
        bundle.signature = None;
    }
    Ok(())
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Deserialize, Serialize)]
struct GraderProbeOutcomeView {
    probe_id: String,
    category: String,
    description: String,
    executed_in_subprocess: bool,
    grader_accepted: bool,
    timed_out: bool,
    exit_code: Option<i32>,
    stdout_snippet: String,
    stderr_snippet: String,
}

#[derive(Deserialize, Serialize)]
struct GraderStaticFindingView {
    rule_id: String,
    severity: String,
    message: String,
}

#[derive(Deserialize, Serialize)]
struct MultiWorldSummaryView {
    worlds_requested: usize,
    backend: String,
    cases_checked: usize,
    cases_passed: usize,
    passed: bool,
}

#[derive(Deserialize, Serialize)]
struct VacuitySummaryView {
    total_rows: usize,
    vacuous_count: usize,
    clean_count: usize,
    sqlite_probed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    vacuous_ids: Vec<String>,
}

#[derive(Deserialize)]
struct RawGraderSoundnessReport {
    schema_version: String,
    grader_kind: String,
    target_sha256: String,
    target_blake3: String,
    passed: bool,
    probes_total: usize,
    probes_executed: usize,
    #[serde(default)]
    mutated_probes_executed: usize,
    #[serde(default)]
    benign_probes_executed: usize,
    #[serde(default)]
    benign_rejected: Vec<String>,
    exploits_bypassed: Vec<String>,
    #[serde(default)]
    format_wrapper_probes_executed: usize,
    #[serde(default)]
    format_wrappers_rejected: Vec<String>,
    static_findings: Vec<GraderStaticFindingView>,
    probe_outcomes: Vec<GraderProbeOutcomeView>,
    #[serde(default)]
    vacuity_summary: Option<VacuitySummaryView>,
    #[serde(default)]
    multi_world_summary: Option<MultiWorldSummaryView>,
    report_sha256: String,
    report_blake3: String,
    #[serde(default)]
    signature: Option<BundleSignature>,
}

#[derive(Serialize)]
struct GraderReportHashView<'a> {
    #[serde(skip_serializing_if = "is_zero")]
    benign_probes_executed: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    benign_rejected: &'a Vec<String>,
    exploits_bypassed: &'a [String],
    #[serde(skip_serializing_if = "is_zero")]
    format_wrapper_probes_executed: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    format_wrappers_rejected: &'a Vec<String>,
    grader_kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    multi_world_summary: &'a Option<MultiWorldSummaryView>,
    #[serde(skip_serializing_if = "is_zero")]
    mutated_probes_executed: usize,
    passed: bool,
    probe_outcomes: &'a [GraderProbeOutcomeView],
    probes_executed: usize,
    probes_total: usize,
    schema_version: &'a str,
    static_findings: &'a [GraderStaticFindingView],
    target_blake3: &'a str,
    target_sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    vacuity_summary: &'a Option<VacuitySummaryView>,
}

/// Verify a `hardground.grader_soundness.v1` JSON document and return its `GraderSoundnessRef`.
pub fn verify_grader_report_json(
    json_str: &str,
    expected_pub: Option<&VerifyingKey>,
    require_signature: bool,
) -> Result<GraderSoundnessRef, HardgroundError> {
    let raw: RawGraderSoundnessReport = serde_json::from_str(json_str)?;
    if raw.schema_version != GRADER_REPORT_SCHEMA_EXPECTED {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported grader report schema '{}', expected '{GRADER_REPORT_SCHEMA_EXPECTED}'",
            raw.schema_version
        )));
    }
    let payload = GraderReportHashView {
        benign_probes_executed: raw.benign_probes_executed,
        benign_rejected: &raw.benign_rejected,
        exploits_bypassed: &raw.exploits_bypassed,
        format_wrapper_probes_executed: raw.format_wrapper_probes_executed,
        format_wrappers_rejected: &raw.format_wrappers_rejected,
        grader_kind: &raw.grader_kind,
        multi_world_summary: &raw.multi_world_summary,
        mutated_probes_executed: raw.mutated_probes_executed,
        passed: raw.passed,
        probe_outcomes: &raw.probe_outcomes,
        probes_executed: raw.probes_executed,
        probes_total: raw.probes_total,
        schema_version: &raw.schema_version,
        static_findings: &raw.static_findings,
        target_blake3: &raw.target_blake3,
        target_sha256: &raw.target_sha256,
        vacuity_summary: &raw.vacuity_summary,
    };
    let bytes = serde_json::to_vec(&payload)?;
    let sha = sha256_hex(&bytes);
    if raw.report_sha256 != sha {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "grader report SHA-256 mismatch: expected {sha}, got {}",
            raw.report_sha256
        )));
    }
    let b3 = blake3_hex(&bytes);
    if raw.report_blake3 != b3 {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "grader report BLAKE3 mismatch: expected {b3}, got {}",
            raw.report_blake3
        )));
    }

    match (&raw.signature, expected_pub, require_signature) {
        (Some(sig), pinned, _) => {
            verify_domain_message(GRADER_REPORT_DOMAIN_BYTES, &bytes, sig, pinned)?;
        }
        (None, _, true) => {
            return Err(HardgroundError::InvalidSignature(
                "grader soundness report requires an Ed25519 signature".to_string(),
            ));
        }
        (None, _, false) => {}
    }

    Ok(GraderSoundnessRef {
        report_sha256: raw.report_sha256,
        report_blake3: raw.report_blake3,
        grader_kind: raw.grader_kind,
        passed: raw.passed,
    })
}

#[derive(Serialize)]
struct GateHashPayload<'a> {
    blocking_reasons: &'a [String],
    bundle_id: &'a str,
    bundle_sha256: &'a str,
    checks: &'a [GateCheckResult],
    #[serde(skip_serializing_if = "Option::is_none")]
    decontam_report_sha256: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grader_report_sha256: &'a Option<String>,
    passed: bool,
    schema_version: &'a str,
}

fn canonical_gate_bytes(report: &PreLoopGateReport) -> Result<Vec<u8>, HardgroundError> {
    let payload = GateHashPayload {
        blocking_reasons: &report.blocking_reasons,
        bundle_id: &report.bundle_id,
        bundle_sha256: &report.bundle_sha256,
        checks: &report.checks,
        decontam_report_sha256: &report.decontam_report_sha256,
        grader_report_sha256: &report.grader_report_sha256,
        passed: report.passed,
        schema_version: &report.schema_version,
    };
    Ok(serde_json::to_vec(&payload)?)
}

/// Evaluate all pre-training safety invariants and emit a signed `PreLoopGateReport`.
pub fn evaluate_pre_loop_gate(
    bundle: &VtbBundle,
    grader_report_json: Option<&str>,
    decontam_report: Option<&DecontaminationReport>,
    policy: &GatePolicy,
    expected_pub: Option<&VerifyingKey>,
    signing_key: Option<&SigningKey>,
) -> Result<PreLoopGateReport, HardgroundError> {
    if !policy.min_human_golden_floor.is_finite()
        || policy.min_human_golden_floor < MIN_HUMAN_GOLDEN_FLOOR
        || policy.min_human_golden_floor > 1.0
    {
        return Err(HardgroundError::HumanFloorViolation(format!(
            "policy.min_human_golden_floor ({}) must be in [{MIN_HUMAN_GOLDEN_FLOOR}, 1.0]",
            policy.min_human_golden_floor
        )));
    }

    let mut checks = Vec::new();
    let mut blocking_reasons = Vec::new();

    // 1. VTB integrity & signature verification
    match verify_vtb_bundle(bundle, expected_pub) {
        Ok(()) => {
            if policy.require_bundle_signature && bundle.signature.is_none() {
                let reason = "bundle_integrity failed: bundle missing required Ed25519 signature"
                    .to_string();
                blocking_reasons.push(reason.clone());
                checks.push(GateCheckResult {
                    name: "bundle_integrity".to_string(),
                    passed: false,
                    detail: reason,
                });
            } else {
                checks.push(GateCheckResult {
                    name: "bundle_integrity".to_string(),
                    passed: true,
                    detail: format!(
                        "VTB verified (sha256={}, merkle={})",
                        bundle.integrity.manifest_sha256, bundle.integrity.tasks_merkle_blake3
                    ),
                });
            }
        }
        Err(err) => {
            let reason = format!("bundle_integrity failed: {err}");
            blocking_reasons.push(reason.clone());
            checks.push(GateCheckResult {
                name: "bundle_integrity".to_string(),
                passed: false,
                detail: reason,
            });
        }
    }

    // 2. Human golden floor check
    let floor_ok =
        bundle.provenance_summary.human_golden_ratio + 1e-12 >= policy.min_human_golden_floor;
    let floor_detail = format!(
        "human_golden_ratio={:.4} (policy floor {:.4})",
        bundle.provenance_summary.human_golden_ratio, policy.min_human_golden_floor
    );
    if !floor_ok {
        blocking_reasons.push(format!("human_golden_floor failed: {floor_detail}"));
    }
    checks.push(GateCheckResult {
        name: "human_golden_floor".to_string(),
        passed: floor_ok,
        detail: floor_detail,
    });

    // 3. Cross-split leakage ceiling check
    let leakage_ok = bundle.leakage_report.passed
        && policy
            .max_cross_split_jaccard
            .is_none_or(|limit| bundle.leakage_report.observed_max_jaccard < limit);
    let leakage_detail = format!(
        "leakage_passed={} observed_max_jaccard={:.4}",
        bundle.leakage_report.passed, bundle.leakage_report.observed_max_jaccard
    );
    if !leakage_ok {
        blocking_reasons.push(format!("cross_split_leakage failed: {leakage_detail}"));
    }
    checks.push(GateCheckResult {
        name: "cross_split_leakage".to_string(),
        passed: leakage_ok,
        detail: leakage_detail,
    });

    // 4. Grader soundness check
    let mut grader_report_sha256: Option<String> = bundle
        .grader_soundness_ref
        .as_ref()
        .map(|r| r.report_sha256.clone());

    let grader_check = match (grader_report_json, &bundle.grader_soundness_ref) {
        (Some(json_str), attached) => {
            match verify_grader_report_json(json_str, expected_pub, policy.require_grader_signature)
            {
                Ok(verified) => {
                    grader_report_sha256 = Some(verified.report_sha256.clone());
                    let binding_ok = !policy.verify_soundness_binding
                        || attached.as_ref().is_none_or(|att| {
                            att.report_sha256 == verified.report_sha256
                                && att.report_blake3 == verified.report_blake3
                        });
                    if !binding_ok {
                        GateCheckResult {
                            name: "grader_soundness".to_string(),
                            passed: false,
                            detail: "supplied grader report digests do not match bundle.grader_soundness_ref".to_string(),
                        }
                    } else if !verified.passed {
                        GateCheckResult {
                            name: "grader_soundness".to_string(),
                            passed: false,
                            detail: format!(
                                "grader '{}' failed anti-hack fuzzing (sha256={})",
                                verified.grader_kind, verified.report_sha256
                            ),
                        }
                    } else {
                        GateCheckResult {
                            name: "grader_soundness".to_string(),
                            passed: true,
                            detail: format!(
                                "grader '{}' passed anti-hack fuzzing (sha256={})",
                                verified.grader_kind, verified.report_sha256
                            ),
                        }
                    }
                }
                Err(err) => GateCheckResult {
                    name: "grader_soundness".to_string(),
                    passed: false,
                    detail: format!("grader report verification failed: {err}"),
                },
            }
        }
        (None, Some(att)) => {
            if policy.require_grader_signature {
                GateCheckResult {
                    name: "grader_soundness".to_string(),
                    passed: false,
                    detail: "policy requires grader signature verification, so full grader report JSON must be supplied".to_string(),
                }
            } else {
                GateCheckResult {
                    name: "grader_soundness".to_string(),
                    passed: att.passed,
                    detail: format!(
                        "bundle grader_soundness_ref '{}' passed={} (sha256={})",
                        att.grader_kind, att.passed, att.report_sha256
                    ),
                }
            }
        }
        (None, None) => GateCheckResult {
            name: "grader_soundness".to_string(),
            passed: !policy.require_grader_soundness,
            detail: if policy.require_grader_soundness {
                "missing required grader soundness report".to_string()
            } else {
                "grader soundness not required by policy".to_string()
            },
        },
    };
    if !grader_check.passed {
        blocking_reasons.push(grader_check.detail.clone());
    }
    checks.push(grader_check);

    // 5. External benchmark decontamination check
    let mut decontam_report_sha256: Option<String> = None;
    let decontam_check = match decontam_report {
        Some(rep) => {
            decontam_report_sha256 = Some(rep.report_sha256.clone());
            let sig_key = if policy.require_decontam_signature || rep.signature.is_some() {
                expected_pub
            } else {
                None
            };
            match verify_decontam_report(rep, sig_key) {
                Ok(()) => {
                    if policy.require_decontam_signature && rep.signature.is_none() {
                        GateCheckResult {
                            name: "benchmark_decontamination".to_string(),
                            passed: false,
                            detail: "decontam report missing required Ed25519 signature"
                                .to_string(),
                        }
                    } else if let Some(ref b_sha) = rep.bundle_sha256
                        && *b_sha != bundle.integrity.manifest_sha256
                    {
                        GateCheckResult {
                            name: "benchmark_decontamination".to_string(),
                            passed: false,
                            detail: format!(
                                "decontam report bound to bundle {b_sha}, expected {}",
                                bundle.integrity.manifest_sha256
                            ),
                        }
                    } else if !rep.passed {
                        GateCheckResult {
                            name: "benchmark_decontamination".to_string(),
                            passed: false,
                            detail: format!(
                                "contamination detected (exact={}, ast={}, ngram={})",
                                rep.exact_matches, rep.ast_matches, rep.ngram_matches
                            ),
                        }
                    } else {
                        GateCheckResult {
                            name: "benchmark_decontamination".to_string(),
                            passed: true,
                            detail: format!(
                                "clean against {} benchmarks (sha256={})",
                                rep.benchmarks_checked, rep.report_sha256
                            ),
                        }
                    }
                }
                Err(err) => GateCheckResult {
                    name: "benchmark_decontamination".to_string(),
                    passed: false,
                    detail: format!("decontam report verification failed: {err}"),
                },
            }
        }
        None => GateCheckResult {
            name: "benchmark_decontamination".to_string(),
            passed: !policy.require_decontamination,
            detail: if policy.require_decontamination {
                "missing required external benchmark decontamination report".to_string()
            } else {
                "external benchmark decontamination not required by policy".to_string()
            },
        },
    };
    if !decontam_check.passed {
        blocking_reasons.push(decontam_check.detail.clone());
    }
    checks.push(decontam_check);

    let passed = blocking_reasons.is_empty();
    let mut report = PreLoopGateReport {
        schema_version: GATE_REPORT_SCHEMA.to_string(),
        passed,
        bundle_id: bundle.bundle_id.clone(),
        bundle_sha256: bundle.integrity.manifest_sha256.clone(),
        grader_report_sha256,
        decontam_report_sha256,
        checks,
        blocking_reasons,
        report_sha256: String::new(),
        report_blake3: String::new(),
        signature: None,
    };

    let bytes = canonical_gate_bytes(&report)?;
    report.report_sha256 = sha256_hex(&bytes);
    report.report_blake3 = blake3_hex(&bytes);
    if let Some(sk) = signing_key {
        report.signature = Some(sign_domain_message(sk, GATE_REPORT_DOMAIN, &bytes));
    }
    Ok(report)
}

/// Verify digests and optional Ed25519 signature of a `PreLoopGateReport`.
pub fn verify_gate_report(
    report: &PreLoopGateReport,
    expected_pub: Option<&VerifyingKey>,
) -> Result<(), HardgroundError> {
    if report.schema_version != GATE_REPORT_SCHEMA {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported gate report schema '{}', expected '{GATE_REPORT_SCHEMA}'",
            report.schema_version
        )));
    }
    let bytes = canonical_gate_bytes(report)?;
    let sha = sha256_hex(&bytes);
    if report.report_sha256 != sha {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "gate report SHA-256 mismatch: expected {sha}, got {}",
            report.report_sha256
        )));
    }
    let b3 = blake3_hex(&bytes);
    if report.report_blake3 != b3 {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "gate report BLAKE3 mismatch: expected {b3}, got {}",
            report.report_blake3
        )));
    }
    match (&report.signature, expected_pub) {
        (Some(sig), pinned) => verify_domain_message(GATE_REPORT_DOMAIN, &bytes, sig, pinned),
        (None, Some(_)) => Err(HardgroundError::InvalidSignature(
            "expected Ed25519 signature on gate report, but none was present".to_string(),
        )),
        (None, None) => Ok(()),
    }
}
