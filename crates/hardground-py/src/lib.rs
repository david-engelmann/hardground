//! Thin PyO3 native extension exposing `hardground-core` and `hardground-fuzz` as `hardground._native`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hardground_core::curriculum::stp::{
    RolloutRecord, StpConfig, ingest_stp_failures, parse_runner_rollouts_jsonl,
};
use hardground_core::{
    AuditReportInputs, AzrConfig, BenchmarkItem, BundleDiffReport, DEFAULT_ALPHA,
    DEFAULT_EVALUE_ALPHA, DEFAULT_KL_BUDGET, DEFAULT_MAX_DROP, DEFAULT_MIN_PROMOTION_N,
    DecontamConfig, DecontaminationReport, DsseEnvelope, DurerExportOptions, EvalCone,
    EvalConeDiffReport, ExportFormat, GatePolicy, GraderSoundnessRef, HardgroundError,
    ImportPreset, PreLoopGateReport, PromotionConfig, PromotionReport, ReferenceQuarantine,
    ReportFormat, RetentionBatteryReport, RetentionConfig, RetentionReport, SplitConfig,
    TaskDomain, TaskInput, VtbBundle, alpha_from_z_loss, attach_grader_soundness_ref, blake3_hex,
    build_eval_cone, build_reference_quarantine, build_vtb_bundle, check_bundle_leakage,
    claim_test_slice, create_dsse_attestation, decontaminate_bundle, diff_bundles, diff_eval_cones,
    evaluate_pre_loop_gate, evaluate_promotion_jsonl, evaluate_retention_battery,
    evaluate_retention_jsonl, evaluate_retention_pairs, exact_mcnemar_pvalue, export_bundle,
    export_durer_with_options, filter_quarantined_tasks, generate_signing_key, import_preset_csv,
    import_preset_jsonl, import_preset_parquet, key_id_from_verifying_key, paired_e_value,
    paired_z_score, parse_benchmark_jsonl, pin_eval_cone, read_tasks_parquet,
    read_test_slice_ledger, render_audit_report, row_key, sequential_e_process, sha256_hex,
    sign_test_p_loss, sign_vtb_bundle, signing_key_from_hex, stouffer_combined_z,
    synthesize_azr_triplets, verify_decontam_report, verify_dsse_attestation, verify_eval_cone,
    verify_gate_report, verify_reference_quarantine, verify_vtb_bundle, verify_vtb_bundle_path,
    verifying_key_from_hex, write_vtb_bundle_sidecar,
};
use hardground_fuzz::{
    AuditOptions, DEFAULT_MAX_GUESS_RATE, DEFAULT_MIN_WRONG_ANSWERS, DEFAULT_SQL_WORLDS,
    GraderKind, GraderSoundnessReport, GraderTarget, GraderVacuityConfig, MutationConfig, PassMode,
    ResourceLimits, SqlWorldCase, audit_grader_full, check_sql_worlds_sqlite,
    detect_vacuous_sql_tasks, filter_vacuous_sql_tasks, is_sqlite_available, is_vacuous_sql_rows,
    probe_grader_vacuity, probe_grader_vacuity_target, verify_grader_report,
};
use pyo3::exceptions::{PyFileNotFoundError, PyValueError};
use pyo3::prelude::*;
use serde_json::Value;

pyo3::create_exception!(_native, LeakageError, PyValueError);
pyo3::create_exception!(_native, HumanFloorError, PyValueError);
pyo3::create_exception!(_native, IntegrityError, PyValueError);

fn map_err(err: HardgroundError) -> PyErr {
    match err {
        HardgroundError::NotFound(msg) => PyFileNotFoundError::new_err(msg),
        HardgroundError::LeakageDetected(msg) => LeakageError::new_err(msg),
        HardgroundError::HumanFloorViolation(msg) => HumanFloorError::new_err(msg),
        HardgroundError::IntegrityMismatch(msg) | HardgroundError::InvalidSignature(msg) => {
            IntegrityError::new_err(msg)
        }
        other => PyValueError::new_err(other.to_string()),
    }
}

fn parse_domain(s: &str) -> PyResult<TaskDomain> {
    match s.trim().to_ascii_lowercase().as_str() {
        "python" => Ok(TaskDomain::Python),
        "sql" => Ok(TaskDomain::Sql),
        "json" => Ok(TaskDomain::Json),
        "lean4" => Ok(TaskDomain::Lean4),
        "shell" => Ok(TaskDomain::Shell),
        "math" => Ok(TaskDomain::Math),
        "general" => Ok(TaskDomain::General),
        other => Err(PyValueError::new_err(format!(
            "unsupported domain '{other}'"
        ))),
    }
}

#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pyfunction]
#[pyo3(name = "sha256_hex")]
fn py_sha256_hex(data: &[u8]) -> String {
    sha256_hex(data)
}

#[pyfunction]
#[pyo3(name = "blake3_hex")]
fn py_blake3_hex(data: &[u8]) -> String {
    blake3_hex(data)
}

#[pyfunction]
#[pyo3(name = "keygen_json")]
fn py_keygen_json() -> PyResult<String> {
    let sk = generate_signing_key().map_err(map_err)?;
    let vk = sk.verifying_key();
    let payload = serde_json::json!({
        "secret_key_hex": hex::encode(sk.to_bytes()),
        "public_key_hex": hex::encode(vk.to_bytes()),
        "key_id": key_id_from_verifying_key(&vk),
    });
    serde_json::to_string(&payload).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "build_bundle_json", signature = (
    bundle_id,
    task_suite,
    train_pool_json,
    test_pool_json,
    config_json = None,
    signing_key_hex = None,
    drop_vacuous = false,
    quarantine_json = None,
    quarantine_pub_key_hex = None
))]
#[allow(clippy::too_many_arguments)]
fn py_build_bundle_json(
    bundle_id: &str,
    task_suite: &str,
    train_pool_json: &str,
    test_pool_json: &str,
    config_json: Option<&str>,
    signing_key_hex: Option<&str>,
    drop_vacuous: bool,
    quarantine_json: Option<&str>,
    quarantine_pub_key_hex: Option<&str>,
) -> PyResult<String> {
    let mut train_pool: Vec<TaskInput> =
        serde_json::from_str(train_pool_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let mut test_pool: Vec<TaskInput> =
        serde_json::from_str(test_pool_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    if drop_vacuous {
        let use_sqlite = is_sqlite_available();
        train_pool = filter_vacuous_sql_tasks(&train_pool, use_sqlite)
            .map_err(map_err)?
            .0;
        test_pool = filter_vacuous_sql_tasks(&test_pool, use_sqlite)
            .map_err(map_err)?
            .0;
    }
    if let Some(q_raw) = quarantine_json {
        let q: ReferenceQuarantine =
            serde_json::from_str(q_raw).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let vk = match quarantine_pub_key_hex {
            Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
            None => None,
        };
        verify_reference_quarantine(&q, vk.as_ref()).map_err(map_err)?;
        train_pool = filter_quarantined_tasks(&train_pool, &q).0;
        test_pool = filter_quarantined_tasks(&test_pool, &q).0;
    }
    let cfg: SplitConfig = match config_json {
        Some(raw) => serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
        None => SplitConfig::default(),
    };
    let mut bundle = build_vtb_bundle(bundle_id, task_suite, &train_pool, &test_pool, &cfg, None)
        .map_err(map_err)?;
    if let Some(sk_hex) = signing_key_hex {
        let sk = signing_key_from_hex(sk_hex).map_err(map_err)?;
        sign_vtb_bundle(&mut bundle, &sk).map_err(map_err)?;
    }
    serde_json::to_string(&bundle).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_bundle_json", signature = (bundle_json, public_key_hex = None))]
fn py_verify_bundle_json(bundle_json: &str, public_key_hex: Option<&str>) -> PyResult<()> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let vk = match public_key_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    verify_vtb_bundle(&bundle, vk.as_ref()).map_err(map_err)
}

#[pyfunction]
#[pyo3(name = "write_bundle_sidecar", signature = (
    bundle_json,
    manifest_path,
    sidecar_filename = "tasks.jsonl",
    signing_key_hex = None
))]
fn py_write_bundle_sidecar(
    bundle_json: &str,
    manifest_path: &str,
    sidecar_filename: &str,
    signing_key_hex: Option<&str>,
) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let sk = match signing_key_hex {
        Some(h) => Some(signing_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let manifest = write_vtb_bundle_sidecar(
        &bundle,
        Path::new(manifest_path),
        sidecar_filename,
        sk.as_ref(),
    )
    .map_err(map_err)?;
    serde_json::to_string(&manifest).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_bundle_path", signature = (manifest_path, public_key_hex = None))]
fn py_verify_bundle_path(manifest_path: &str, public_key_hex: Option<&str>) -> PyResult<String> {
    let vk = match public_key_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let hydrated =
        verify_vtb_bundle_path(Path::new(manifest_path), vk.as_ref()).map_err(map_err)?;
    serde_json::to_string(&hydrated).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "leak_check_bundle_json", signature = (bundle_json, max_jaccard = None))]
fn py_leak_check_bundle_json(bundle_json: &str, max_jaccard: Option<f64>) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let mut cfg = bundle.split_config.clone();
    if let Some(mj) = max_jaccard {
        cfg.max_cross_split_jaccard = mj;
    }
    let report = check_bundle_leakage(&bundle.tasks, &cfg);
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "audit_grader_command_json", signature = (
    kind,
    program,
    args,
    script_path = None,
    timeout_ms = 1500,
    pass_mode = "exit_code",
    signing_key_hex = None,
    mutations_per_seed = 0,
    mutate_seed = 0,
    max_cpu_secs = 5,
    extra_probes = vec![],
    benign_payloads = vec![],
    sql_worlds = None,
    max_processes = None
))]
#[allow(clippy::too_many_arguments)]
fn py_audit_grader_command_json(
    kind: &str,
    program: &str,
    args: Vec<String>,
    script_path: Option<&str>,
    timeout_ms: u64,
    pass_mode: &str,
    signing_key_hex: Option<&str>,
    mutations_per_seed: usize,
    mutate_seed: u64,
    max_cpu_secs: u64,
    extra_probes: Vec<String>,
    benign_payloads: Vec<String>,
    sql_worlds: Option<usize>,
    max_processes: Option<u64>,
) -> PyResult<String> {
    let parsed_kind = GraderKind::parse(kind).map_err(map_err)?;
    let parsed_pass_mode = match pass_mode.trim().to_ascii_lowercase().as_str() {
        "exit_code" | "exit-code" => PassMode::ExitCodeZero,
        "json_reward" | "json-reward" => PassMode::JsonRewardPositive,
        other => {
            return Err(PyValueError::new_err(format!(
                "unsupported pass_mode '{other}'"
            )));
        }
    };
    let sk = match signing_key_hex {
        Some(h) => Some(signing_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let target = GraderTarget::Command {
        program: program.to_string(),
        args,
        script_path: script_path.map(PathBuf::from),
        timeout_ms,
        pass_mode: parsed_pass_mode,
    };
    let options = AuditOptions {
        limits: ResourceLimits {
            max_cpu_secs,
            max_processes,
            ..ResourceLimits::default()
        },
        mutation: MutationConfig {
            seed: mutate_seed,
            mutations_per_seed,
        },
        extra_probes,
        benign_payloads,
        sql_worlds,
        ..AuditOptions::default()
    };
    let report = audit_grader_full(parsed_kind, &target, sk.as_ref(), &options).map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "audit_grader_regex_json", signature = (
    pattern,
    expected_exact,
    signing_key_hex = None,
    extra_probes = vec![],
    benign_payloads = vec![]
))]
fn py_audit_grader_regex_json(
    pattern: &str,
    expected_exact: &str,
    signing_key_hex: Option<&str>,
    extra_probes: Vec<String>,
    benign_payloads: Vec<String>,
) -> PyResult<String> {
    let sk = match signing_key_hex {
        Some(h) => Some(signing_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let target = GraderTarget::RegexSpec {
        pattern: pattern.to_string(),
        expected_exact: expected_exact.to_string(),
    };
    let options = AuditOptions {
        extra_probes,
        benign_payloads,
        ..AuditOptions::default()
    };
    let report = audit_grader_full(GraderKind::JsonRegex, &target, sk.as_ref(), &options)
        .map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_grader_report_json", signature = (report_json, public_key_hex = None))]
fn py_verify_grader_report_json(report_json: &str, public_key_hex: Option<&str>) -> PyResult<()> {
    let report: GraderSoundnessReport =
        serde_json::from_str(report_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let vk = match public_key_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    verify_grader_report(&report, vk.as_ref()).map_err(map_err)
}

#[pyfunction]
#[pyo3(name = "synth_azr_json", signature = (
    domain,
    count,
    seed = 0,
    holdout_bundle_json = None,
    kernel_verify = false
))]
fn py_synth_azr_json(
    domain: &str,
    count: usize,
    seed: u64,
    holdout_bundle_json: Option<&str>,
    kernel_verify: bool,
) -> PyResult<String> {
    let holdouts = match holdout_bundle_json {
        Some(raw) => {
            let b: VtbBundle =
                serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?;
            b.tasks
        }
        None => Vec::new(),
    };
    let cfg = AzrConfig {
        domain: parse_domain(domain)?,
        count,
        seed,
        kernel_verify,
        ..AzrConfig::default()
    };
    let triplets = synthesize_azr_triplets(&cfg, &holdouts).map_err(map_err)?;
    serde_json::to_string(&triplets).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "ingest_stp_json", signature = (
    rollouts_json,
    human_golden_json,
    config_json = None,
    holdout_bundle_json = None
))]
fn py_ingest_stp_json(
    rollouts_json: &str,
    human_golden_json: &str,
    config_json: Option<&str>,
    holdout_bundle_json: Option<&str>,
) -> PyResult<String> {
    let rollouts: Vec<RolloutRecord> =
        serde_json::from_str(rollouts_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let human_golden: Vec<TaskInput> = serde_json::from_str(human_golden_json)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let cfg: StpConfig = match config_json {
        Some(raw) => serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
        None => StpConfig::default(),
    };
    let holdouts = match holdout_bundle_json {
        Some(raw) => {
            let b: VtbBundle =
                serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?;
            b.tasks
        }
        None => Vec::new(),
    };
    let res = ingest_stp_failures(&rollouts, &human_golden, &holdouts, &cfg).map_err(map_err)?;
    serde_json::to_string(&res).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "parse_runner_rollouts_jsonl")]
fn py_parse_runner_rollouts_jsonl(jsonl: &str) -> PyResult<String> {
    let records = parse_runner_rollouts_jsonl(jsonl).map_err(map_err)?;
    serde_json::to_string(&records).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "parse_benchmark_jsonl")]
fn py_parse_benchmark_jsonl(jsonl: &str) -> PyResult<String> {
    let items = parse_benchmark_jsonl(jsonl).map_err(map_err)?;
    serde_json::to_string(&items).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "decontaminate_bundle_json", signature = (
    bundle_json,
    benchmarks_json,
    config_json = None,
    signing_key_hex = None
))]
fn py_decontaminate_bundle_json(
    bundle_json: &str,
    benchmarks_json: &str,
    config_json: Option<&str>,
    signing_key_hex: Option<&str>,
) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let benchmarks: Vec<BenchmarkItem> =
        serde_json::from_str(benchmarks_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let cfg: DecontamConfig = match config_json {
        Some(raw) => serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
        None => DecontamConfig::default(),
    };
    let sk = match signing_key_hex {
        Some(h) => Some(signing_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let report = decontaminate_bundle(&bundle, &benchmarks, &cfg, sk.as_ref()).map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_decontam_report_json", signature = (report_json, public_key_hex = None))]
fn py_verify_decontam_report_json(report_json: &str, public_key_hex: Option<&str>) -> PyResult<()> {
    let report: DecontaminationReport =
        serde_json::from_str(report_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let vk = match public_key_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    verify_decontam_report(&report, vk.as_ref()).map_err(map_err)
}

#[pyfunction]
#[pyo3(name = "attach_grader_soundness_json", signature = (
    bundle_json,
    grader_report_json,
    signing_key_hex = None
))]
fn py_attach_grader_soundness_json(
    bundle_json: &str,
    grader_report_json: &str,
    signing_key_hex: Option<&str>,
) -> PyResult<String> {
    let mut bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let grader_report: GraderSoundnessReport = serde_json::from_str(grader_report_json)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let sref = GraderSoundnessRef {
        report_sha256: grader_report.report_sha256,
        report_blake3: grader_report.report_blake3,
        grader_kind: grader_report.grader_kind.as_str().to_string(),
        passed: grader_report.passed,
    };
    let sk = match signing_key_hex {
        Some(h) => Some(signing_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    attach_grader_soundness_ref(&mut bundle, sref, sk.as_ref()).map_err(map_err)?;
    serde_json::to_string(&bundle).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "evaluate_pre_loop_gate_json", signature = (
    bundle_json,
    grader_report_json = None,
    decontam_report_json = None,
    policy_json = None,
    public_key_hex = None,
    signing_key_hex = None
))]
fn py_evaluate_pre_loop_gate_json(
    bundle_json: &str,
    grader_report_json: Option<&str>,
    decontam_report_json: Option<&str>,
    policy_json: Option<&str>,
    public_key_hex: Option<&str>,
    signing_key_hex: Option<&str>,
) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let decontam: Option<DecontaminationReport> = match decontam_report_json {
        Some(raw) => {
            Some(serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?)
        }
        None => None,
    };
    let policy: GatePolicy = match policy_json {
        Some(raw) => serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
        None => GatePolicy::default(),
    };
    let vk = match public_key_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let sk = match signing_key_hex {
        Some(h) => Some(signing_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let report = evaluate_pre_loop_gate(
        &bundle,
        grader_report_json,
        decontam.as_ref(),
        &policy,
        vk.as_ref(),
        sk.as_ref(),
    )
    .map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_gate_report_json", signature = (report_json, public_key_hex = None))]
fn py_verify_gate_report_json(report_json: &str, public_key_hex: Option<&str>) -> PyResult<()> {
    let report: PreLoopGateReport =
        serde_json::from_str(report_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let vk = match public_key_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    verify_gate_report(&report, vk.as_ref()).map_err(map_err)
}

fn resolve_retention_config(
    max_drop: f64,
    alpha: Option<f64>,
    z_loss: Option<f64>,
) -> PyResult<RetentionConfig> {
    if alpha.is_some() && z_loss.is_some() {
        return Err(PyValueError::new_err(
            "specify at most one of alpha or z_loss",
        ));
    }
    let effective_alpha = match (alpha, z_loss) {
        (Some(a), None) => a,
        (None, Some(z)) => alpha_from_z_loss(z).map_err(map_err)?,
        (None, None) => DEFAULT_ALPHA,
        (Some(_), Some(_)) => unreachable!(),
    };
    Ok(RetentionConfig {
        max_drop,
        alpha: effective_alpha,
        z_loss,
    })
}

#[pyfunction]
#[pyo3(name = "detect_vacuous_sql_json", signature = (tasks_json, use_sqlite = true))]
fn py_detect_vacuous_sql_json(tasks_json: &str, use_sqlite: bool) -> PyResult<String> {
    let tasks: Vec<TaskInput> =
        serde_json::from_str(tasks_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let report = detect_vacuous_sql_tasks(&tasks, use_sqlite).map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "filter_vacuous_sql_json", signature = (tasks_json, use_sqlite = true))]
fn py_filter_vacuous_sql_json(tasks_json: &str, use_sqlite: bool) -> PyResult<String> {
    let tasks: Vec<TaskInput> =
        serde_json::from_str(tasks_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let (clean, report) = filter_vacuous_sql_tasks(&tasks, use_sqlite).map_err(map_err)?;
    let payload = serde_json::json!({
        "tasks": clean,
        "report": report,
    });
    serde_json::to_string(&payload).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "is_vacuous_sql_rows_json")]
fn py_is_vacuous_sql_rows_json(rows_json: &str) -> PyResult<bool> {
    let rows: Vec<Vec<Value>> =
        serde_json::from_str(rows_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(is_vacuous_sql_rows(&rows))
}

#[pyfunction]
#[pyo3(name = "check_sql_worlds_json", signature = (cases_json, worlds = DEFAULT_SQL_WORLDS))]
fn py_check_sql_worlds_json(cases_json: &str, worlds: usize) -> PyResult<String> {
    let cases: Vec<SqlWorldCase> =
        serde_json::from_str(cases_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let report = check_sql_worlds_sqlite(&cases, worlds).map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "build_eval_cone_json", signature = (
    bundle_json,
    manifest_sha256,
    eval_config_json = None,
    extra_grader_sources_json = None
))]
fn py_build_eval_cone_json(
    bundle_json: &str,
    manifest_sha256: &str,
    eval_config_json: Option<&str>,
    extra_grader_sources_json: Option<&str>,
) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let eval_config: BTreeMap<String, Value> = match eval_config_json {
        Some(raw) => serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
        None => BTreeMap::new(),
    };
    let extra_sources: BTreeMap<String, String> = match extra_grader_sources_json {
        Some(raw) => serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?,
        None => BTreeMap::new(),
    };
    let cone =
        build_eval_cone(&bundle, manifest_sha256, eval_config, extra_sources).map_err(map_err)?;
    serde_json::to_string(&cone).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_eval_cone_json")]
fn py_verify_eval_cone_json(cone_json: &str) -> PyResult<()> {
    let cone: EvalCone =
        serde_json::from_str(cone_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    verify_eval_cone(&cone).map_err(map_err)
}

#[pyfunction]
#[pyo3(name = "pin_eval_cone_json")]
fn py_pin_eval_cone_json(out_dir: &str, cone_json: &str) -> PyResult<String> {
    let cone: EvalCone =
        serde_json::from_str(cone_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    pin_eval_cone(Path::new(out_dir), &cone).map_err(map_err)
}

#[pyfunction]
#[pyo3(name = "claim_test_slice_json")]
fn py_claim_test_slice_json(
    ledger_path: &str,
    task: &str,
    slice_index: usize,
    slice_size: usize,
    owner: &str,
) -> PyResult<String> {
    let claim = claim_test_slice(Path::new(ledger_path), task, slice_index, slice_size, owner)
        .map_err(map_err)?;
    serde_json::to_string(&claim).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "read_test_slice_ledger_json")]
fn py_read_test_slice_ledger_json(ledger_path: &str) -> PyResult<String> {
    let claims = read_test_slice_ledger(Path::new(ledger_path)).map_err(map_err)?;
    serde_json::to_string(&claims).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "sign_test_p_loss")]
fn py_sign_test_p_loss(wins: usize, losses: usize) -> f64 {
    sign_test_p_loss(wins, losses)
}

#[pyfunction]
#[pyo3(name = "alpha_from_z_loss")]
fn py_alpha_from_z_loss(z_loss: f64) -> PyResult<f64> {
    alpha_from_z_loss(z_loss).map_err(map_err)
}

#[pyfunction]
#[pyo3(name = "evaluate_retention_jsonl_json", signature = (
    base_path,
    cand_path,
    max_drop = DEFAULT_MAX_DROP,
    alpha = None,
    z_loss = None
))]
fn py_evaluate_retention_jsonl_json(
    base_path: &str,
    cand_path: &str,
    max_drop: f64,
    alpha: Option<f64>,
    z_loss: Option<f64>,
) -> PyResult<String> {
    let cfg = resolve_retention_config(max_drop, alpha, z_loss)?;
    let report = evaluate_retention_jsonl(Path::new(base_path), Path::new(cand_path), &cfg)
        .map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "evaluate_retention_pairs_json", signature = (
    base_json,
    cand_json,
    max_drop = DEFAULT_MAX_DROP,
    alpha = None,
    z_loss = None
))]
fn py_evaluate_retention_pairs_json(
    base_json: &str,
    cand_json: &str,
    max_drop: f64,
    alpha: Option<f64>,
    z_loss: Option<f64>,
) -> PyResult<String> {
    let base: BTreeMap<String, bool> =
        serde_json::from_str(base_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let cand: BTreeMap<String, bool> =
        serde_json::from_str(cand_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let cfg = resolve_retention_config(max_drop, alpha, z_loss)?;
    let raw_base = base.len();
    let raw_cand = cand.len();
    let report =
        evaluate_retention_pairs(&base, &cand, raw_base, raw_cand, &cfg).map_err(map_err)?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "export_bundle", signature = (
    bundle_json,
    format,
    out_dir,
    worlds = DEFAULT_SQL_WORLDS,
    sealed_exam = false,
    slice_owner = None,
    slice_index = None,
    slice_size = None,
    sealed_note = None
))]
#[allow(clippy::too_many_arguments)]
fn py_export_bundle(
    bundle_json: &str,
    format: &str,
    out_dir: &str,
    worlds: usize,
    sealed_exam: bool,
    slice_owner: Option<&str>,
    slice_index: Option<usize>,
    slice_size: Option<usize>,
    sealed_note: Option<&str>,
) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    verify_vtb_bundle(&bundle, None).map_err(map_err)?;
    let fmt = ExportFormat::parse(format).map_err(map_err)?;
    let summary = if fmt == ExportFormat::Durer {
        let opts = DurerExportOptions {
            worlds,
            sealed_exam,
            slice_owner: slice_owner.map(ToOwned::to_owned),
            slice_index,
            slice_size,
            sealed_note: sealed_note.map(ToOwned::to_owned),
        };
        export_durer_with_options(&bundle, Path::new(out_dir), &opts).map_err(map_err)?
    } else {
        if sealed_exam || slice_owner.is_some() || slice_index.is_some() || slice_size.is_some() {
            return Err(PyValueError::new_err(
                "sealed_exam and slice_* options are only supported for format='durer'",
            ));
        }
        export_bundle(&bundle, fmt, Path::new(out_dir)).map_err(map_err)?
    };
    serde_json::to_string(&summary).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "row_key")]
fn py_row_key(prompt: &str, reference: &str) -> String {
    row_key(prompt, reference)
}

#[pyfunction]
#[pyo3(name = "build_reference_quarantine_json", signature = (
    task_suite,
    reason,
    rejected_keys,
    signing_key_hex = None
))]
fn py_build_reference_quarantine_json(
    task_suite: &str,
    reason: &str,
    rejected_keys: Vec<String>,
    signing_key_hex: Option<&str>,
) -> PyResult<String> {
    let sk = match signing_key_hex {
        Some(h) => Some(signing_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    let q = build_reference_quarantine(task_suite, reason, &rejected_keys, sk.as_ref())
        .map_err(map_err)?;
    serde_json::to_string(&q).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_reference_quarantine_json", signature = (
    quarantine_json,
    public_key_hex = None
))]
fn py_verify_reference_quarantine_json(
    quarantine_json: &str,
    public_key_hex: Option<&str>,
) -> PyResult<()> {
    let q: ReferenceQuarantine =
        serde_json::from_str(quarantine_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let vk = match public_key_hex {
        Some(h) => Some(verifying_key_from_hex(h).map_err(map_err)?),
        None => None,
    };
    verify_reference_quarantine(&q, vk.as_ref()).map_err(map_err)
}

#[pyfunction]
#[pyo3(name = "filter_quarantined_tasks_json")]
fn py_filter_quarantined_tasks_json(tasks_json: &str, quarantine_json: &str) -> PyResult<String> {
    let tasks: Vec<TaskInput> =
        serde_json::from_str(tasks_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let q: ReferenceQuarantine =
        serde_json::from_str(quarantine_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let (kept, dropped) = filter_quarantined_tasks(&tasks, &q);
    let payload = serde_json::json!({
        "tasks": kept,
        "dropped": dropped,
    });
    serde_json::to_string(&payload).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "paired_z_score")]
fn py_paired_z_score(wins: usize, losses: usize) -> f64 {
    paired_z_score(wins, losses)
}

#[pyfunction]
#[pyo3(name = "exact_mcnemar_pvalue")]
fn py_exact_mcnemar_pvalue(wins: usize, losses: usize) -> f64 {
    exact_mcnemar_pvalue(wins, losses)
}

#[pyfunction]
#[pyo3(name = "stouffer_combined_z")]
fn py_stouffer_combined_z(zs: Vec<f64>) -> f64 {
    stouffer_combined_z(&zs)
}

#[pyfunction]
#[pyo3(name = "paired_e_value_json", signature = (
    discordant_gain,
    discordant_loss,
    alpha = DEFAULT_EVALUE_ALPHA
))]
fn py_paired_e_value_json(
    discordant_gain: usize,
    discordant_loss: usize,
    alpha: f64,
) -> PyResult<String> {
    let rep = paired_e_value(discordant_gain, discordant_loss, alpha).map_err(map_err)?;
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "sequential_e_process_json", signature = (
    rounds,
    alpha = DEFAULT_EVALUE_ALPHA
))]
fn py_sequential_e_process_json(rounds: Vec<(usize, usize)>, alpha: f64) -> PyResult<String> {
    let rep = sequential_e_process(&rounds, alpha).map_err(map_err)?;
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "evaluate_retention_battery_json", signature = (
    pairs,
    max_drop = DEFAULT_MAX_DROP,
    alpha = None,
    z_loss = None
))]
fn py_evaluate_retention_battery_json(
    pairs: Vec<(String, String, String)>,
    max_drop: f64,
    alpha: Option<f64>,
    z_loss: Option<f64>,
) -> PyResult<String> {
    let cfg = resolve_retention_config(max_drop, alpha, z_loss)?;
    let mapped: Vec<(String, PathBuf, PathBuf)> = pairs
        .into_iter()
        .map(|(t, b, c)| (t, PathBuf::from(b), PathBuf::from(c)))
        .collect();
    let rep = evaluate_retention_battery(&mapped, &cfg).map_err(map_err)?;
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "evaluate_promotion_jsonl_json", signature = (
    base_path,
    cand_path,
    min_n = DEFAULT_MIN_PROMOTION_N,
    z_threshold = 2.0,
    require_evalue = false,
    evalue_alpha = DEFAULT_EVALUE_ALPHA,
    anchor_kl = None,
    kl_budget = Some(DEFAULT_KL_BUDGET),
    total_variation = None,
    tv_cap = None,
    retention_battery_json = None
))]
#[allow(clippy::too_many_arguments)]
fn py_evaluate_promotion_jsonl_json(
    base_path: &str,
    cand_path: &str,
    min_n: usize,
    z_threshold: f64,
    require_evalue: bool,
    evalue_alpha: f64,
    anchor_kl: Option<f64>,
    kl_budget: Option<f64>,
    total_variation: Option<f64>,
    tv_cap: Option<f64>,
    retention_battery_json: Option<&str>,
) -> PyResult<String> {
    let retention: Option<RetentionBatteryReport> = match retention_battery_json {
        Some(raw) => {
            Some(serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?)
        }
        None => None,
    };
    let cfg = PromotionConfig {
        min_n,
        z_threshold,
        require_evalue,
        evalue_alpha,
        anchor_kl,
        kl_budget,
        total_variation,
        tv_cap,
    };
    let rep = evaluate_promotion_jsonl(
        Path::new(base_path),
        Path::new(cand_path),
        &cfg,
        retention.as_ref(),
    )
    .map_err(map_err)?;
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "create_dsse_attestation_json", signature = (
    bundle_json,
    gate_report_json,
    signing_key_hex,
    eval_cone_json = None,
    quarantine_json = None
))]
fn py_create_dsse_attestation_json(
    bundle_json: &str,
    gate_report_json: &str,
    signing_key_hex: &str,
    eval_cone_json: Option<&str>,
    quarantine_json: Option<&str>,
) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let gate: PreLoopGateReport =
        serde_json::from_str(gate_report_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let cone: Option<EvalCone> = match eval_cone_json {
        Some(raw) => {
            Some(serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?)
        }
        None => None,
    };
    let q: Option<ReferenceQuarantine> = match quarantine_json {
        Some(raw) => {
            Some(serde_json::from_str(raw).map_err(|e| PyValueError::new_err(e.to_string()))?)
        }
        None => None,
    };
    let sk = signing_key_from_hex(signing_key_hex).map_err(map_err)?;
    let env =
        create_dsse_attestation(&bundle, &gate, cone.as_ref(), q.as_ref(), &sk).map_err(map_err)?;
    serde_json::to_string(&env).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "verify_dsse_attestation_json")]
fn py_verify_dsse_attestation_json(envelope_json: &str, public_key_hex: &str) -> PyResult<String> {
    let env: DsseEnvelope =
        serde_json::from_str(envelope_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let vk = verifying_key_from_hex(public_key_hex).map_err(map_err)?;
    let stmt = verify_dsse_attestation(&env, &vk).map_err(map_err)?;
    serde_json::to_string(&stmt).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "import_preset_jsonl", signature = (
    preset,
    raw_jsonl,
    source_uri,
    license = "unknown",
    human_verified = false
))]
fn py_import_preset_jsonl(
    preset: &str,
    raw_jsonl: &str,
    source_uri: &str,
    license: &str,
    human_verified: bool,
) -> PyResult<String> {
    let parsed = ImportPreset::parse(preset).map_err(map_err)?;
    let rows = import_preset_jsonl(parsed, raw_jsonl, source_uri, license, human_verified)
        .map_err(map_err)?;
    serde_json::to_string(&rows).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "import_preset_csv", signature = (
    preset,
    raw_csv,
    source_uri,
    license = "unknown",
    human_verified = false
))]
fn py_import_preset_csv(
    preset: &str,
    raw_csv: &str,
    source_uri: &str,
    license: &str,
    human_verified: bool,
) -> PyResult<String> {
    let parsed = ImportPreset::parse(preset).map_err(map_err)?;
    let rows =
        import_preset_csv(parsed, raw_csv, source_uri, license, human_verified).map_err(map_err)?;
    serde_json::to_string(&rows).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "import_preset_parquet", signature = (
    preset,
    path,
    source_uri,
    license = "unknown",
    human_verified = false
))]
fn py_import_preset_parquet(
    preset: &str,
    path: &str,
    source_uri: &str,
    license: &str,
    human_verified: bool,
) -> PyResult<String> {
    let parsed = ImportPreset::parse(preset).map_err(map_err)?;
    let rows = import_preset_parquet(parsed, Path::new(path), source_uri, license, human_verified)
        .map_err(map_err)?;
    serde_json::to_string(&rows).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "read_tasks_parquet_json")]
fn py_read_tasks_parquet_json(path: &str) -> PyResult<String> {
    let rows = read_tasks_parquet(Path::new(path)).map_err(map_err)?;
    serde_json::to_string(&rows).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "diff_bundles_json")]
fn py_diff_bundles_json(left_json: &str, right_json: &str) -> PyResult<String> {
    let left: VtbBundle =
        serde_json::from_str(left_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let right: VtbBundle =
        serde_json::from_str(right_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let rep = diff_bundles(&left, &right);
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "diff_eval_cones_json")]
fn py_diff_eval_cones_json(left_json: &str, right_json: &str) -> PyResult<String> {
    let left: EvalCone =
        serde_json::from_str(left_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let right: EvalCone =
        serde_json::from_str(right_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let rep = diff_eval_cones(&left, &right);
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

macro_rules! opt_field {
    ($obj:expr, $key:expr, $ty:ty) => {
        match $obj.get($key) {
            None | Some(Value::Null) => None,
            Some(v) => Some(serde_json::from_value::<$ty>(v.clone()).map_err(|e| {
                PyValueError::new_err(format!("invalid report field '{}': {e}", $key))
            })?),
        }
    };
}

#[pyfunction]
#[pyo3(name = "render_audit_report_json", signature = (inputs_json, format = "md"))]
fn py_render_audit_report_json(inputs_json: &str, format: &str) -> PyResult<String> {
    let fmt = ReportFormat::parse(format).map_err(map_err)?;
    let obj: Value =
        serde_json::from_str(inputs_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let title: Option<String> = opt_field!(obj, "title", String);
    let bundle: Option<VtbBundle> = opt_field!(obj, "bundle", VtbBundle);
    let gate: Option<PreLoopGateReport> = opt_field!(obj, "gate", PreLoopGateReport);
    let grader_soundness: Option<Value> = opt_field!(obj, "grader_soundness", Value);
    let decontam: Option<DecontaminationReport> =
        opt_field!(obj, "decontam", DecontaminationReport);
    let eval_cone: Option<EvalCone> = opt_field!(obj, "eval_cone", EvalCone);
    let quarantine: Option<ReferenceQuarantine> =
        opt_field!(obj, "quarantine", ReferenceQuarantine);
    let retention: Option<RetentionReport> = opt_field!(obj, "retention", RetentionReport);
    let retention_battery: Option<RetentionBatteryReport> =
        opt_field!(obj, "retention_battery", RetentionBatteryReport);
    let promotion: Option<PromotionReport> = opt_field!(obj, "promotion", PromotionReport);
    let vacuity: Option<Value> = opt_field!(obj, "vacuity", Value);
    let multi_world: Option<Value> = opt_field!(obj, "multi_world", Value);
    let grader_vacuity_probe: Option<Value> = opt_field!(obj, "grader_vacuity_probe", Value);
    let attestation: Option<DsseEnvelope> = opt_field!(obj, "attestation", DsseEnvelope);
    let bundle_diff: Option<BundleDiffReport> = opt_field!(obj, "bundle_diff", BundleDiffReport);
    let cone_diff: Option<EvalConeDiffReport> = opt_field!(obj, "cone_diff", EvalConeDiffReport);

    let inputs = AuditReportInputs {
        title: title.as_deref(),
        bundle: bundle.as_ref(),
        gate: gate.as_ref(),
        grader_soundness: grader_soundness.as_ref(),
        decontam: decontam.as_ref(),
        eval_cone: eval_cone.as_ref(),
        quarantine: quarantine.as_ref(),
        retention: retention.as_ref(),
        retention_battery: retention_battery.as_ref(),
        promotion: promotion.as_ref(),
        vacuity: vacuity.as_ref(),
        multi_world: multi_world.as_ref(),
        grader_vacuity_probe: grader_vacuity_probe.as_ref(),
        attestation: attestation.as_ref(),
        bundle_diff: bundle_diff.as_ref(),
        cone_diff: cone_diff.as_ref(),
    };
    Ok(render_audit_report(&inputs, fmt))
}

#[pyfunction]
#[pyo3(name = "probe_grader_vacuity_callback_json", signature = (
    kind,
    tasks_json,
    callback,
    seed = 0,
    swaps_per_example = 2,
    max_guess_rate = DEFAULT_MAX_GUESS_RATE,
    min_wrong_answers = DEFAULT_MIN_WRONG_ANSWERS
))]
#[allow(clippy::too_many_arguments)]
fn py_probe_grader_vacuity_callback_json(
    py: Python<'_>,
    kind: &str,
    tasks_json: &str,
    callback: Bound<'_, PyAny>,
    seed: u64,
    swaps_per_example: usize,
    max_guess_rate: f64,
    min_wrong_answers: usize,
) -> PyResult<String> {
    let parsed_kind = GraderKind::parse(kind).map_err(map_err)?;
    let tasks: Vec<TaskInput> =
        serde_json::from_str(tasks_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let json_mod = py.import("json")?;
    let loads = json_mod.getattr("loads")?;
    let py_tasks: Vec<Py<PyAny>> = tasks
        .iter()
        .map(|t| {
            let s = serde_json::to_string(t).map_err(|e| PyValueError::new_err(e.to_string()))?;
            Ok(loads.call1((s,))?.unbind())
        })
        .collect::<PyResult<Vec<_>>>()?;

    let cfg = GraderVacuityConfig {
        seed,
        swaps_per_example,
        max_guess_rate,
        min_wrong_answers,
    };
    let mut py_err: Option<PyErr> = None;
    let id_to_idx: BTreeMap<String, usize> = tasks
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let label =
                t.id.clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("row:{i}"));
            (label, i)
        })
        .collect();
    let prompt_to_idx: BTreeMap<&str, usize> = tasks
        .iter()
        .enumerate()
        .map(|(i, t)| (t.prompt.as_str(), i))
        .collect();

    let report = probe_grader_vacuity(parsed_kind, &tasks, &cfg, |task, candidate| {
        if py_err.is_some() {
            return false;
        }
        let idx = task
            .id
            .as_ref()
            .and_then(|id| id_to_idx.get(id))
            .copied()
            .or_else(|| prompt_to_idx.get(task.prompt.as_str()).copied())
            .unwrap_or(0);
        match callback
            .call1((py_tasks[idx].bind(py), candidate))
            .and_then(|res| res.extract::<bool>())
        {
            Ok(v) => v,
            Err(e) => {
                py_err = Some(e);
                false
            }
        }
    })
    .map_err(map_err)?;

    if let Some(e) = py_err {
        return Err(e);
    }
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "probe_grader_vacuity_command_json", signature = (
    kind,
    tasks_json,
    program,
    args,
    timeout_ms = 1500,
    pass_mode = "exit_code",
    max_cpu_secs = 5,
    max_processes = None,
    seed = 0,
    swaps_per_example = 2,
    max_guess_rate = DEFAULT_MAX_GUESS_RATE,
    min_wrong_answers = DEFAULT_MIN_WRONG_ANSWERS
))]
#[allow(clippy::too_many_arguments)]
fn py_probe_grader_vacuity_command_json(
    kind: &str,
    tasks_json: &str,
    program: &str,
    args: Vec<String>,
    timeout_ms: u64,
    pass_mode: &str,
    max_cpu_secs: u64,
    max_processes: Option<u64>,
    seed: u64,
    swaps_per_example: usize,
    max_guess_rate: f64,
    min_wrong_answers: usize,
) -> PyResult<String> {
    let parsed_kind = GraderKind::parse(kind).map_err(map_err)?;
    let parsed_pass_mode = match pass_mode.trim().to_ascii_lowercase().as_str() {
        "exit_code" | "exit-code" => PassMode::ExitCodeZero,
        "json_reward" | "json-reward" => PassMode::JsonRewardPositive,
        other => {
            return Err(PyValueError::new_err(format!(
                "unsupported pass_mode '{other}'"
            )));
        }
    };
    let tasks: Vec<TaskInput> =
        serde_json::from_str(tasks_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let target = GraderTarget::Command {
        program: program.to_string(),
        args,
        script_path: None,
        timeout_ms,
        pass_mode: parsed_pass_mode,
    };
    let cfg = GraderVacuityConfig {
        seed,
        swaps_per_example,
        max_guess_rate,
        min_wrong_answers,
    };
    let limits = ResourceLimits {
        max_cpu_secs,
        max_processes,
        ..ResourceLimits::default()
    };
    let rep = probe_grader_vacuity_target(parsed_kind, &tasks, &target, &cfg, &limits)
        .map_err(map_err)?;
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(name = "probe_grader_vacuity_regex_json", signature = (
    pattern,
    tasks_json,
    expected_exact = "",
    seed = 0,
    swaps_per_example = 2,
    max_guess_rate = DEFAULT_MAX_GUESS_RATE,
    min_wrong_answers = DEFAULT_MIN_WRONG_ANSWERS
))]
fn py_probe_grader_vacuity_regex_json(
    pattern: &str,
    tasks_json: &str,
    expected_exact: &str,
    seed: u64,
    swaps_per_example: usize,
    max_guess_rate: f64,
    min_wrong_answers: usize,
) -> PyResult<String> {
    let tasks: Vec<TaskInput> =
        serde_json::from_str(tasks_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let target = GraderTarget::RegexSpec {
        pattern: pattern.to_string(),
        expected_exact: expected_exact.to_string(),
    };
    let cfg = GraderVacuityConfig {
        seed,
        swaps_per_example,
        max_guess_rate,
        min_wrong_answers,
    };
    let rep = probe_grader_vacuity_target(
        GraderKind::JsonRegex,
        &tasks,
        &target,
        &cfg,
        &ResourceLimits::default(),
    )
    .map_err(map_err)?;
    serde_json::to_string(&rep).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymodule]
fn _native(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("LeakageError", py.get_type::<LeakageError>())?;
    m.add("HumanFloorError", py.get_type::<HumanFloorError>())?;
    m.add("IntegrityError", py.get_type::<IntegrityError>())?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(py_sha256_hex, m)?)?;
    m.add_function(wrap_pyfunction!(py_blake3_hex, m)?)?;
    m.add_function(wrap_pyfunction!(py_keygen_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_build_bundle_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_bundle_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_write_bundle_sidecar, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_bundle_path, m)?)?;
    m.add_function(wrap_pyfunction!(py_leak_check_bundle_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_audit_grader_command_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_audit_grader_regex_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_grader_report_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_detect_vacuous_sql_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_filter_vacuous_sql_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_is_vacuous_sql_rows_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_check_sql_worlds_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_build_eval_cone_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_eval_cone_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_pin_eval_cone_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_claim_test_slice_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_read_test_slice_ledger_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_sign_test_p_loss, m)?)?;
    m.add_function(wrap_pyfunction!(py_alpha_from_z_loss, m)?)?;
    m.add_function(wrap_pyfunction!(py_evaluate_retention_jsonl_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_evaluate_retention_pairs_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_synth_azr_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_ingest_stp_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_runner_rollouts_jsonl, m)?)?;
    m.add_function(wrap_pyfunction!(py_parse_benchmark_jsonl, m)?)?;
    m.add_function(wrap_pyfunction!(py_decontaminate_bundle_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_decontam_report_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_attach_grader_soundness_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_evaluate_pre_loop_gate_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_gate_report_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_export_bundle, m)?)?;
    m.add_function(wrap_pyfunction!(py_row_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_build_reference_quarantine_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_reference_quarantine_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_filter_quarantined_tasks_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_paired_z_score, m)?)?;
    m.add_function(wrap_pyfunction!(py_exact_mcnemar_pvalue, m)?)?;
    m.add_function(wrap_pyfunction!(py_stouffer_combined_z, m)?)?;
    m.add_function(wrap_pyfunction!(py_paired_e_value_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_sequential_e_process_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_evaluate_retention_battery_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_evaluate_promotion_jsonl_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_create_dsse_attestation_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_verify_dsse_attestation_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_import_preset_jsonl, m)?)?;
    m.add_function(wrap_pyfunction!(py_import_preset_csv, m)?)?;
    m.add_function(wrap_pyfunction!(py_import_preset_parquet, m)?)?;
    m.add_function(wrap_pyfunction!(py_read_tasks_parquet_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_diff_bundles_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_diff_eval_cones_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_render_audit_report_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_probe_grader_vacuity_callback_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_probe_grader_vacuity_command_json, m)?)?;
    m.add_function(wrap_pyfunction!(py_probe_grader_vacuity_regex_json, m)?)?;
    Ok(())
}
