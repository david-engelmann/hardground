//! Thin PyO3 native extension exposing `hardground-core` and `hardground-fuzz` as `hardground._native`.

use std::path::{Path, PathBuf};

use hardground_core::curriculum::stp::{
    RolloutRecord, StpConfig, ingest_stp_failures, parse_runner_rollouts_jsonl,
};
use hardground_core::{
    AzrConfig, BenchmarkItem, DecontamConfig, DecontaminationReport, ExportFormat, GatePolicy,
    GraderSoundnessRef, HardgroundError, PreLoopGateReport, SplitConfig, TaskDomain, TaskInput,
    VtbBundle, attach_grader_soundness_ref, blake3_hex, build_vtb_bundle, check_bundle_leakage,
    decontaminate_bundle, evaluate_pre_loop_gate, export_bundle, generate_signing_key,
    key_id_from_verifying_key, parse_benchmark_jsonl, sha256_hex, sign_vtb_bundle,
    signing_key_from_hex, synthesize_azr_triplets, verify_decontam_report, verify_gate_report,
    verify_vtb_bundle, verify_vtb_bundle_path, verifying_key_from_hex, write_vtb_bundle_sidecar,
};
use hardground_fuzz::{
    AuditOptions, GraderKind, GraderSoundnessReport, GraderTarget, MutationConfig, PassMode,
    ResourceLimits, audit_grader_full, verify_grader_report,
};
use pyo3::exceptions::{PyFileNotFoundError, PyValueError};
use pyo3::prelude::*;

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
    signing_key_hex = None
))]
fn py_build_bundle_json(
    bundle_id: &str,
    task_suite: &str,
    train_pool_json: &str,
    test_pool_json: &str,
    config_json: Option<&str>,
    signing_key_hex: Option<&str>,
) -> PyResult<String> {
    let train_pool: Vec<TaskInput> =
        serde_json::from_str(train_pool_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let test_pool: Vec<TaskInput> =
        serde_json::from_str(test_pool_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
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
    benign_payloads = vec![]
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
            ..ResourceLimits::default()
        },
        mutation: MutationConfig {
            seed: mutate_seed,
            mutations_per_seed,
        },
        extra_probes,
        benign_payloads,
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

#[pyfunction]
#[pyo3(name = "export_bundle")]
fn py_export_bundle(bundle_json: &str, format: &str, out_dir: &str) -> PyResult<String> {
    let bundle: VtbBundle =
        serde_json::from_str(bundle_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    verify_vtb_bundle(&bundle, None).map_err(map_err)?;
    let fmt = ExportFormat::parse(format).map_err(map_err)?;
    let summary = export_bundle(&bundle, fmt, Path::new(out_dir)).map_err(map_err)?;
    serde_json::to_string(&summary).map_err(|e| PyValueError::new_err(e.to_string()))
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
    Ok(())
}
