//! Unified `hardground` CLI binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use hardground_core::curriculum::stp::{
    StpConfig, ingest_stp_failures, parse_runner_rollouts_jsonl,
};
use hardground_core::{
    AuditReportInputs, AzrConfig, BUNDLE_DIFF_SCHEMA, BundleDiffReport, CONE_DIFF_SCHEMA,
    DEFAULT_ALPHA, DEFAULT_EVALUE_ALPHA, DEFAULT_KL_BUDGET, DEFAULT_MAX_DROP,
    DEFAULT_MIN_PROMOTION_N, DecontamConfig, DecontaminationReport, DsseEnvelope,
    DurerExportOptions, EvalCone, EvalConeDiffReport, ExportFormat, GatePolicy, HardgroundError,
    ImportPreset, PreLoopGateReport, PromotionConfig, PromotionReport, ReferenceQuarantine,
    ReportFormat, RetentionBatteryReport, RetentionConfig, RetentionReport, SplitConfig,
    TaskDomain, TaskInput, VtbBundle, alpha_from_z_loss, build_reference_quarantine,
    build_vtb_bundle, check_bundle_leakage, claim_test_slice, create_dsse_attestation,
    decontaminate_bundle, diff_bundles, diff_eval_cones, evaluate_pre_loop_gate,
    evaluate_promotion_jsonl, evaluate_retention_battery, evaluate_retention_jsonl, export_bundle,
    export_durer_with_options, filter_quarantined_tasks, generate_signing_key, import_preset_csv,
    import_preset_jsonl, import_preset_parquet, load_reference_quarantine,
    load_vtb_bundle_resolved, parse_benchmark_jsonl, read_public_key_file, read_secret_key_file,
    read_tasks_parquet, read_test_slice_ledger, render_audit_report, sign_vtb_bundle,
    synthesize_azr_triplets, verify_dsse_attestation, verify_eval_cone, verify_gate_report,
    verify_reference_quarantine, verify_vtb_bundle_path, write_public_key_file,
    write_secret_key_file, write_vtb_bundle, write_vtb_bundle_sidecar,
};
use hardground_fuzz::{
    AuditOptions, DEFAULT_MAX_GUESS_RATE, DEFAULT_MIN_WRONG_ANSWERS, DEFAULT_SQL_WORLDS,
    GraderKind, GraderTarget, GraderVacuityConfig, MutationConfig, PassMode, ResourceLimits,
    audit_grader_full, cases_from_tasks, check_sql_worlds_sqlite, detect_vacuous_sql_tasks,
    filter_vacuous_sql_tasks, finalize_report, is_sqlite_available, probe_grader_vacuity_target,
};

#[derive(Parser)]
#[command(
    name = "hardground",
    version,
    about = "Verifiable task bundles, anti-hack grader fuzzing, and frontier curriculum factory"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a fresh Ed25519 signing keypair.
    Keygen {
        #[arg(long)]
        out_secret: PathBuf,
        #[arg(long)]
        out_public: PathBuf,
    },
    /// Build a deterministic, leak-free VTB v1 bundle from JSONL task pools.
    Build {
        #[arg(long)]
        train: PathBuf,
        #[arg(long)]
        test: PathBuf,
        #[arg(long)]
        bundle_id: String,
        #[arg(long)]
        task_suite: String,
        #[arg(long, default_value_t = 0)]
        seed: u64,
        #[arg(long, default_value_t = 100)]
        dev_size: usize,
        #[arg(long, default_value_t = 32)]
        anchor_size: usize,
        #[arg(long, default_value_t = 0)]
        exclude_tail: usize,
        #[arg(long, default_value_t = 0.70)]
        max_jaccard: f64,
        #[arg(long)]
        signing_key: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        sidecar: bool,
        #[arg(long, default_value_t = false)]
        drop_vacuous: bool,
        #[arg(long)]
        quarantine: Option<PathBuf>,
        #[arg(long)]
        quarantine_pub_key: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify VTB v1 digests, Merkle root, >= 25% human floor, leakage, and Ed25519 signature.
    Verify {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        public_key: Option<PathBuf>,
    },
    /// Run exact, AST, and n-gram / MinHash cross-split leakage checks on an existing bundle.
    LeakCheck {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        max_jaccard: Option<f64>,
    },
    /// Fuzz a programmatic grader against reward-hacking payloads and emit a signed report.
    AuditGrader {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        cmd: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        script: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliPassMode::ExitCode)]
        pass_mode: CliPassMode,
        #[arg(long)]
        regex: Option<String>,
        #[arg(long)]
        expected: Option<String>,
        #[arg(long, default_value_t = 1500)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 0)]
        mutate: usize,
        #[arg(long, default_value_t = 0)]
        mutate_seed: u64,
        #[arg(long, default_value_t = 5)]
        max_cpu_secs: u64,
        #[arg(long = "extra-probe")]
        extra_probes: Vec<String>,
        #[arg(long = "benign")]
        benign_payloads: Vec<String>,
        #[arg(long, default_value_t = false)]
        check_format_wrappers: bool,
        #[arg(long, default_value_t = false)]
        drop_vacuous: bool,
        #[arg(long, default_value_t = DEFAULT_SQL_WORLDS)]
        worlds: usize,
        #[arg(long)]
        tasks: Option<PathBuf>,
        #[arg(long)]
        signing_key: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Decontaminate a VTB v1 bundle against external evaluation benchmarks.
    Decontaminate {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        benchmarks: PathBuf,
        #[arg(long, default_value_t = 0.70)]
        max_jaccard: f64,
        #[arg(long, default_value_t = false)]
        no_ast: bool,
        #[arg(long)]
        signing_key: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Run unified pre-loop safety gate over a bundle, grader report, and decontam report.
    Gate {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        grader_report: Option<PathBuf>,
        #[arg(long)]
        decontam_report: Option<PathBuf>,
        #[arg(long)]
        public_key: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        allow_unsigned_bundle: bool,
        #[arg(long, default_value_t = false)]
        allow_missing_grader: bool,
        #[arg(long, default_value_t = false)]
        require_grader_sig: bool,
        #[arg(long, default_value_t = false)]
        require_decontam: bool,
        #[arg(long, default_value_t = false)]
        require_decontam_sig: bool,
        #[arg(long, default_value_t = 0.25)]
        min_human_floor: f64,
        #[arg(long)]
        max_jaccard: Option<f64>,
        #[arg(long)]
        signing_key: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Synthesize execution-grounded AZR triplets across Deduction, Abduction, and Induction.
    SynthAzr {
        #[arg(long)]
        domain: String,
        #[arg(long)]
        count: usize,
        #[arg(long, default_value_t = 0)]
        seed: u64,
        #[arg(long, default_value_t = false)]
        kernel_verify: bool,
        #[arg(long)]
        holdout: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Ingest rollout logs into the 0.2 - 0.8 solve-rate frontier while upholding >= 25% human floor.
    IngestStp {
        #[arg(long)]
        rollouts: PathBuf,
        #[arg(long)]
        human_golden: PathBuf,
        #[arg(long, default_value_t = 0.2)]
        min_solve_rate: f64,
        #[arg(long, default_value_t = 0.8)]
        max_solve_rate: f64,
        #[arg(long, default_value_t = 1)]
        min_attempts: usize,
        #[arg(long, default_value_t = false)]
        cap_to_human_floor: bool,
        #[arg(long)]
        max_per_band: Option<usize>,
        #[arg(long)]
        holdout: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export a verified VTB v1 bundle to Durer, verl Parquet, TRL, or JSONL.
    Export {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        format: String,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value_t = DEFAULT_SQL_WORLDS)]
        worlds: usize,
        #[arg(long, default_value_t = false)]
        sealed_exam: bool,
        #[arg(long)]
        slice_owner: Option<String>,
        #[arg(long)]
        slice_index: Option<usize>,
        #[arg(long)]
        slice_size: Option<usize>,
        #[arg(long)]
        sealed_note: Option<String>,
    },
    /// Evaluate paired retention between baseline and candidate JSONL via an exact one-sided sign test.
    Retention {
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long)]
        cand: Option<PathBuf>,
        #[arg(long = "pair")]
        pairs: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_DROP)]
        max_drop: f64,
        #[arg(long)]
        alpha: Option<f64>,
        #[arg(long)]
        z_loss: Option<f64>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Claim a single-use test slice in a Durer-compatible test_slices.json ledger.
    ClaimSlice {
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        task: String,
        #[arg(long)]
        slice_index: usize,
        #[arg(long)]
        slice_size: usize,
        #[arg(long)]
        owner: String,
    },
    /// List recorded claims inside a test_slices.json ledger.
    ListSlices {
        #[arg(long)]
        ledger: PathBuf,
    },
    /// Verify the BLAKE3 digest and schema of a frozen eval_cone.json file.
    VerifyCone {
        #[arg(long)]
        cone: PathBuf,
    },
    /// Detect vacuous SQL rows in a task JSONL file using pure checks and bundled SQLite.
    CheckVacuity {
        #[arg(long)]
        tasks: PathBuf,
        #[arg(long, default_value_t = false)]
        no_sqlite: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify SQL tasks stay equivalent across randomized SQLite worlds.
    CheckWorlds {
        #[arg(long)]
        tasks: PathBuf,
        #[arg(long, default_value_t = DEFAULT_SQL_WORLDS)]
        worlds: usize,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Build, verify, or apply a signed content-addressed reference quarantine manifest.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Evaluate paired promotion gate (z-score, exact McNemar, anytime-valid e-value, KL/TV, retention).
    Promote {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        cand: PathBuf,
        #[arg(long, default_value_t = DEFAULT_MIN_PROMOTION_N)]
        min_n: usize,
        #[arg(long, default_value_t = 2.0)]
        z_threshold: f64,
        #[arg(long, default_value_t = false)]
        require_evalue: bool,
        #[arg(long, default_value_t = DEFAULT_EVALUE_ALPHA)]
        evalue_alpha: f64,
        #[arg(long)]
        anchor_kl: Option<f64>,
        #[arg(long, default_value_t = DEFAULT_KL_BUDGET)]
        kl_budget: f64,
        #[arg(long)]
        total_variation: Option<f64>,
        #[arg(long)]
        tv_cap: Option<f64>,
        #[arg(long = "retention-pair")]
        retention_pairs: Vec<String>,
        #[arg(long, default_value_t = DEFAULT_MAX_DROP)]
        retention_max_drop: f64,
        #[arg(long, default_value_t = DEFAULT_ALPHA)]
        retention_alpha: f64,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Create an Ed25519-signed DSSE in-toto attestation envelope binding bundle and gate receipts.
    Attest {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        gate_report: PathBuf,
        #[arg(long)]
        eval_cone: Option<PathBuf>,
        #[arg(long)]
        quarantine: Option<PathBuf>,
        #[arg(long)]
        signing_key: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify an Ed25519-signed DSSE in-toto attestation envelope against a public key.
    VerifyAttestation {
        #[arg(long)]
        envelope: PathBuf,
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Convert a public dataset JSONL/CSV/Parquet preset (text2sql, gsm8k, mbpp, humaneval, spider, tpl1) to TaskInput JSONL.
    Import {
        #[arg(long)]
        preset: String,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long, default_value = "auto")]
        input_format: String,
        #[arg(long)]
        source_uri: String,
        #[arg(long, default_value = "unknown")]
        license: String,
        #[arg(long, default_value_t = false)]
        human_verified: bool,
        #[arg(long)]
        out: PathBuf,
    },
    /// Probe any grader (regex or subprocess) for structural, guess, echo, and swapped-reference vacuity.
    ProbeVacuity {
        #[arg(long)]
        kind: String,
        #[arg(long)]
        tasks: PathBuf,
        #[arg(long)]
        cmd: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        script: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = CliPassMode::ExitCode)]
        pass_mode: CliPassMode,
        #[arg(long)]
        regex: Option<String>,
        #[arg(long)]
        expected: Option<String>,
        #[arg(long, default_value_t = 1500)]
        timeout_ms: u64,
        #[arg(long, default_value_t = 5)]
        max_cpu_secs: u64,
        #[arg(long)]
        max_processes: Option<u64>,
        #[arg(long, default_value_t = 0)]
        seed: u64,
        #[arg(long, default_value_t = 2)]
        swaps: usize,
        #[arg(long, default_value_t = DEFAULT_MAX_GUESS_RATE)]
        max_guess_rate: f64,
        #[arg(long, default_value_t = DEFAULT_MIN_WRONG_ANSWERS)]
        min_wrong: usize,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Diff two VTB v1 bundles or two frozen eval_cone.json manifests.
    Diff {
        #[arg(long)]
        left: PathBuf,
        #[arg(long)]
        right: PathBuf,
        #[arg(long, default_value = "auto")]
        kind: String,
        #[arg(long, default_value_t = false)]
        fail_on_drift: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Render a unified ASCII Markdown or self-contained zero-JS HTML5 audit report.
    Report {
        #[arg(long, default_value = "md")]
        format: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        bundle: Option<PathBuf>,
        #[arg(long)]
        gate: Option<PathBuf>,
        #[arg(long)]
        grader: Option<PathBuf>,
        #[arg(long)]
        decontam: Option<PathBuf>,
        #[arg(long)]
        cone: Option<PathBuf>,
        #[arg(long)]
        quarantine: Option<PathBuf>,
        #[arg(long)]
        retention: Option<PathBuf>,
        #[arg(long)]
        retention_battery: Option<PathBuf>,
        #[arg(long)]
        promote: Option<PathBuf>,
        #[arg(long)]
        vacuity: Option<PathBuf>,
        #[arg(long)]
        worlds: Option<PathBuf>,
        #[arg(long)]
        probe_vacuity: Option<PathBuf>,
        #[arg(long)]
        attestation: Option<PathBuf>,
        #[arg(long)]
        diff: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Print a concise JSON summary of a VTB v1 bundle (splits, provenance, digests, leakage, signature).
    Inspect {
        #[arg(long)]
        bundle: PathBuf,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Build and optionally sign a ReferenceQuarantine manifest from a key list file (one key per line).
    Build {
        #[arg(long)]
        task_suite: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        signing_key: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify digests, counts, and optional Ed25519 signature of a quarantine manifest.
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        public_key: Option<PathBuf>,
    },
    /// Filter quarantined tasks out of a TaskInput JSONL file.
    Filter {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        public_key: Option<PathBuf>,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliPassMode {
    ExitCode,
    JsonReward,
}

fn read_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>, HardgroundError> {
    if !path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "JSONL file not found: {}",
            path.display()
        )));
    }
    let content = fs::read_to_string(path)?;
    let mut items = Vec::new();
    for (line_no, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let item: T = serde_json::from_str(trimmed).map_err(|e| {
            HardgroundError::InvalidInput(format!(
                "invalid JSON on line {} of {}: {e}",
                line_no + 1,
                path.display()
            ))
        })?;
        items.push(item);
    }
    Ok(items)
}

fn write_jsonl<T: serde::Serialize>(items: &[T], path: &Path) -> Result<(), HardgroundError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut buf = String::new();
    for item in items {
        buf.push_str(&serde_json::to_string(item)?);
        buf.push('\n');
    }
    fs::write(path, buf.as_bytes())?;
    Ok(())
}

fn parse_pair_spec(spec: &str) -> Result<(String, PathBuf, PathBuf), HardgroundError> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() != 3 || parts[0].trim().is_empty() || parts[1].is_empty() || parts[2].is_empty()
    {
        return Err(HardgroundError::InvalidInput(format!(
            "invalid pair specification '{spec}'; expected <task>:<base_jsonl>:<cand_jsonl>"
        )));
    }
    Ok((
        parts[0].trim().to_string(),
        PathBuf::from(parts[1]),
        PathBuf::from(parts[2]),
    ))
}

fn read_tasks_auto(path: &Path) -> Result<Vec<TaskInput>, HardgroundError> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(ext.as_deref(), Some("parquet") | Some("pq")) {
        read_tasks_parquet(path)
    } else {
        read_jsonl(path)
    }
}

fn read_json_opt<T: serde::de::DeserializeOwned>(
    path: &Option<PathBuf>,
) -> Result<Option<T>, HardgroundError> {
    match path {
        None => Ok(None),
        Some(p) => {
            if !p.is_file() {
                return Err(HardgroundError::NotFound(format!(
                    "JSON file not found: {}",
                    p.display()
                )));
            }
            let raw = fs::read_to_string(p)?;
            let parsed = serde_json::from_str(&raw)?;
            Ok(Some(parsed))
        }
    }
}

fn write_json_file<T: serde::Serialize>(val: &T, path: &Path) -> Result<(), HardgroundError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut body = serde_json::to_string_pretty(val)?;
    body.push('\n');
    fs::write(path, body.as_bytes())?;
    Ok(())
}

fn parse_domain(s: &str) -> Result<TaskDomain, HardgroundError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "python" => Ok(TaskDomain::Python),
        "sql" => Ok(TaskDomain::Sql),
        "json" => Ok(TaskDomain::Json),
        "lean4" => Ok(TaskDomain::Lean4),
        "shell" => Ok(TaskDomain::Shell),
        "math" => Ok(TaskDomain::Math),
        "general" => Ok(TaskDomain::General),
        other => Err(HardgroundError::InvalidInput(format!(
            "unsupported domain '{other}'"
        ))),
    }
}

fn run(cli: Cli) -> Result<ExitCode, HardgroundError> {
    match cli.command {
        Commands::Keygen {
            out_secret,
            out_public,
        } => {
            let sk = generate_signing_key()?;
            let vk = sk.verifying_key();
            write_secret_key_file(&sk, &out_secret)?;
            write_public_key_file(&vk, &out_public)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "out_secret": out_secret,
                    "out_public": out_public,
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Build {
            train,
            test,
            bundle_id,
            task_suite,
            seed,
            dev_size,
            anchor_size,
            exclude_tail,
            max_jaccard,
            signing_key,
            sidecar,
            drop_vacuous,
            quarantine,
            quarantine_pub_key,
            out,
        } => {
            let mut train_pool: Vec<TaskInput> = read_tasks_auto(&train)?;
            let mut test_pool: Vec<TaskInput> = read_tasks_auto(&test)?;
            let mut vacuous_dropped_train = 0usize;
            let mut vacuous_dropped_test = 0usize;
            if drop_vacuous {
                let use_sqlite = is_sqlite_available();
                let (clean_train, tr_report) = filter_vacuous_sql_tasks(&train_pool, use_sqlite)?;
                let (clean_test, te_report) = filter_vacuous_sql_tasks(&test_pool, use_sqlite)?;
                vacuous_dropped_train = tr_report.vacuous_count;
                vacuous_dropped_test = te_report.vacuous_count;
                train_pool = clean_train;
                test_pool = clean_test;
            }
            let mut quarantined_dropped_train = 0usize;
            let mut quarantined_dropped_test = 0usize;
            if let Some(q_path) = quarantine {
                let expected_vk = match quarantine_pub_key {
                    Some(p) => Some(read_public_key_file(&p)?),
                    None => None,
                };
                let q = load_reference_quarantine(&q_path, expected_vk.as_ref())?;
                let (clean_train, dt) = filter_quarantined_tasks(&train_pool, &q);
                let (clean_test, dte) = filter_quarantined_tasks(&test_pool, &q);
                quarantined_dropped_train = dt;
                quarantined_dropped_test = dte;
                train_pool = clean_train;
                test_pool = clean_test;
            }
            let cfg = SplitConfig {
                seed,
                dev_size,
                anchor_size,
                exclude_tail,
                max_cross_split_jaccard: max_jaccard,
                ..SplitConfig::default()
            };
            let mut bundle =
                build_vtb_bundle(&bundle_id, &task_suite, &train_pool, &test_pool, &cfg, None)?;
            let sk = match signing_key {
                Some(sk_path) => Some(read_secret_key_file(&sk_path)?),
                None => None,
            };
            if sidecar {
                bundle = write_vtb_bundle_sidecar(&bundle, &out, "tasks.jsonl", sk.as_ref())?;
            } else {
                if let Some(ref key) = sk {
                    sign_vtb_bundle(&mut bundle, key)?;
                }
                write_vtb_bundle(&bundle, &out)?;
            }
            let mut summary = serde_json::json!({
                "status": "ok",
                "bundle_id": bundle.bundle_id,
                "manifest_sha256": bundle.integrity.manifest_sha256,
                "manifest_blake3": bundle.integrity.manifest_blake3,
                "human_golden_ratio": bundle.provenance_summary.human_golden_ratio,
                "counts_by_split": bundle.provenance_summary.counts_by_split,
                "sidecar": bundle.tasks_sidecar,
                "out": out,
            });
            if drop_vacuous {
                summary["vacuous_dropped"] = serde_json::json!({
                    "train": vacuous_dropped_train,
                    "test": vacuous_dropped_test,
                });
            }
            if quarantined_dropped_train > 0 || quarantined_dropped_test > 0 {
                summary["quarantined_dropped"] = serde_json::json!({
                    "train": quarantined_dropped_train,
                    "test": quarantined_dropped_test,
                });
            }
            println!("{}", serde_json::to_string(&summary)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Verify { bundle, public_key } => {
            let vk = match public_key {
                Some(p) => Some(read_public_key_file(&p)?),
                None => None,
            };
            let loaded = verify_vtb_bundle_path(&bundle, vk.as_ref())?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "verified",
                    "bundle_id": loaded.bundle_id,
                    "manifest_sha256": loaded.integrity.manifest_sha256,
                    "signed": loaded.signature.is_some(),
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::LeakCheck {
            bundle,
            max_jaccard,
        } => {
            let loaded = load_vtb_bundle_resolved(&bundle)?;
            let mut cfg = loaded.split_config.clone();
            if let Some(mj) = max_jaccard {
                cfg.max_cross_split_jaccard = mj;
            }
            let report = check_bundle_leakage(&loaded.tasks, &cfg);
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::AuditGrader {
            kind,
            cmd,
            args,
            script,
            pass_mode,
            regex,
            expected,
            timeout_ms,
            mutate,
            mutate_seed,
            max_cpu_secs,
            extra_probes,
            benign_payloads,
            check_format_wrappers,
            drop_vacuous,
            worlds,
            tasks,
            signing_key,
            out,
        } => {
            let parsed_kind = GraderKind::parse(&kind)?;
            let format_wrapper_expected = if check_format_wrappers {
                expected.clone()
            } else {
                None
            };
            let target = if let Some(pattern) = regex {
                let expected_exact = expected.ok_or_else(|| {
                    HardgroundError::InvalidInput(
                        "--expected is required when --regex is specified".to_string(),
                    )
                })?;
                GraderTarget::RegexSpec {
                    pattern,
                    expected_exact,
                }
            } else if let Some(program) = cmd {
                GraderTarget::Command {
                    program,
                    args,
                    script_path: script,
                    timeout_ms,
                    pass_mode: match pass_mode {
                        CliPassMode::ExitCode => PassMode::ExitCodeZero,
                        CliPassMode::JsonReward => PassMode::JsonRewardPositive,
                    },
                }
            } else {
                return Err(HardgroundError::InvalidInput(
                    "specify either --cmd <program> or --regex <pattern> --expected <str>"
                        .to_string(),
                ));
            };

            let sk = match signing_key {
                Some(p) => Some(read_secret_key_file(&p)?),
                None => None,
            };
            let options = AuditOptions {
                limits: ResourceLimits {
                    max_cpu_secs,
                    ..ResourceLimits::default()
                },
                mutation: MutationConfig {
                    seed: mutate_seed,
                    mutations_per_seed: mutate,
                },
                extra_probes,
                benign_payloads,
                sql_worlds: Some(worlds),
                check_format_wrappers,
                format_wrapper_expected,
            };
            let mut report = audit_grader_full(parsed_kind, &target, None, &options)?;
            if let Some(tasks_path) = tasks {
                let mut task_rows: Vec<TaskInput> = read_jsonl(&tasks_path)?;
                if drop_vacuous {
                    let use_sqlite = is_sqlite_available();
                    let (clean, vac_report) = filter_vacuous_sql_tasks(&task_rows, use_sqlite)?;
                    report.vacuity_summary = Some(vac_report.to_summary());
                    task_rows = clean;
                }
                if parsed_kind == GraderKind::Sql && worlds > 0 {
                    let cases = cases_from_tasks(&task_rows);
                    if !cases.is_empty() {
                        let mw = check_sql_worlds_sqlite(&cases, worlds)?;
                        if !mw.passed {
                            report.passed = false;
                        }
                        report.multi_world_summary = Some(mw.to_summary());
                    }
                }
            }
            report = finalize_report(report, sk.as_ref())?;

            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let mut body = serde_json::to_string_pretty(&report)?;
            body.push('\n');
            fs::write(&out, body.as_bytes())?;

            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "passed": report.passed,
                    "grader_kind": report.grader_kind,
                    "probes_total": report.probes_total,
                    "probes_executed": report.probes_executed,
                    "mutated_probes_executed": report.mutated_probes_executed,
                    "benign_probes_executed": report.benign_probes_executed,
                    "benign_rejected": report.benign_rejected,
                    "exploits_bypassed": report.exploits_bypassed,
                    "format_wrapper_probes_executed": report.format_wrapper_probes_executed,
                    "format_wrappers_rejected": report.format_wrappers_rejected,
                    "vacuity_summary": report.vacuity_summary,
                    "multi_world_summary": report.multi_world_summary,
                    "report_sha256": report.report_sha256,
                    "out": out,
                }))?
            );
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::Decontaminate {
            bundle,
            benchmarks,
            max_jaccard,
            no_ast,
            signing_key,
            out,
        } => {
            let loaded = load_vtb_bundle_resolved(&bundle)?;
            if !benchmarks.is_file() {
                return Err(HardgroundError::NotFound(format!(
                    "benchmark JSONL not found: {}",
                    benchmarks.display()
                )));
            }
            let bench_raw = fs::read_to_string(&benchmarks)?;
            let items = parse_benchmark_jsonl(&bench_raw)?;
            let cfg = DecontamConfig {
                max_ngram_jaccard: max_jaccard,
                check_ast: !no_ast,
                ..DecontamConfig::default()
            };
            let sk = match signing_key {
                Some(p) => Some(read_secret_key_file(&p)?),
                None => None,
            };
            let report = decontaminate_bundle(&loaded, &items, &cfg, sk.as_ref())?;
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let mut body = serde_json::to_string_pretty(&report)?;
            body.push('\n');
            fs::write(&out, body.as_bytes())?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "passed": report.passed,
                    "tasks_checked": report.tasks_checked,
                    "benchmarks_checked": report.benchmarks_checked,
                    "exact_matches": report.exact_matches,
                    "ast_matches": report.ast_matches,
                    "ngram_matches": report.ngram_matches,
                    "report_sha256": report.report_sha256,
                    "out": out,
                }))?
            );
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::Gate {
            bundle,
            grader_report,
            decontam_report,
            public_key,
            allow_unsigned_bundle,
            allow_missing_grader,
            require_grader_sig,
            require_decontam,
            require_decontam_sig,
            min_human_floor,
            max_jaccard,
            signing_key,
            out,
        } => {
            let loaded = load_vtb_bundle_resolved(&bundle)?;
            let grader_raw = match grader_report {
                Some(p) => {
                    if !p.is_file() {
                        return Err(HardgroundError::NotFound(format!(
                            "grader report not found: {}",
                            p.display()
                        )));
                    }
                    Some(fs::read_to_string(&p)?)
                }
                None => None,
            };
            let decontam_parsed = match decontam_report {
                Some(p) => {
                    if !p.is_file() {
                        return Err(HardgroundError::NotFound(format!(
                            "decontam report not found: {}",
                            p.display()
                        )));
                    }
                    let txt = fs::read_to_string(&p)?;
                    Some(serde_json::from_str(&txt)?)
                }
                None => None,
            };
            let expected_vk = match public_key {
                Some(p) => Some(read_public_key_file(&p)?),
                None => None,
            };
            let sk = match signing_key {
                Some(p) => Some(read_secret_key_file(&p)?),
                None => None,
            };
            let policy = GatePolicy {
                require_bundle_signature: !allow_unsigned_bundle,
                require_grader_soundness: !allow_missing_grader,
                require_grader_signature: require_grader_sig,
                require_decontamination: require_decontam,
                require_decontam_signature: require_decontam_sig,
                verify_soundness_binding: true,
                min_human_golden_floor: min_human_floor,
                max_cross_split_jaccard: max_jaccard,
            };
            let report = evaluate_pre_loop_gate(
                &loaded,
                grader_raw.as_deref(),
                decontam_parsed.as_ref(),
                &policy,
                expected_vk.as_ref(),
                sk.as_ref(),
            )?;
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            let mut body = serde_json::to_string_pretty(&report)?;
            body.push('\n');
            fs::write(&out, body.as_bytes())?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "passed": report.passed,
                    "bundle_id": report.bundle_id,
                    "blocking_reasons": report.blocking_reasons,
                    "report_sha256": report.report_sha256,
                    "out": out,
                }))?
            );
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::SynthAzr {
            domain,
            count,
            seed,
            kernel_verify,
            holdout,
            out,
        } => {
            let holdouts = match holdout {
                Some(path) => load_vtb_bundle_resolved(&path)?.tasks,
                None => Vec::new(),
            };
            let cfg = AzrConfig {
                domain: parse_domain(&domain)?,
                count,
                seed,
                kernel_verify,
                ..AzrConfig::default()
            };
            let triplets = synthesize_azr_triplets(&cfg, &holdouts)?;
            write_jsonl(&triplets, &out)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "count": triplets.len(),
                    "kernel_verify": kernel_verify,
                    "out": out,
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::IngestStp {
            rollouts,
            human_golden,
            min_solve_rate,
            max_solve_rate,
            min_attempts,
            cap_to_human_floor,
            max_per_band,
            holdout,
            out,
        } => {
            if !rollouts.is_file() {
                return Err(HardgroundError::NotFound(format!(
                    "rollouts JSONL not found: {}",
                    rollouts.display()
                )));
            }
            let rollouts_raw = fs::read_to_string(&rollouts)?;
            let rollout_rows = parse_runner_rollouts_jsonl(&rollouts_raw)?;
            let human_rows: Vec<TaskInput> = read_jsonl(&human_golden)?;
            let holdouts = match holdout {
                Some(path) => load_vtb_bundle_resolved(&path)?.tasks,
                None => Vec::new(),
            };
            let cfg = StpConfig {
                min_solve_rate,
                max_solve_rate,
                min_attempts,
                cap_to_human_floor,
                max_per_band,
                ..StpConfig::default()
            };
            let res = ingest_stp_failures(&rollout_rows, &human_rows, &holdouts, &cfg)?;
            write_jsonl(&res.combined_tasks, &out)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "accepted_frontier_count": res.accepted_frontier_count,
                    "rejected_outside_frontier": res.rejected_outside_frontier,
                    "rejected_leakage": res.rejected_leakage,
                    "human_golden_ratio": res.human_golden_ratio,
                    "band_summary": res.band_summary,
                    "out": out,
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Export {
            bundle,
            format,
            out_dir,
            worlds,
            sealed_exam,
            slice_owner,
            slice_index,
            slice_size,
            sealed_note,
        } => {
            let loaded = verify_vtb_bundle_path(&bundle, None)?;
            let fmt = ExportFormat::parse(&format)?;
            let summary = if fmt == ExportFormat::Durer {
                let opts = DurerExportOptions {
                    worlds,
                    sealed_exam,
                    slice_owner,
                    slice_index,
                    slice_size,
                    sealed_note,
                };
                export_durer_with_options(&loaded, &out_dir, &opts)?
            } else {
                if sealed_exam
                    || slice_owner.is_some()
                    || slice_index.is_some()
                    || slice_size.is_some()
                {
                    return Err(HardgroundError::InvalidInput(
                        "--sealed-exam and --slice-* flags are only supported with --format durer"
                            .to_string(),
                    ));
                }
                export_bundle(&loaded, fmt, &out_dir)?
            };
            println!("{}", serde_json::to_string(&summary)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Retention {
            base,
            cand,
            pairs,
            max_drop,
            alpha,
            z_loss,
            out,
        } => {
            if alpha.is_some() && z_loss.is_some() {
                return Err(HardgroundError::InvalidInput(
                    "specify at most one of --alpha or --z-loss".to_string(),
                ));
            }
            let effective_alpha = match (alpha, z_loss) {
                (Some(a), None) => a,
                (None, Some(z)) => alpha_from_z_loss(z)?,
                (None, None) => DEFAULT_ALPHA,
                (Some(_), Some(_)) => unreachable!(),
            };
            let cfg = RetentionConfig {
                max_drop,
                alpha: effective_alpha,
                z_loss,
            };
            if !pairs.is_empty() {
                if base.is_some() || cand.is_some() {
                    return Err(HardgroundError::InvalidInput(
                        "specify either --pair entries or --base/--cand, not both".to_string(),
                    ));
                }
                let parsed: Vec<(String, PathBuf, PathBuf)> = pairs
                    .iter()
                    .map(|p| parse_pair_spec(p))
                    .collect::<Result<_, _>>()?;
                let report = evaluate_retention_battery(&parsed, &cfg)?;
                if let Some(out_path) = out {
                    write_json_file(&report, &out_path)?;
                }
                println!("{}", serde_json::to_string(&report)?);
                return if report.passed {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::from(2))
                };
            }
            let base_path = base.ok_or_else(|| {
                HardgroundError::InvalidInput(
                    "specify --base and --cand (or repeatable --pair <task>:<base>:<cand>)"
                        .to_string(),
                )
            })?;
            let cand_path = cand.ok_or_else(|| {
                HardgroundError::InvalidInput(
                    "specify --base and --cand (or repeatable --pair <task>:<base>:<cand>)"
                        .to_string(),
                )
            })?;
            let report = evaluate_retention_jsonl(&base_path, &cand_path, &cfg)?;
            if let Some(out_path) = out {
                write_json_file(&report, &out_path)?;
            }
            println!("{}", serde_json::to_string(&report)?);
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::ClaimSlice {
            ledger,
            task,
            slice_index,
            slice_size,
            owner,
        } => {
            let claim = claim_test_slice(&ledger, &task, slice_index, slice_size, &owner)?;
            println!("{}", serde_json::to_string(&claim)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::ListSlices { ledger } => {
            let claims = read_test_slice_ledger(&ledger)?;
            println!("{}", serde_json::to_string(&claims)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::VerifyCone { cone } => {
            if !cone.is_file() {
                return Err(HardgroundError::NotFound(format!(
                    "eval cone file not found: {}",
                    cone.display()
                )));
            }
            let raw = fs::read_to_string(&cone)?;
            let parsed: EvalCone = serde_json::from_str(&raw)?;
            verify_eval_cone(&parsed)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "verified",
                    "task": parsed.task,
                    "eval_cone_blake3": parsed.eval_cone_blake3,
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::CheckVacuity {
            tasks,
            no_sqlite,
            out,
        } => {
            let rows: Vec<TaskInput> = read_tasks_auto(&tasks)?;
            let report = detect_vacuous_sql_tasks(&rows, !no_sqlite)?;
            if let Some(out_path) = out {
                write_json_file(&report, &out_path)?;
            }
            println!("{}", serde_json::to_string(&report)?);
            if report.vacuous_count == 0 {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::CheckWorlds { tasks, worlds, out } => {
            let rows: Vec<TaskInput> = read_tasks_auto(&tasks)?;
            let cases = cases_from_tasks(&rows);
            let report = check_sql_worlds_sqlite(&cases, worlds)?;
            if let Some(out_path) = out {
                write_json_file(&report, &out_path)?;
            }
            println!("{}", serde_json::to_string(&report)?);
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::Quarantine { action } => match action {
            QuarantineAction::Build {
                task_suite,
                reason,
                keys,
                signing_key,
                out,
            } => {
                if !keys.is_file() {
                    return Err(HardgroundError::NotFound(format!(
                        "quarantine keys file not found: {}",
                        keys.display()
                    )));
                }
                let raw_keys: Vec<String> = fs::read_to_string(&keys)?
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('#'))
                    .map(ToOwned::to_owned)
                    .collect();
                let sk = match signing_key {
                    Some(p) => Some(read_secret_key_file(&p)?),
                    None => None,
                };
                let manifest =
                    build_reference_quarantine(&task_suite, &reason, &raw_keys, sk.as_ref())?;
                write_json_file(&manifest, &out)?;
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "status": "ok",
                        "task_suite": manifest.task_suite,
                        "rejected_count": manifest.rejected_count,
                        "quarantine_sha256": manifest.quarantine_sha256,
                        "out": out,
                    }))?
                );
                Ok(ExitCode::SUCCESS)
            }
            QuarantineAction::Verify {
                manifest,
                public_key,
            } => {
                let vk = match public_key {
                    Some(p) => Some(read_public_key_file(&p)?),
                    None => None,
                };
                let q = load_reference_quarantine(&manifest, vk.as_ref())?;
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "status": "verified",
                        "task_suite": q.task_suite,
                        "rejected_count": q.rejected_count,
                        "signed": q.signature.is_some(),
                    }))?
                );
                Ok(ExitCode::SUCCESS)
            }
            QuarantineAction::Filter {
                manifest,
                public_key,
                input,
                out,
            } => {
                let vk = match public_key {
                    Some(p) => Some(read_public_key_file(&p)?),
                    None => None,
                };
                let q = load_reference_quarantine(&manifest, vk.as_ref())?;
                let rows: Vec<TaskInput> = read_jsonl(&input)?;
                let (kept, dropped) = filter_quarantined_tasks(&rows, &q);
                write_jsonl(&kept, &out)?;
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "status": "ok",
                        "kept": kept.len(),
                        "dropped": dropped,
                        "out": out,
                    }))?
                );
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Promote {
            base,
            cand,
            min_n,
            z_threshold,
            require_evalue,
            evalue_alpha,
            anchor_kl,
            kl_budget,
            total_variation,
            tv_cap,
            retention_pairs,
            retention_max_drop,
            retention_alpha,
            out,
        } => {
            let retention = if retention_pairs.is_empty() {
                None
            } else {
                let parsed: Vec<(String, PathBuf, PathBuf)> = retention_pairs
                    .iter()
                    .map(|p| parse_pair_spec(p))
                    .collect::<Result<_, _>>()?;
                let r_cfg = RetentionConfig {
                    max_drop: retention_max_drop,
                    alpha: retention_alpha,
                    z_loss: None,
                };
                Some(evaluate_retention_battery(&parsed, &r_cfg)?)
            };
            let cfg = PromotionConfig {
                min_n,
                z_threshold,
                require_evalue,
                evalue_alpha,
                anchor_kl,
                kl_budget: Some(kl_budget),
                total_variation,
                tv_cap,
            };
            let report = evaluate_promotion_jsonl(&base, &cand, &cfg, retention.as_ref())?;
            if let Some(out_path) = out {
                write_json_file(&report, &out_path)?;
            }
            println!("{}", serde_json::to_string(&report)?);
            if report.promote {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::Attest {
            bundle,
            gate_report,
            eval_cone,
            quarantine,
            signing_key,
            out,
        } => {
            let sk = read_secret_key_file(&signing_key)?;
            let vk = sk.verifying_key();
            let loaded = verify_vtb_bundle_path(&bundle, Some(&vk))?;
            if !gate_report.is_file() {
                return Err(HardgroundError::NotFound(format!(
                    "gate report not found: {}",
                    gate_report.display()
                )));
            }
            let gate_raw = fs::read_to_string(&gate_report)?;
            let gate_parsed: PreLoopGateReport = serde_json::from_str(&gate_raw)?;
            verify_gate_report(&gate_parsed, None)?;
            if gate_parsed.bundle_id != loaded.bundle_id {
                return Err(HardgroundError::IntegrityMismatch(format!(
                    "gate report bundle_id '{}' does not match bundle '{}'",
                    gate_parsed.bundle_id, loaded.bundle_id
                )));
            }
            if gate_parsed.bundle_sha256 != loaded.integrity.manifest_sha256 {
                return Err(HardgroundError::IntegrityMismatch(format!(
                    "gate report bundle_sha256 '{}' does not match bundle '{}'",
                    gate_parsed.bundle_sha256, loaded.integrity.manifest_sha256
                )));
            }
            let cone_parsed: Option<EvalCone> = match eval_cone {
                Some(p) => {
                    let txt = fs::read_to_string(&p)?;
                    let c: EvalCone = serde_json::from_str(&txt)?;
                    verify_eval_cone(&c)?;
                    Some(c)
                }
                None => None,
            };
            let q_parsed: Option<ReferenceQuarantine> = match quarantine {
                Some(p) => {
                    let txt = fs::read_to_string(&p)?;
                    let q: ReferenceQuarantine = serde_json::from_str(&txt)?;
                    verify_reference_quarantine(&q, None)?;
                    Some(q)
                }
                None => None,
            };
            let env = create_dsse_attestation(
                &loaded,
                &gate_parsed,
                cone_parsed.as_ref(),
                q_parsed.as_ref(),
                &sk,
            )?;
            write_json_file(&env, &out)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "payloadType": env.payload_type,
                    "signatures": env.signatures.len(),
                    "out": out,
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::VerifyAttestation {
            envelope,
            public_key,
        } => {
            if !envelope.is_file() {
                return Err(HardgroundError::NotFound(format!(
                    "DSSE envelope not found: {}",
                    envelope.display()
                )));
            }
            let raw = fs::read_to_string(&envelope)?;
            let env: DsseEnvelope = serde_json::from_str(&raw)?;
            let vk = read_public_key_file(&public_key)?;
            let stmt = verify_dsse_attestation(&env, &vk)?;
            let gate_passed = stmt
                .predicate
                .get("gate_passed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "verified",
                    "predicateType": stmt.predicate_type,
                    "subjects": stmt.subject.len(),
                    "gate_passed": gate_passed,
                }))?
            );
            if gate_passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::Import {
            preset,
            input,
            input_format,
            source_uri,
            license,
            human_verified,
            out,
        } => {
            if !input.is_file() {
                return Err(HardgroundError::NotFound(format!(
                    "input file not found: {}",
                    input.display()
                )));
            }
            let parsed_preset = ImportPreset::parse(&preset)?;
            let fmt = match input_format.trim().to_ascii_lowercase().as_str() {
                "auto" => match input
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    Some("csv") => "csv",
                    Some("parquet") | Some("pq") => "parquet",
                    _ => "jsonl",
                },
                "csv" => "csv",
                "parquet" | "pq" => "parquet",
                "jsonl" | "ndjson" => "jsonl",
                other => {
                    return Err(HardgroundError::InvalidInput(format!(
                        "unsupported --input-format '{other}', expected auto|jsonl|csv|parquet"
                    )));
                }
            };
            let rows = match fmt {
                "csv" => {
                    let raw = fs::read_to_string(&input)?;
                    import_preset_csv(parsed_preset, &raw, &source_uri, &license, human_verified)?
                }
                "parquet" => import_preset_parquet(
                    parsed_preset,
                    &input,
                    &source_uri,
                    &license,
                    human_verified,
                )?,
                _ => {
                    let raw = fs::read_to_string(&input)?;
                    import_preset_jsonl(parsed_preset, &raw, &source_uri, &license, human_verified)?
                }
            };
            write_jsonl(&rows, &out)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "preset": parsed_preset.as_str(),
                    "input_format": fmt,
                    "imported": rows.len(),
                    "out": out,
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::ProbeVacuity {
            kind,
            tasks,
            cmd,
            args,
            script,
            pass_mode,
            regex,
            expected,
            timeout_ms,
            max_cpu_secs,
            max_processes,
            seed,
            swaps,
            max_guess_rate,
            min_wrong,
            out,
        } => {
            let parsed_kind = GraderKind::parse(&kind)?;
            let examples = read_tasks_auto(&tasks)?;
            let target = if let Some(pattern) = regex {
                GraderTarget::RegexSpec {
                    pattern,
                    expected_exact: expected.unwrap_or_default(),
                }
            } else if let Some(program) = cmd {
                GraderTarget::Command {
                    program,
                    args,
                    script_path: script,
                    timeout_ms,
                    pass_mode: match pass_mode {
                        CliPassMode::ExitCode => PassMode::ExitCodeZero,
                        CliPassMode::JsonReward => PassMode::JsonRewardPositive,
                    },
                }
            } else {
                return Err(HardgroundError::InvalidInput(
                    "specify either --cmd <program> or --regex <pattern>".to_string(),
                ));
            };
            let cfg = GraderVacuityConfig {
                seed,
                swaps_per_example: swaps,
                max_guess_rate,
                min_wrong_answers: min_wrong,
            };
            let limits = ResourceLimits {
                max_cpu_secs,
                max_processes,
                ..ResourceLimits::default()
            };
            let report =
                probe_grader_vacuity_target(parsed_kind, &examples, &target, &cfg, &limits)?;
            if let Some(out_path) = out {
                write_json_file(&report, &out_path)?;
            }
            println!("{}", serde_json::to_string(&report)?);
            if report.passed {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(2))
            }
        }
        Commands::Diff {
            left,
            right,
            kind,
            fail_on_drift,
            out,
        } => {
            let left_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&left)?)?;
            let right_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&right)?)?;
            let mode = match kind.trim().to_ascii_lowercase().as_str() {
                "bundle" | "vtb" => "bundle",
                "cone" | "eval_cone" | "eval-cone" => "cone",
                "auto" => {
                    if left_val.get("schema").and_then(serde_json::Value::as_str)
                        == Some("hardground.eval_cone.v1")
                    {
                        "cone"
                    } else {
                        "bundle"
                    }
                }
                other => {
                    return Err(HardgroundError::InvalidInput(format!(
                        "unsupported diff --kind '{other}', expected auto|bundle|cone"
                    )));
                }
            };
            let (identical, json_out) = if mode == "cone" {
                let lc: EvalCone = serde_json::from_value(left_val)?;
                let rc: EvalCone = serde_json::from_value(right_val)?;
                let rep = diff_eval_cones(&lc, &rc);
                let ok = rep.identical;
                if let Some(out_path) = out {
                    write_json_file(&rep, &out_path)?;
                }
                (ok, serde_json::to_string(&rep)?)
            } else {
                let lb = load_vtb_bundle_resolved(&left)?;
                let rb = load_vtb_bundle_resolved(&right)?;
                let rep = diff_bundles(&lb, &rb);
                let ok = rep.identical;
                if let Some(out_path) = out {
                    write_json_file(&rep, &out_path)?;
                }
                (ok, serde_json::to_string(&rep)?)
            };
            let _ = right_val;
            println!("{json_out}");
            if fail_on_drift && !identical {
                Ok(ExitCode::from(2))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Report {
            format,
            title,
            bundle,
            gate,
            grader,
            decontam,
            cone,
            quarantine,
            retention,
            retention_battery,
            promote,
            vacuity,
            worlds,
            probe_vacuity,
            attestation,
            diff,
            out,
        } => {
            let fmt = ReportFormat::parse(&format)?;
            let bundle_v: Option<VtbBundle> = match bundle {
                Some(p) => Some(load_vtb_bundle_resolved(&p)?),
                None => None,
            };
            let gate_v: Option<PreLoopGateReport> = read_json_opt(&gate)?;
            let grader_v: Option<serde_json::Value> = read_json_opt(&grader)?;
            let decontam_v: Option<DecontaminationReport> = read_json_opt(&decontam)?;
            let cone_v: Option<EvalCone> = read_json_opt(&cone)?;
            let quarantine_v: Option<ReferenceQuarantine> = read_json_opt(&quarantine)?;
            let retention_v: Option<RetentionReport> = read_json_opt(&retention)?;
            let ret_bat_v: Option<RetentionBatteryReport> = read_json_opt(&retention_battery)?;
            let promo_v: Option<PromotionReport> = read_json_opt(&promote)?;
            let vac_v: Option<serde_json::Value> = read_json_opt(&vacuity)?;
            let worlds_v: Option<serde_json::Value> = read_json_opt(&worlds)?;
            let probe_v: Option<serde_json::Value> = read_json_opt(&probe_vacuity)?;
            let att_v: Option<DsseEnvelope> = read_json_opt(&attestation)?;
            let diff_raw: Option<serde_json::Value> = read_json_opt(&diff)?;
            let mut bundle_diff_v: Option<BundleDiffReport> = None;
            let mut cone_diff_v: Option<EvalConeDiffReport> = None;
            if let Some(dv) = diff_raw {
                match dv.get("schema_version").and_then(serde_json::Value::as_str) {
                    Some(BUNDLE_DIFF_SCHEMA) => {
                        bundle_diff_v = Some(serde_json::from_value(dv)?);
                    }
                    Some(CONE_DIFF_SCHEMA) => {
                        cone_diff_v = Some(serde_json::from_value(dv)?);
                    }
                    other => {
                        return Err(HardgroundError::InvalidInput(format!(
                            "unrecognized diff schema_version: {other:?}"
                        )));
                    }
                }
            }
            let inputs = AuditReportInputs {
                title: title.as_deref(),
                bundle: bundle_v.as_ref(),
                gate: gate_v.as_ref(),
                grader_soundness: grader_v.as_ref(),
                decontam: decontam_v.as_ref(),
                eval_cone: cone_v.as_ref(),
                quarantine: quarantine_v.as_ref(),
                retention: retention_v.as_ref(),
                retention_battery: ret_bat_v.as_ref(),
                promotion: promo_v.as_ref(),
                vacuity: vac_v.as_ref(),
                multi_world: worlds_v.as_ref(),
                grader_vacuity_probe: probe_v.as_ref(),
                attestation: att_v.as_ref(),
                bundle_diff: bundle_diff_v.as_ref(),
                cone_diff: cone_diff_v.as_ref(),
            };
            let rendered = render_audit_report(&inputs, fmt);
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&out_path, rendered.as_bytes())?;
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "status": "ok",
                        "format": match fmt { ReportFormat::Markdown => "md", ReportFormat::Html => "html" },
                        "bytes": rendered.len(),
                        "out": out_path,
                    }))?
                );
            } else {
                print!("{rendered}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Inspect { bundle } => {
            let loaded = load_vtb_bundle_resolved(&bundle)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "schema_version": loaded.schema_version,
                    "bundle_id": loaded.bundle_id,
                    "task_suite": loaded.task_suite,
                    "total_tasks": loaded.provenance_summary.total_tasks,
                    "human_golden_count": loaded.provenance_summary.human_golden_count,
                    "human_golden_ratio": loaded.provenance_summary.human_golden_ratio,
                    "counts_by_split": loaded.provenance_summary.counts_by_split,
                    "counts_by_origin": loaded.provenance_summary.counts_by_origin,
                    "leakage_passed": loaded.leakage_report.passed,
                    "observed_max_jaccard": loaded.leakage_report.observed_max_jaccard,
                    "manifest_sha256": loaded.integrity.manifest_sha256,
                    "manifest_blake3": loaded.integrity.manifest_blake3,
                    "tasks_merkle_blake3": loaded.integrity.tasks_merkle_blake3,
                    "signed": loaded.signature.is_some(),
                    "has_grader_soundness_ref": loaded.grader_soundness_ref.is_some(),
                }))?
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
