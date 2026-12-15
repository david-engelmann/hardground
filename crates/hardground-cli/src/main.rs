//! Unified `hardground` CLI binary.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use hardground_core::curriculum::stp::{
    StpConfig, ingest_stp_failures, parse_runner_rollouts_jsonl,
};
use hardground_core::{
    AzrConfig, DecontamConfig, ExportFormat, GatePolicy, HardgroundError, SplitConfig, TaskDomain,
    TaskInput, build_vtb_bundle, check_bundle_leakage, decontaminate_bundle,
    evaluate_pre_loop_gate, export_bundle, generate_signing_key, load_vtb_bundle_resolved,
    parse_benchmark_jsonl, read_public_key_file, read_secret_key_file, sign_vtb_bundle,
    synthesize_azr_triplets, verify_vtb_bundle_path, write_public_key_file, write_secret_key_file,
    write_vtb_bundle, write_vtb_bundle_sidecar,
};
use hardground_fuzz::{
    AuditOptions, GraderKind, GraderTarget, MutationConfig, PassMode, ResourceLimits,
    audit_grader_full,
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
            out,
        } => {
            let train_pool: Vec<TaskInput> = read_jsonl(&train)?;
            let test_pool: Vec<TaskInput> = read_jsonl(&test)?;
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
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "bundle_id": bundle.bundle_id,
                    "manifest_sha256": bundle.integrity.manifest_sha256,
                    "manifest_blake3": bundle.integrity.manifest_blake3,
                    "human_golden_ratio": bundle.provenance_summary.human_golden_ratio,
                    "counts_by_split": bundle.provenance_summary.counts_by_split,
                    "sidecar": bundle.tasks_sidecar,
                    "out": out,
                }))?
            );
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
            signing_key,
            out,
        } => {
            let parsed_kind = GraderKind::parse(&kind)?;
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
            };
            let report = audit_grader_full(parsed_kind, &target, sk.as_ref(), &options)?;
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
        } => {
            let loaded = verify_vtb_bundle_path(&bundle, None)?;
            let fmt = ExportFormat::parse(&format)?;
            let summary = export_bundle(&loaded, fmt, &out_dir)?;
            println!("{}", serde_json::to_string(&summary)?);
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
