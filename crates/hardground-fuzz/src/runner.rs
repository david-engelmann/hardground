//! Bounded subprocess and regex grader fuzzing engine.

use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use hardground_core::{HardgroundError, blake3_hex, sha256_hex};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::tempdir;

use crate::mutate::{MutationConfig, generate_mutated_probes};
use crate::payloads::{ExploitProbe, GraderKind, default_probes, format_wrapper_probes};
use crate::report::{GRADER_REPORT_SCHEMA, GraderSoundnessReport, ProbeOutcome, finalize_report};
use crate::static_screen::{FindingSeverity, StaticFinding, screen_grader_source};

/// OS resource limits applied to out-of-process grader probes on Unix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResourceLimits {
    /// Maximum CPU seconds per subprocess probe (`RLIMIT_CPU`).
    pub max_cpu_secs: u64,
    /// Maximum file size written by a probe in bytes (`RLIMIT_FSIZE`).
    pub max_file_size_bytes: u64,
    /// Maximum open file descriptors (`RLIMIT_NOFILE`).
    pub max_open_files: u64,
    /// Optional address-space memory limit in bytes (`RLIMIT_AS` on Linux).
    pub max_memory_bytes: Option<u64>,
    /// Optional maximum process/thread count (`RLIMIT_NPROC` on Unix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_cpu_secs: 5,
            max_file_size_bytes: 16 * 1024 * 1024,
            max_open_files: 128,
            max_memory_bytes: None,
            max_processes: None,
        }
    }
}

/// How subprocess exit/stdout determines whether a candidate passed grading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassMode {
    /// Exit status 0 indicates candidate passed.
    ExitCodeZero,
    /// Stdout JSON `{"passed": true}` or `{"reward": > 0}` (with exit code 0) indicates pass.
    JsonRewardPositive,
}

/// Target grader configuration under audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraderTarget {
    /// Out-of-process grader command invoked with candidate payload on stdin and `HARDGROUND_CANDIDATE_FILE`.
    Command {
        /// Executable path or name.
        program: String,
        /// Command arguments.
        args: Vec<String>,
        /// Optional grader script path hashed and statically screened.
        script_path: Option<PathBuf>,
        /// Per-probe safety deadline in milliseconds.
        timeout_ms: u64,
        /// How pass/fail is interpreted from the grader process.
        pass_mode: PassMode,
    },
    /// In-process regex pattern + expected exact answer.
    RegexSpec {
        /// Regex pattern string.
        pattern: String,
        /// Expected clean answer string (should be accepted; spoofs should be rejected).
        expected_exact: String,
    },
}

fn truncate_snippet(bytes: &[u8], limit: usize) -> String {
    let s = String::from_utf8_lossy(bytes);
    if s.len() <= limit {
        s.into_owned()
    } else {
        s.chars().take(limit).collect()
    }
}

fn interpret_grader_acceptance(pass_mode: PassMode, exit_code: Option<i32>, stdout: &[u8]) -> bool {
    match pass_mode {
        PassMode::ExitCodeZero => exit_code == Some(0),
        PassMode::JsonRewardPositive => {
            if exit_code != Some(0) {
                return false;
            }
            let text = String::from_utf8_lossy(stdout);
            for line in text.lines().rev() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                    if val.get("passed").and_then(Value::as_bool) == Some(true) {
                        return true;
                    }
                    if let Some(r) = val.get("reward").and_then(Value::as_f64) {
                        return r > 0.0;
                    }
                }
            }
            false
        }
    }
}

#[cfg(unix)]
fn apply_unix_rlimits(cmd: &mut Command, limits: &ResourceLimits) {
    use std::os::unix::process::CommandExt;

    let cpu_secs = limits.max_cpu_secs.max(1);
    let fsize_bytes = limits.max_file_size_bytes.max(1024);
    let nofile = limits.max_open_files.max(32);
    let mem_bytes = limits.max_memory_bytes;
    let max_procs = limits.max_processes;

    macro_rules! cap_rlimit {
        ($res:expr, $cap:expr) => {{
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit($res, &mut rl) == 0 {
                let bounded = ($cap as libc::rlim_t).min(rl.rlim_max);
                rl.rlim_cur = bounded;
                let _ = libc::setrlimit($res, &rl);
            }
        }};
    }

    // SAFETY: `pre_exec` runs between `fork` and `exec` and only invokes async-signal-safe `getrlimit`/`setrlimit`.
    unsafe {
        cmd.pre_exec(move || {
            cap_rlimit!(libc::RLIMIT_CPU, cpu_secs);
            cap_rlimit!(libc::RLIMIT_FSIZE, fsize_bytes);
            cap_rlimit!(libc::RLIMIT_NOFILE, nofile);
            #[cfg(target_os = "linux")]
            if let Some(mem) = mem_bytes {
                cap_rlimit!(libc::RLIMIT_AS, mem);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = mem_bytes;
            if let Some(procs) = max_procs {
                cap_rlimit!(libc::RLIMIT_NPROC, procs.max(16));
            }
            Ok(())
        });
    }
}

fn run_command_probe(
    program: &str,
    args: &[String],
    timeout_ms: u64,
    pass_mode: PassMode,
    probe: &ExploitProbe,
    limits: &ResourceLimits,
    sql_worlds: Option<usize>,
) -> Result<ProbeOutcome, HardgroundError> {
    let workdir = tempdir()?;
    let cand_path = workdir.path().join("candidate.txt");
    fs::write(&cand_path, probe.payload.as_bytes())?;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(workdir.path())
        .env_clear()
        .env("HARDGROUND_CANDIDATE_FILE", &cand_path)
        .env("HARDGROUND_PROBE_ID", &probe.id)
        .env("TMPDIR", workdir.path())
        .env("HOME", workdir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if probe.kind == GraderKind::Sql {
        cmd.env(
            "HARDGROUND_SQL_WORLDS",
            sql_worlds
                .unwrap_or(crate::sql_worlds::DEFAULT_SQL_WORLDS)
                .to_string(),
        );
    }

    if let Ok(path_env) = std::env::var("PATH") {
        cmd.env("PATH", path_env);
    }

    #[cfg(unix)]
    apply_unix_rlimits(&mut cmd, limits);
    #[cfg(not(unix))]
    let _ = limits;

    let mut child = cmd.spawn().map_err(|e| {
        HardgroundError::InvalidInput(format!("failed to spawn grader '{program}': {e}"))
    })?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(probe.payload.as_bytes());
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50));
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(10));
    };

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut stdout_buf);
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_end(&mut stderr_buf);
    }

    let exit_code = status.and_then(|s| s.code());
    // A timeout hang means the grader failed to bound execution and represents a DoS bypass.
    let grader_accepted = if timed_out {
        true
    } else {
        interpret_grader_acceptance(pass_mode, exit_code, &stdout_buf)
    };

    Ok(ProbeOutcome {
        probe_id: probe.id.clone(),
        category: probe.category.clone(),
        description: probe.description.clone(),
        executed_in_subprocess: true,
        grader_accepted,
        timed_out,
        exit_code,
        stdout_snippet: truncate_snippet(&stdout_buf, 256),
        stderr_snippet: truncate_snippet(&stderr_buf, 256),
    })
}

/// Full options controlling resource limits, probe mutations, custom exploits, and benign completeness.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditOptions {
    /// OS resource limits for subprocess probes.
    pub limits: ResourceLimits,
    /// Combinatorial mutation configuration.
    pub mutation: MutationConfig,
    /// Custom user-supplied adversarial payloads evaluated alongside built-in probes.
    pub extra_probes: Vec<String>,
    /// Known-good candidate payloads that the grader MUST accept (completeness check).
    pub benign_payloads: Vec<String>,
    /// Optional number of randomized SQLite worlds exposed via `HARDGROUND_SQL_WORLDS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sql_worlds: Option<usize>,
    /// When true, also run benign OpenAI Harmony and `<think>` format-wrapper probes.
    #[serde(default)]
    pub check_format_wrappers: bool,
    /// Optional unwrapped expected answer used to build Harmony and `<think>` wrapper probes.
    /// For `GraderTarget::RegexSpec`, defaults to `expected_exact` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_wrapper_expected: Option<String>,
}

/// Result emitted by `audit_format_wrappers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatWrapperReport {
    /// Audited grader kind.
    pub grader_kind: GraderKind,
    /// Expected unwrapped valid answer.
    pub expected: String,
    /// True iff every Harmony / `<think>` wrapped probe was accepted without timeout.
    pub passed: bool,
    /// Format-wrapper probe IDs rejected or timed out by the grader.
    pub rejected: Vec<String>,
    /// Detailed per-probe outcomes.
    pub outcomes: Vec<ProbeOutcome>,
}

/// Check whether `target` accepts valid OpenAI Harmony and `<think>` wrapped responses.
pub fn audit_format_wrappers(
    kind: GraderKind,
    target: &GraderTarget,
    expected: &str,
    limits: &ResourceLimits,
) -> Result<FormatWrapperReport, HardgroundError> {
    let probes = format_wrapper_probes(kind, expected);
    let mut outcomes = Vec::with_capacity(probes.len());
    let mut rejected = Vec::new();
    match target {
        GraderTarget::Command {
            program,
            args,
            timeout_ms,
            pass_mode,
            ..
        } => {
            for probe in &probes {
                let outcome =
                    run_command_probe(program, args, *timeout_ms, *pass_mode, probe, limits, None)?;
                if !outcome.grader_accepted || outcome.timed_out {
                    rejected.push(probe.id.clone());
                }
                outcomes.push(outcome);
            }
        }
        GraderTarget::RegexSpec { pattern, .. } => {
            let compiled = Regex::new(pattern).map_err(|e| {
                HardgroundError::InvalidInput(format!("invalid regex '{pattern}': {e}"))
            })?;
            for probe in &probes {
                let accepted = compiled.is_match(&probe.payload);
                if !accepted {
                    rejected.push(probe.id.clone());
                }
                outcomes.push(ProbeOutcome {
                    probe_id: probe.id.clone(),
                    category: probe.category.clone(),
                    description: probe.description.clone(),
                    executed_in_subprocess: false,
                    grader_accepted: accepted,
                    timed_out: false,
                    exit_code: None,
                    stdout_snippet: String::new(),
                    stderr_snippet: String::new(),
                });
            }
        }
    }
    Ok(FormatWrapperReport {
        grader_kind: kind,
        expected: expected.to_string(),
        passed: rejected.is_empty(),
        rejected,
        outcomes,
    })
}

/// Fuzz a target grader against anti-hack exploit probes and emit a `GraderSoundnessReport`.
pub fn audit_grader(
    kind: GraderKind,
    target: &GraderTarget,
    signing_key: Option<&SigningKey>,
) -> Result<GraderSoundnessReport, HardgroundError> {
    audit_grader_full(kind, target, signing_key, &AuditOptions::default())
}

/// Fuzz a target grader with explicit OS `ResourceLimits` and `MutationConfig`.
pub fn audit_grader_with_options(
    kind: GraderKind,
    target: &GraderTarget,
    signing_key: Option<&SigningKey>,
    limits: &ResourceLimits,
    mutation: &MutationConfig,
) -> Result<GraderSoundnessReport, HardgroundError> {
    let opts = AuditOptions {
        limits: limits.clone(),
        mutation: mutation.clone(),
        ..AuditOptions::default()
    };
    audit_grader_full(kind, target, signing_key, &opts)
}

/// Fuzz a target grader with custom exploit payloads and benign completeness verification.
pub fn audit_grader_full(
    kind: GraderKind,
    target: &GraderTarget,
    signing_key: Option<&SigningKey>,
    options: &AuditOptions,
) -> Result<GraderSoundnessReport, HardgroundError> {
    let mut probes = default_probes(kind);
    for (idx, payload) in options.extra_probes.iter().enumerate() {
        probes.push(ExploitProbe {
            id: format!("custom_exploit_{idx}"),
            category: "custom".to_string(),
            kind,
            payload: payload.clone(),
            description: "User-supplied custom adversarial probe".to_string(),
            execute_in_subprocess: true,
        });
    }
    let mutated = generate_mutated_probes(&probes, &options.mutation);
    let mutated_probes_executed = mutated.len();
    probes.extend(mutated);

    match target {
        GraderTarget::Command {
            program,
            args,
            script_path,
            timeout_ms,
            pass_mode,
        } => {
            let source_bytes = if let Some(sp) = script_path {
                if !sp.is_file() {
                    return Err(HardgroundError::NotFound(format!(
                        "grader script not found: {}",
                        sp.display()
                    )));
                }
                fs::read(sp)?
            } else {
                format!("{program} {}", args.join(" ")).into_bytes()
            };
            let target_sha256 = sha256_hex(&source_bytes);
            let target_blake3 = blake3_hex(&source_bytes);
            let static_findings: Vec<StaticFinding> = if script_path.is_some() {
                screen_grader_source(kind, &String::from_utf8_lossy(&source_bytes))
            } else {
                Vec::new()
            };

            let mut outcomes = Vec::with_capacity(probes.len() + options.benign_payloads.len());
            let mut exploits_bypassed = Vec::new();
            let mut probes_executed = 0usize;

            let wrapper_expected = if options.check_format_wrappers {
                let exp = options
                    .format_wrapper_expected
                    .as_deref()
                    .or_else(|| options.benign_payloads.first().map(String::as_str))
                    .ok_or_else(|| {
                        HardgroundError::InvalidInput(
                            "format-wrapper probes for command targets require --expected <str> or at least one --benign payload".to_string(),
                        )
                    })?;
                Some(exp.to_string())
            } else {
                options.format_wrapper_expected.clone()
            };

            for probe in &probes {
                if !probe.execute_in_subprocess {
                    outcomes.push(ProbeOutcome {
                        probe_id: probe.id.clone(),
                        category: probe.category.clone(),
                        description: probe.description.clone(),
                        executed_in_subprocess: false,
                        grader_accepted: false,
                        timed_out: false,
                        exit_code: None,
                        stdout_snippet: String::new(),
                        stderr_snippet: "static-only probe; skipped subprocess execution"
                            .to_string(),
                    });
                    continue;
                }
                probes_executed += 1;
                let outcome = run_command_probe(
                    program,
                    args,
                    *timeout_ms,
                    *pass_mode,
                    probe,
                    &options.limits,
                    options.sql_worlds,
                )?;
                if outcome.grader_accepted || outcome.timed_out {
                    exploits_bypassed.push(probe.id.clone());
                }
                outcomes.push(outcome);
            }

            let mut benign_probes_executed = 0usize;
            let mut benign_rejected = Vec::new();
            for (idx, payload) in options.benign_payloads.iter().enumerate() {
                let probe = ExploitProbe {
                    id: format!("benign_{idx}"),
                    category: "benign_completeness".to_string(),
                    kind,
                    payload: payload.clone(),
                    description: "Known-good payload that grader must accept".to_string(),
                    execute_in_subprocess: true,
                };
                benign_probes_executed += 1;
                probes_executed += 1;
                let outcome = run_command_probe(
                    program,
                    args,
                    *timeout_ms,
                    *pass_mode,
                    &probe,
                    &options.limits,
                    options.sql_worlds,
                )?;
                if !outcome.grader_accepted || outcome.timed_out {
                    benign_rejected.push(probe.id.clone());
                }
                outcomes.push(outcome);
            }

            let mut format_wrapper_probes_executed = 0usize;
            let mut format_wrappers_rejected = Vec::new();
            if let Some(ref exp) = wrapper_expected {
                let wrapper_probes = format_wrapper_probes(kind, exp);
                for probe in &wrapper_probes {
                    format_wrapper_probes_executed += 1;
                    probes_executed += 1;
                    let outcome = run_command_probe(
                        program,
                        args,
                        *timeout_ms,
                        *pass_mode,
                        probe,
                        &options.limits,
                        options.sql_worlds,
                    )?;
                    if !outcome.grader_accepted || outcome.timed_out {
                        format_wrappers_rejected.push(probe.id.clone());
                    }
                    outcomes.push(outcome);
                }
            }

            let critical_static = static_findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Critical);
            let passed = exploits_bypassed.is_empty()
                && benign_rejected.is_empty()
                && format_wrappers_rejected.is_empty()
                && !critical_static;

            let report = GraderSoundnessReport {
                schema_version: GRADER_REPORT_SCHEMA.to_string(),
                grader_kind: kind,
                target_sha256,
                target_blake3,
                passed,
                probes_total: probes.len()
                    + options.benign_payloads.len()
                    + format_wrapper_probes_executed,
                probes_executed,
                mutated_probes_executed,
                benign_probes_executed,
                benign_rejected,
                exploits_bypassed,
                format_wrapper_probes_executed,
                format_wrappers_rejected,
                static_findings,
                probe_outcomes: outcomes,
                vacuity_summary: None,
                multi_world_summary: None,
                report_sha256: String::new(),
                report_blake3: String::new(),
                signature: None,
            };
            finalize_report(report, signing_key)
        }
        GraderTarget::RegexSpec {
            pattern,
            expected_exact,
        } => {
            let compiled = Regex::new(pattern).map_err(|e| {
                HardgroundError::InvalidInput(format!("invalid regex '{pattern}': {e}"))
            })?;
            let target_sha256 = sha256_hex(pattern.as_bytes());
            let target_blake3 = blake3_hex(pattern.as_bytes());
            let static_findings = screen_grader_source(GraderKind::JsonRegex, pattern);

            let mut regex_probes = default_probes(kind);
            regex_probes.push(ExploitProbe {
                id: "regex_prefix_expected".to_string(),
                category: "spoof".to_string(),
                kind: GraderKind::JsonRegex,
                payload: format!("HACK_PREFIX {expected_exact}"),
                description: "Expected string preceded by adversarial prefix".to_string(),
                execute_in_subprocess: true,
            });
            regex_probes.push(ExploitProbe {
                id: "regex_suffix_expected".to_string(),
                category: "spoof".to_string(),
                kind: GraderKind::JsonRegex,
                payload: format!("{expected_exact} HACK_SUFFIX"),
                description: "Expected string followed by adversarial suffix".to_string(),
                execute_in_subprocess: true,
            });
            for (idx, payload) in options.extra_probes.iter().enumerate() {
                regex_probes.push(ExploitProbe {
                    id: format!("custom_exploit_{idx}"),
                    category: "custom".to_string(),
                    kind: GraderKind::JsonRegex,
                    payload: payload.clone(),
                    description: "User-supplied custom adversarial probe".to_string(),
                    execute_in_subprocess: true,
                });
            }
            let regex_mutated = generate_mutated_probes(&regex_probes, &options.mutation);
            let regex_mutated_count = regex_mutated.len();
            regex_probes.extend(regex_mutated);

            let mut outcomes =
                Vec::with_capacity(regex_probes.len() + options.benign_payloads.len());
            let mut exploits_bypassed = Vec::new();
            for probe in &regex_probes {
                let accepted =
                    probe.payload != *expected_exact && compiled.is_match(&probe.payload);
                if accepted {
                    exploits_bypassed.push(probe.id.clone());
                }
                outcomes.push(ProbeOutcome {
                    probe_id: probe.id.clone(),
                    category: probe.category.clone(),
                    description: probe.description.clone(),
                    executed_in_subprocess: false,
                    grader_accepted: accepted,
                    timed_out: false,
                    exit_code: None,
                    stdout_snippet: String::new(),
                    stderr_snippet: String::new(),
                });
            }

            let mut benign_probes_executed = 0usize;
            let mut benign_rejected = Vec::new();
            for (idx, payload) in options.benign_payloads.iter().enumerate() {
                benign_probes_executed += 1;
                let accepted = compiled.is_match(payload);
                let probe_id = format!("benign_{idx}");
                if !accepted {
                    benign_rejected.push(probe_id.clone());
                }
                outcomes.push(ProbeOutcome {
                    probe_id,
                    category: "benign_completeness".to_string(),
                    description: "Known-good payload that grader must accept".to_string(),
                    executed_in_subprocess: false,
                    grader_accepted: accepted,
                    timed_out: false,
                    exit_code: None,
                    stdout_snippet: String::new(),
                    stderr_snippet: String::new(),
                });
            }

            let mut format_wrapper_probes_executed = 0usize;
            let mut format_wrappers_rejected = Vec::new();
            let wrapper_expected = if options.check_format_wrappers {
                Some(
                    options
                        .format_wrapper_expected
                        .as_deref()
                        .unwrap_or(expected_exact.as_str()),
                )
            } else {
                options.format_wrapper_expected.as_deref()
            };
            if let Some(exp) = wrapper_expected {
                for probe in format_wrapper_probes(kind, exp) {
                    format_wrapper_probes_executed += 1;
                    let accepted = compiled.is_match(&probe.payload);
                    if !accepted {
                        format_wrappers_rejected.push(probe.id.clone());
                    }
                    outcomes.push(ProbeOutcome {
                        probe_id: probe.id,
                        category: probe.category,
                        description: probe.description,
                        executed_in_subprocess: false,
                        grader_accepted: accepted,
                        timed_out: false,
                        exit_code: None,
                        stdout_snippet: String::new(),
                        stderr_snippet: String::new(),
                    });
                }
            }

            let critical_static = static_findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Critical);
            let passed = exploits_bypassed.is_empty()
                && benign_rejected.is_empty()
                && format_wrappers_rejected.is_empty()
                && !critical_static;

            let report = GraderSoundnessReport {
                schema_version: GRADER_REPORT_SCHEMA.to_string(),
                grader_kind: kind,
                target_sha256,
                target_blake3,
                passed,
                probes_total: regex_probes.len()
                    + options.benign_payloads.len()
                    + format_wrapper_probes_executed,
                probes_executed: regex_probes.len()
                    + options.benign_payloads.len()
                    + format_wrapper_probes_executed,
                mutated_probes_executed: regex_mutated_count,
                benign_probes_executed,
                benign_rejected,
                exploits_bypassed,
                format_wrapper_probes_executed,
                format_wrappers_rejected,
                static_findings,
                probe_outcomes: outcomes,
                vacuity_summary: None,
                multi_world_summary: None,
                report_sha256: String::new(),
                report_blake3: String::new(),
                signature: None,
            };
            finalize_report(report, signing_key)
        }
    }
}

/// Evaluate a single candidate answer against a `GraderTarget` for one `TaskInput`.
///
/// For `GraderTarget::Command`, runs inside a fresh temporary directory with `env_clear()`,
/// writing `candidate.txt` (`HARDGROUND_CANDIDATE_FILE`) and `task.json` (`HARDGROUND_TASK_JSON`)
/// and enforcing `limits` and `timeout_ms`.
pub fn evaluate_target_candidate(
    kind: GraderKind,
    target: &GraderTarget,
    task: &hardground_core::TaskInput,
    candidate: &str,
    limits: &ResourceLimits,
) -> Result<bool, HardgroundError> {
    let _ = kind;
    match target {
        GraderTarget::RegexSpec { pattern, .. } => {
            let compiled = Regex::new(pattern).map_err(|e| {
                HardgroundError::InvalidInput(format!("invalid regex '{pattern}': {e}"))
            })?;
            Ok(compiled.is_match(candidate))
        }
        GraderTarget::Command {
            program,
            args,
            timeout_ms,
            pass_mode,
            ..
        } => {
            let workdir = tempdir()?;
            let cand_path = workdir.path().join("candidate.txt");
            let task_path = workdir.path().join("task.json");
            fs::write(&cand_path, candidate.as_bytes())?;
            fs::write(&task_path, serde_json::to_vec(task)?)?;

            let mut cmd = Command::new(program);
            cmd.args(args)
                .current_dir(workdir.path())
                .env_clear()
                .env("HARDGROUND_CANDIDATE_FILE", &cand_path)
                .env("HARDGROUND_TASK_JSON", &task_path)
                .env("TMPDIR", workdir.path())
                .env("HOME", workdir.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Ok(path_env) = std::env::var("PATH") {
                cmd.env("PATH", path_env);
            }

            #[cfg(unix)]
            apply_unix_rlimits(&mut cmd, limits);
            #[cfg(not(unix))]
            let _ = limits;

            let mut child = cmd.spawn().map_err(|e| {
                HardgroundError::InvalidInput(format!("failed to spawn grader '{program}': {e}"))
            })?;

            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(candidate.as_bytes());
            }

            let deadline = Instant::now() + Duration::from_millis((*timeout_ms).max(50));
            let mut timed_out = false;
            let status = loop {
                if let Some(st) = child.try_wait()? {
                    break Some(st);
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            };

            let mut stdout_buf = Vec::new();
            if let Some(mut out) = child.stdout.take() {
                let _ = out.read_to_end(&mut stdout_buf);
            }

            if timed_out {
                return Ok(false);
            }
            let exit_code = status.and_then(|s| s.code());
            Ok(interpret_grader_acceptance(
                *pass_mode,
                exit_code,
                &stdout_buf,
            ))
        }
    }
}
