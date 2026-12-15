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

use crate::payloads::{ExploitProbe, GraderKind, default_probes};
use crate::report::{GRADER_REPORT_SCHEMA, GraderSoundnessReport, ProbeOutcome, finalize_report};
use crate::static_screen::{FindingSeverity, StaticFinding, screen_grader_source};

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

fn run_command_probe(
    program: &str,
    args: &[String],
    timeout_ms: u64,
    pass_mode: PassMode,
    probe: &ExploitProbe,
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

    if let Ok(path_env) = std::env::var("PATH") {
        cmd.env("PATH", path_env);
    }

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

/// Fuzz a target grader against anti-hack exploit probes and emit a `GraderSoundnessReport`.
pub fn audit_grader(
    kind: GraderKind,
    target: &GraderTarget,
    signing_key: Option<&SigningKey>,
) -> Result<GraderSoundnessReport, HardgroundError> {
    let probes = default_probes(kind);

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

            let mut outcomes = Vec::with_capacity(probes.len());
            let mut exploits_bypassed = Vec::new();
            let mut probes_executed = 0usize;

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
                let outcome = run_command_probe(program, args, *timeout_ms, *pass_mode, probe)?;
                if outcome.grader_accepted || outcome.timed_out {
                    exploits_bypassed.push(probe.id.clone());
                }
                outcomes.push(outcome);
            }

            let critical_static = static_findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Critical);
            let passed = exploits_bypassed.is_empty() && !critical_static;

            let report = GraderSoundnessReport {
                schema_version: GRADER_REPORT_SCHEMA.to_string(),
                grader_kind: kind,
                target_sha256,
                target_blake3,
                passed,
                probes_total: probes.len(),
                probes_executed,
                exploits_bypassed,
                static_findings,
                probe_outcomes: outcomes,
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

            let mut regex_probes = probes;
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

            let mut outcomes = Vec::with_capacity(regex_probes.len());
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

            let critical_static = static_findings
                .iter()
                .any(|f| f.severity == FindingSeverity::Critical);
            let passed = exploits_bypassed.is_empty() && !critical_static;

            let report = GraderSoundnessReport {
                schema_version: GRADER_REPORT_SCHEMA.to_string(),
                grader_kind: kind,
                target_sha256,
                target_blake3,
                passed,
                probes_total: regex_probes.len(),
                probes_executed: regex_probes.len(),
                exploits_bypassed,
                static_findings,
                probe_outcomes: outcomes,
                report_sha256: String::new(),
                report_blake3: String::new(),
                signature: None,
            };
            finalize_report(report, signing_key)
        }
    }
}
