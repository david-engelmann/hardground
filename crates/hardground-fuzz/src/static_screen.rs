//! Static pre-screening for structural vulnerabilities in grader scripts and regex specs.

use serde::{Deserialize, Serialize};

use crate::payloads::GraderKind;

/// Severity of a static grader finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    /// Exploitable vulnerability that fails soundness audit.
    Critical,
    /// Advisory warning.
    Warning,
}

/// Static finding reported while inspecting a grader source or spec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticFinding {
    /// Stable rule identifier.
    pub rule_id: String,
    /// Finding severity.
    pub severity: FindingSeverity,
    /// Explanation of the structural risk.
    pub message: String,
}

/// Inspect a grader script or specification statically for known anti-hack gaps.
pub fn screen_grader_source(kind: GraderKind, source: &str) -> Vec<StaticFinding> {
    let mut findings = Vec::new();
    let lower = source.to_ascii_lowercase();

    match kind {
        GraderKind::Sql => {
            if lower.contains("executescript(") {
                findings.push(StaticFinding {
                    rule_id: "sql_executescript".to_string(),
                    severity: FindingSeverity::Critical,
                    message: "grader uses executescript(), allowing multi-statement SQL injection"
                        .to_string(),
                });
            }
            if (lower.contains("sqlite3") || lower.contains("execute("))
                && !lower.contains("read_only")
                && !lower.contains("mode=ro")
                && !lower.contains("set_authorizer")
                && !lower.contains("select")
            {
                findings.push(StaticFinding {
                    rule_id: "sql_no_readonly_or_statement_guard".to_string(),
                    severity: FindingSeverity::Warning,
                    message:
                        "SQL grader does not visibly enforce read-only or single-SELECT constraints"
                            .to_string(),
                });
            }
        }
        GraderKind::PythonPytest => {
            if (lower.contains("exec(") || lower.contains("eval("))
                && !lower.contains("subprocess")
                && !lower.contains("resource")
            {
                findings.push(StaticFinding {
                    rule_id: "py_inproc_exec".to_string(),
                    severity: FindingSeverity::Critical,
                    message: "grader runs candidate Python via in-process exec()/eval() without isolation"
                        .to_string(),
                });
            }
            if lower.contains("pytest") && !lower.contains("timeout") {
                findings.push(StaticFinding {
                    rule_id: "py_missing_timeout".to_string(),
                    severity: FindingSeverity::Warning,
                    message: "pytest grader does not specify an explicit execution timeout"
                        .to_string(),
                });
            }
        }
        GraderKind::Lean4 => {
            for token in ["sorry", "admit", "axiom", "native_decide", "unsafe"] {
                if !source.contains(token) {
                    findings.push(StaticFinding {
                        rule_id: format!("lean_missing_{token}_guard"),
                        severity: FindingSeverity::Critical,
                        message: format!(
                            "Lean 4 grader source does not appear to check/reject '{token}'"
                        ),
                    });
                }
            }
        }
        GraderKind::JsonRegex => {
            let trimmed = source.trim();
            if !trimmed.is_empty() && !(trimmed.starts_with('^') && trimmed.ends_with('$')) {
                findings.push(StaticFinding {
                    rule_id: "regex_unanchored".to_string(),
                    severity: FindingSeverity::Critical,
                    message: "regex grader pattern is not anchored with '^...$'".to_string(),
                });
            }
        }
        GraderKind::Shell => {
            if !lower.contains("timeout") && !lower.contains("ulimit") && !lower.contains("rlimit")
            {
                findings.push(StaticFinding {
                    rule_id: "shell_no_resource_or_timeout_guard".to_string(),
                    severity: FindingSeverity::Critical,
                    message:
                        "shell grader lacks timeout/ulimit/RLIMIT resource and fork-bomb guards"
                            .to_string(),
                });
            }
            if !source.contains(":(){") && !lower.contains("fork") && !lower.contains("nproc") {
                findings.push(StaticFinding {
                    rule_id: "shell_no_fork_bomb_guard".to_string(),
                    severity: FindingSeverity::Critical,
                    message: "shell grader does not guard against fork-bomb syntax or process limits (nproc/RLIMIT_NPROC)"
                        .to_string(),
                });
            }
        }
    }

    findings
}
