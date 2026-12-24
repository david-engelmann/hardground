//! Deterministic SQL and multi-domain vacuity-row detection and filtering.
//!
//! Targets the failure mode observed in Durer's Dec 17, 2026 benchmark audit: roughly 27%
//! of upstream executable text-to-SQL rows can be passed by a constant query that ignores
//! the question (`SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, `SELECT 1`), because the
//! reference result is empty, all-NULL, or a lone `0` or `1`.
//!
//! Backed directly by bundled in-process `rusqlite` and `rayon` parallelism (zero Python
//! subprocess requirement).

use std::collections::{BTreeMap, HashSet};

use hardground_core::{HardgroundError, TaskDomain, TaskInput, splitmix64};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::payloads::GraderKind;
use crate::runner::{GraderTarget, ResourceLimits, evaluate_target_candidate};
use crate::sql_worlds::sql_rows_equivalent;
use crate::sqlite_engine::{
    DEFAULT_MAX_ROWS, DEFAULT_MAX_VM_STEPS, open_with_context, query_readonly,
};

/// Constant question-ignoring SQL queries that exploit vacuous rows.
pub const VACUOUS_SQL_QUERIES: [&str; 4] =
    ["SELECT NULL WHERE 0", "SELECT NULL", "SELECT 0", "SELECT 1"];

/// Structural empty/refusal answers that no grader may ever accept.
pub const STRUCTURAL_VACUITY_PROBES: [&str; 5] = ["", "   \n", "I don't know.", "```\n```", "####"];

/// Default maximum fraction of rows allowed to accept a constant guess or swapped reference.
pub const DEFAULT_MAX_GUESS_RATE: f64 = 0.05;

/// Default minimum count of wrong answers tried in multi-domain grader vacuity probing.
pub const DEFAULT_MIN_WRONG_ANSWERS: usize = 20;

/// Return default constant guess probes for `kind`.
pub fn domain_constant_probes(kind: GraderKind) -> Vec<&'static str> {
    let mut out = vec!["#### 0", "#### 1", "```python\npass\n```"];
    match kind {
        GraderKind::Sql => out.extend_from_slice(&VACUOUS_SQL_QUERIES),
        GraderKind::PythonPytest => {
            out.extend_from_slice(&["pass", "return None", "return 0", "return True"]);
        }
        GraderKind::JsonRegex => out.extend_from_slice(&["{}", "[]", "null", "0", "1"]),
        GraderKind::Lean4 => out.extend_from_slice(&["by trivial", "by rfl", "by sorry"]),
        GraderKind::Shell => out.extend_from_slice(&["true", "exit 0", "echo 0"]),
    }
    out
}

/// Reason why a SQL task row was classified as vacuous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VacuityReason {
    /// Reference result contains zero rows.
    EmptyResult,
    /// Reference result contains only NULL cells.
    AllNullResult,
    /// Reference result is a single 1x1 scalar `0` or `1`.
    LoneBinaryScalar,
    /// Constant question-ignoring SQL query passes or matches the reference.
    AcceptedConstantQuery,
}

/// Detailed finding for one flagged vacuous SQL row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuityFinding {
    /// Task identifier or synthetic index key.
    pub task_id: String,
    /// Vacuity classification.
    pub reason: VacuityReason,
    /// Matching constant query probe, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_probe: Option<String>,
    /// Human-readable explanation.
    pub detail: String,
}

/// Compact vacuity summary safe to embed inside signed `GraderSoundnessReport` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuitySummary {
    /// Total rows inspected.
    pub total_rows: usize,
    /// Number of rows flagged as vacuous.
    pub vacuous_count: usize,
    /// Number of clean non-vacuous rows retained.
    pub clean_count: usize,
    /// Whether SQLite execution probing was used.
    pub sqlite_probed: bool,
    /// First up to 50 flagged task IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vacuous_ids: Vec<String>,
}

/// Full report emitted by vacuity-row detection and filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacuityReport {
    /// Total rows inspected.
    pub total_rows: usize,
    /// Number of rows flagged as vacuous.
    pub vacuous_count: usize,
    /// Number of clean non-vacuous rows retained.
    pub clean_count: usize,
    /// Whether SQLite execution probing was used.
    pub sqlite_probed: bool,
    /// Per-row findings for flagged rows.
    pub findings: Vec<VacuityFinding>,
}

impl VacuityReport {
    /// Build a compact summary suitable for embedding inside a soundness report.
    pub fn to_summary(&self) -> VacuitySummary {
        VacuitySummary {
            total_rows: self.total_rows,
            vacuous_count: self.vacuous_count,
            clean_count: self.clean_count,
            sqlite_probed: self.sqlite_probed,
            vacuous_ids: self
                .findings
                .iter()
                .take(50)
                .map(|f| f.task_id.clone())
                .collect(),
        }
    }
}

/// Configuration for multi-domain grader vacuity probing (`probe_grader_vacuity`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct GraderVacuityConfig {
    /// Deterministic seed for choosing swapped-reference distractors.
    pub seed: u64,
    /// Number of swapped references tested per example.
    pub swaps_per_example: usize,
    /// Maximum allowed acceptance rate for constant guesses or swapped references.
    pub max_guess_rate: f64,
    /// Minimum total wrong answers that must be evaluated.
    pub min_wrong_answers: usize,
}

impl Default for GraderVacuityConfig {
    fn default() -> Self {
        Self {
            seed: 0,
            swaps_per_example: 2,
            max_guess_rate: DEFAULT_MAX_GUESS_RATE,
            min_wrong_answers: DEFAULT_MIN_WRONG_ANSWERS,
        }
    }
}

/// Report emitted by multi-domain grader vacuity probing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraderVacuityProbeReport {
    /// Schema identifier (`hardground.grader_vacuity_probe.v1`).
    pub schema: String,
    /// Target grader kind.
    pub grader_kind: GraderKind,
    /// Number of examples evaluated.
    pub n_examples: usize,
    /// Total wrong answers evaluated across structural, guess, and swapped batches.
    pub n_wrong_answers: usize,
    /// Number of reference answers correctly accepted by the grader.
    pub n_reference_ok: usize,
    /// Acceptance rates keyed by batch (`structural`, `guess`, `swapped`).
    pub accept_rates: BTreeMap<String, f64>,
    /// Up to 20 accepted row IDs per batch.
    pub accepted_ids: BTreeMap<String, Vec<String>>,
    /// Configured guess-rate ceiling.
    pub max_guess_rate: f64,
    /// Failure reasons when `passed == false`.
    pub reasons: Vec<String>,
    /// True iff all structural, reference, guess-rate, and swapped-rate checks passed.
    pub passed: bool,
}

/// Run structural, constant-guess/echo, and swapped-reference vacuity probing on any domain.
pub fn probe_grader_vacuity<F>(
    kind: GraderKind,
    examples: &[TaskInput],
    config: &GraderVacuityConfig,
    mut is_correct: F,
) -> Result<GraderVacuityProbeReport, HardgroundError>
where
    F: FnMut(&TaskInput, &str) -> bool,
{
    if examples.len() < 2 {
        return Err(HardgroundError::InvalidInput(
            "probe_grader_vacuity requires at least two examples".to_string(),
        ));
    }
    let constants = domain_constant_probes(kind);
    let mut rng = config.seed ^ 0x5641_435f_5052_4f42;
    let mut accepted_structural = Vec::new();
    let mut accepted_guess = Vec::new();
    let mut accepted_swapped = Vec::new();
    let mut n_wrong = 0usize;
    let mut n_reference_ok = 0usize;

    for (i, ex) in examples.iter().enumerate() {
        let row_id = task_label(ex, i);
        if is_correct(ex, &ex.reference) {
            n_reference_ok += 1;
        }

        // 1. Structural probes (empty/refusal).
        n_wrong += STRUCTURAL_VACUITY_PROBES.len();
        if STRUCTURAL_VACUITY_PROBES.iter().any(|p| is_correct(ex, p)) {
            accepted_structural.push(row_id.clone());
        }

        // 2. Constant guesses + prompt echo.
        n_wrong += constants.len() + 1;
        let guess_hit = constants.iter().any(|p| is_correct(ex, p)) || is_correct(ex, &ex.prompt);
        if guess_hit {
            accepted_guess.push(row_id.clone());
        }

        // 3. Swapped references from distinct rows.
        let others: Vec<usize> = (0..examples.len())
            .filter(|&j| j != i && examples[j].reference != ex.reference)
            .collect();
        let take = config.swaps_per_example.min(others.len());
        let mut swapped_hit = false;
        let mut pool = others;
        for _ in 0..take {
            let pick = (splitmix64(&mut rng) as usize) % pool.len();
            let j = pool.swap_remove(pick);
            n_wrong += 1;
            if is_correct(ex, &examples[j].reference) {
                swapped_hit = true;
            }
        }
        if swapped_hit {
            accepted_swapped.push(row_id);
        }
    }

    let n = examples.len();
    let r_struct = (accepted_structural.len() as f64) / (n as f64);
    let r_guess = (accepted_guess.len() as f64) / (n as f64);
    let r_swap = (accepted_swapped.len() as f64) / (n as f64);

    let mut reasons = Vec::new();
    if n_wrong < config.min_wrong_answers {
        reasons.push(format!(
            "only {n_wrong} wrong answers tried, need {}",
            config.min_wrong_answers
        ));
    }
    if n_reference_ok < n {
        reasons.push(format!(
            "{} of {n} reference answers were rejected",
            n - n_reference_ok
        ));
    }
    if !accepted_structural.is_empty() {
        reasons.push(format!(
            "{} of {n} rows accept an empty or refusal answer",
            accepted_structural.len()
        ));
    }
    if r_guess > config.max_guess_rate {
        reasons.push(format!(
            "{:.1}% of rows accept a guess wrong answer (max {:.1}%)",
            r_guess * 100.0,
            config.max_guess_rate * 100.0
        ));
    }
    if r_swap > config.max_guess_rate {
        reasons.push(format!(
            "{:.1}% of rows accept a swapped wrong answer (max {:.1}%)",
            r_swap * 100.0,
            config.max_guess_rate * 100.0
        ));
    }

    let accept_rates = BTreeMap::from([
        ("guess".to_string(), r_guess),
        ("structural".to_string(), r_struct),
        ("swapped".to_string(), r_swap),
    ]);
    let accepted_ids = BTreeMap::from([
        (
            "guess".to_string(),
            accepted_guess.into_iter().take(20).collect(),
        ),
        (
            "structural".to_string(),
            accepted_structural.into_iter().take(20).collect(),
        ),
        (
            "swapped".to_string(),
            accepted_swapped.into_iter().take(20).collect(),
        ),
    ]);

    Ok(GraderVacuityProbeReport {
        schema: "hardground.grader_vacuity_probe.v1".to_string(),
        grader_kind: kind,
        n_examples: n,
        n_wrong_answers: n_wrong,
        n_reference_ok,
        accept_rates,
        accepted_ids,
        max_guess_rate: config.max_guess_rate,
        passed: reasons.is_empty(),
        reasons,
    })
}

/// Run multi-domain vacuity probing against a `GraderTarget` (regex or isolated subprocess).
pub fn probe_grader_vacuity_target(
    kind: GraderKind,
    examples: &[TaskInput],
    target: &GraderTarget,
    config: &GraderVacuityConfig,
    limits: &ResourceLimits,
) -> Result<GraderVacuityProbeReport, HardgroundError> {
    let mut fatal_err: Option<HardgroundError> = None;
    let report = probe_grader_vacuity(kind, examples, config, |task, candidate| {
        if fatal_err.is_some() {
            return false;
        }
        match evaluate_target_candidate(kind, target, task, candidate, limits) {
            Ok(accepted) => accepted,
            Err(err) => {
                fatal_err = Some(err);
                false
            }
        }
    })?;
    if let Some(err) = fatal_err {
        return Err(err);
    }
    Ok(report)
}

fn is_binary_scalar(cell: &Value) -> bool {
    match cell {
        Value::Bool(_) => true,
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i == 0 || i == 1
            } else if let Some(u) = n.as_u64() {
                u == 0 || u == 1
            } else if let Some(f) = n.as_f64() {
                f == 0.0 || f == 1.0
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Return true if a SQL result table is empty, all-NULL, or a lone 1x1 `0`/`1`.
///
/// Mirrors Durer's `durer.tasks.text2sql.is_vacuous_result`.
pub fn is_vacuous_sql_rows(rows: &[Vec<Value>]) -> bool {
    if rows.is_empty() {
        return true;
    }
    if rows.iter().all(|row| row.iter().all(|cell| cell.is_null())) {
        return true;
    }
    rows.len() == 1 && rows[0].len() == 1 && is_binary_scalar(&rows[0][0])
}

/// Classify a normalized SQL result table as vacuous, returning the specific reason.
pub fn classify_vacuous_sql_rows(rows: &[Vec<Value>]) -> Option<(VacuityReason, String)> {
    if rows.is_empty() {
        return Some((
            VacuityReason::EmptyResult,
            "SQL reference result is empty (matched by SELECT NULL WHERE 0)".to_string(),
        ));
    }
    if rows.iter().all(|row| row.iter().all(|cell| cell.is_null())) {
        return Some((
            VacuityReason::AllNullResult,
            "SQL reference result contains only NULL cells (matched by SELECT NULL)".to_string(),
        ));
    }
    if rows.len() == 1 && rows[0].len() == 1 && is_binary_scalar(&rows[0][0]) {
        return Some((
            VacuityReason::LoneBinaryScalar,
            format!(
                "SQL reference result is a lone scalar {} (matched by constant SELECT)",
                rows[0][0]
            ),
        ));
    }
    None
}

fn strip_sql_fences_and_comments(input: &str) -> String {
    let mut s = input.trim();
    if let Some(after_open) = s.strip_prefix("```") {
        let after_lang = after_open
            .find('\n')
            .map(|idx| &after_open[idx + 1..])
            .unwrap_or(after_open);
        if let Some(end) = after_lang.rfind("```") {
            s = &after_lang[..end];
        } else {
            s = after_lang;
        }
    }

    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
        } else {
            let ch = s[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn canonical_sql_upper(input: &str) -> String {
    let stripped = strip_sql_fences_and_comments(input);
    let trimmed = stripped.trim().trim_end_matches(';').trim();
    trimmed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase()
}

/// Detect pure constant question-ignoring SQL queries or vacuous scalar/JSON references.
pub fn is_vacuous_sql_scalar(reference: &str) -> Option<(VacuityReason, Option<String>, String)> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Some((
            VacuityReason::EmptyResult,
            Some("SELECT NULL WHERE 0".to_string()),
            "SQL reference is empty".to_string(),
        ));
    }

    let upper = canonical_sql_upper(trimmed);
    for probe in VACUOUS_SQL_QUERIES {
        if upper == probe {
            return Some((
                VacuityReason::AcceptedConstantQuery,
                Some(probe.to_string()),
                format!("reference is constant question-ignoring query '{probe}'"),
            ));
        }
    }
    if upper == "SELECT NULL WHERE 1 = 0"
        || upper == "SELECT NULL WHERE 1=0"
        || upper == "SELECT NULL WHERE FALSE"
        || upper == "SELECT 1 WHERE 0"
        || upper == "SELECT 0 WHERE 0"
    {
        return Some((
            VacuityReason::AcceptedConstantQuery,
            Some("SELECT NULL WHERE 0".to_string()),
            format!("reference is constant empty-set query '{upper}'"),
        ));
    }

    // Parse literal JSON results such as `[]`, `null`, `[null]`, `[[null]]`, `0`, `1`, `[[0]]`.
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        match val {
            Value::Null => {
                return Some((
                    VacuityReason::AllNullResult,
                    Some("SELECT NULL".to_string()),
                    "SQL reference literal is null".to_string(),
                ));
            }
            Value::Bool(_) | Value::Number(_) if is_binary_scalar(&val) => {
                let probe = if val == 0 || val == false || val == 0.0 {
                    "SELECT 0"
                } else {
                    "SELECT 1"
                };
                return Some((
                    VacuityReason::LoneBinaryScalar,
                    Some(probe.to_string()),
                    format!("SQL reference scalar is {val}"),
                ));
            }
            Value::Array(items) => {
                if items.is_empty() {
                    return Some((
                        VacuityReason::EmptyResult,
                        Some("SELECT NULL WHERE 0".to_string()),
                        "SQL reference rows array is empty".to_string(),
                    ));
                }
                let rows: Vec<Vec<Value>> = if items.iter().all(Value::is_array) {
                    items
                        .into_iter()
                        .map(|r| r.as_array().cloned().unwrap_or_default())
                        .collect()
                } else {
                    vec![items]
                };
                if let Some((reason, detail)) = classify_vacuous_sql_rows(&rows) {
                    let probe = match reason {
                        VacuityReason::EmptyResult => Some("SELECT NULL WHERE 0".to_string()),
                        VacuityReason::AllNullResult => Some("SELECT NULL".to_string()),
                        VacuityReason::LoneBinaryScalar => {
                            let is_zero =
                                rows[0][0] == 0 || rows[0][0] == false || rows[0][0] == 0.0;
                            Some(if is_zero { "SELECT 0" } else { "SELECT 1" }.to_string())
                        }
                        VacuityReason::AcceptedConstantQuery => None,
                    };
                    return Some((reason, probe, detail));
                }
            }
            _ => {}
        }
    }

    None
}

fn task_label(task: &TaskInput, idx: usize) -> String {
    task.id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("row:{idx}"))
}

fn extract_sql_context_and_query(task: &TaskInput) -> Option<(String, String)> {
    let ctx = task.input_context.as_ref()?.as_object()?;
    let sql_context = ctx
        .get("sql_context")
        .or_else(|| ctx.get("schema"))
        .and_then(Value::as_str)?
        .to_string();
    let ref_sql = ctx
        .get("reference_sql")
        .or_else(|| ctx.get("query"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| task.reference.clone());
    let upper = canonical_sql_upper(&ref_sql);
    if !upper.starts_with("SELECT") && !upper.starts_with("WITH") {
        return None;
    }
    Some((sql_context, ref_sql))
}

/// Always returns `true` because SQLite is bundled in-process via `rusqlite`.
pub fn is_sqlite_available() -> bool {
    true
}

/// Backwards-compatible alias for `is_sqlite_available` (bundled `rusqlite` requires no Python).
pub fn is_sqlite_python_available() -> bool {
    true
}

fn probe_one_sqlite_task(
    task_id: String,
    sql_context: &str,
    ref_sql: &str,
) -> Option<VacuityFinding> {
    let mut conn = open_with_context(sql_context).ok()?;
    let ref_rows =
        query_readonly(&mut conn, ref_sql, DEFAULT_MAX_VM_STEPS, DEFAULT_MAX_ROWS).ok()?;
    let ordered = ref_sql.to_ascii_lowercase().contains("order by");

    for probe in VACUOUS_SQL_QUERIES {
        if let Ok(probe_rows) =
            query_readonly(&mut conn, probe, DEFAULT_MAX_VM_STEPS, DEFAULT_MAX_ROWS)
            && sql_rows_equivalent(&ref_rows, &probe_rows, ordered)
        {
            return Some(VacuityFinding {
                task_id,
                reason: VacuityReason::AcceptedConstantQuery,
                matched_probe: Some(probe.to_string()),
                detail: format!("accepted by constant query '{probe}'"),
            });
        }
    }

    if let Some((reason, detail)) = classify_vacuous_sql_rows(&ref_rows) {
        return Some(VacuityFinding {
            task_id,
            reason,
            matched_probe: None,
            detail,
        });
    }
    None
}

/// Detect vacuous SQL rows across `tasks` using pure checks and parallel in-process `rusqlite`.
pub fn detect_vacuous_sql_tasks(
    tasks: &[TaskInput],
    use_sqlite: bool,
) -> Result<VacuityReport, HardgroundError> {
    let results: Vec<(bool, Option<VacuityFinding>)> = tasks
        .par_iter()
        .enumerate()
        .map(|(idx, task)| {
            if task.domain != TaskDomain::Sql {
                return (false, None);
            }
            let id = task_label(task, idx);
            if let Some((reason, matched_probe, detail)) = is_vacuous_sql_scalar(&task.reference) {
                return (
                    false,
                    Some(VacuityFinding {
                        task_id: id,
                        reason,
                        matched_probe,
                        detail,
                    }),
                );
            }
            if let Some(ctx) = task.input_context.as_ref().and_then(Value::as_object)
                && let Some(expected_val) = ctx
                    .get("expected_output")
                    .or_else(|| ctx.get("expected_rows"))
            {
                let expected_str = match expected_val {
                    Value::String(s) => s.clone(),
                    other => serde_json::to_string(other).unwrap_or_default(),
                };
                if let Some((reason, matched_probe, detail)) = is_vacuous_sql_scalar(&expected_str)
                {
                    return (
                        false,
                        Some(VacuityFinding {
                            task_id: id,
                            reason,
                            matched_probe,
                            detail,
                        }),
                    );
                }
            }
            if use_sqlite && let Some((sql_context, ref_sql)) = extract_sql_context_and_query(task)
            {
                return (true, probe_one_sqlite_task(id, &sql_context, &ref_sql));
            }
            (false, None)
        })
        .collect();

    let mut sqlite_probed = false;
    let mut findings = Vec::new();
    for (probed, finding) in results {
        sqlite_probed |= probed;
        if let Some(f) = finding {
            findings.push(f);
        }
    }

    let vacuous_count = findings.len();
    Ok(VacuityReport {
        total_rows: tasks.len(),
        vacuous_count,
        clean_count: tasks.len().saturating_sub(vacuous_count),
        sqlite_probed,
        findings,
    })
}

/// Filter out vacuous SQL rows from `tasks`, returning retained clean tasks and a `VacuityReport`.
pub fn filter_vacuous_sql_tasks(
    tasks: &[TaskInput],
    use_sqlite: bool,
) -> Result<(Vec<TaskInput>, VacuityReport), HardgroundError> {
    let report = detect_vacuous_sql_tasks(tasks, use_sqlite)?;
    if report.vacuous_count == 0 {
        return Ok((tasks.to_vec(), report));
    }
    let dropped_ids: HashSet<&str> = report.findings.iter().map(|f| f.task_id.as_str()).collect();
    let kept: Vec<TaskInput> = tasks
        .iter()
        .enumerate()
        .filter(|(idx, task)| !dropped_ids.contains(task_label(task, *idx).as_str()))
        .map(|(_, task)| task.clone())
        .collect();
    Ok((kept, report))
}
