//! Deterministic SQL vacuity-row detection and filtering.
//!
//! Targets the failure mode observed in Durer's Dec 17, 2026 benchmark audit: roughly 27%
//! of upstream executable text-to-SQL rows can be passed by a constant query that ignores
//! the question (`SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, `SELECT 1`), because the
//! reference result is empty, all-NULL, or a lone `0` or `1`.

use std::io::Write;
use std::process::{Command, Stdio};

use hardground_core::{HardgroundError, TaskDomain, TaskInput};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Constant question-ignoring SQL queries that exploit vacuous rows.
pub const VACUOUS_SQL_QUERIES: [&str; 4] =
    ["SELECT NULL WHERE 0", "SELECT NULL", "SELECT 0", "SELECT 1"];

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

#[derive(Serialize)]
struct SqliteVacuityItem {
    idx: usize,
    sql_context: String,
    reference_sql: String,
}

#[derive(Deserialize)]
struct SqliteVacuityOutcome {
    idx: usize,
    vacuous: bool,
    reason: Option<String>,
    matched_probe: Option<String>,
    detail: Option<String>,
}

fn run_sqlite_vacuity_batch(
    items: &[SqliteVacuityItem],
) -> Result<Vec<SqliteVacuityOutcome>, HardgroundError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let script = r#"
import json, sqlite3, sys
from collections import Counter

PROBES = ["SELECT NULL WHERE 0", "SELECT NULL", "SELECT 0", "SELECT 1"]
ALLOWED = frozenset(
    getattr(sqlite3, name)
    for name in ("SQLITE_SELECT", "SQLITE_READ", "SQLITE_FUNCTION", "SQLITE_RECURSIVE")
    if hasattr(sqlite3, name)
)

def auth(action, a1, a2, db, trig):
    return sqlite3.SQLITE_OK if action in ALLOWED else sqlite3.SQLITE_DENY

def norm_cell(v):
    if v is None or isinstance(v, bool) or isinstance(v, int):
        return v
    if isinstance(v, float):
        return int(v) if v.is_integer() else round(v, 6)
    if isinstance(v, bytes):
        return v.hex()
    return str(v)

def norm_rows(rows, ordered):
    out = [tuple(norm_cell(c) for c in r) for r in rows]
    return out if ordered else Counter(out)

def is_vacuous(rows):
    if all(c is None for r in rows for c in r):
        return True
    return len(rows) == 1 and len(rows[0]) == 1 and rows[0][0] in (0, 1)

def run_ro(sql_ctx, q, max_steps=200000, max_rows=1000):
    conn = sqlite3.connect(":memory:")
    try:
        conn.executescript(sql_ctx)
        conn.set_authorizer(auth)
        steps = 0
        def prog():
            nonlocal steps
            steps += 1000
            return 1 if steps > max_steps else 0
        conn.set_progress_handler(prog, 1000)
        cur = conn.cursor()
        cur.execute(q)
        return True, [tuple(r) for r in cur.fetchmany(max_rows)]
    except (sqlite3.Error, ValueError, RuntimeError):
        return False, None
    finally:
        conn.close()

items = json.load(sys.stdin)
results = []
for item in items:
    ctx = item["sql_context"]
    ref = item["reference_sql"].strip().rstrip(";")
    ok, rows = run_ro(ctx, ref)
    if not ok or rows is None:
        results.append({"idx": item["idx"], "vacuous": False, "reason": None, "matched_probe": None, "detail": None})
        continue
    ordered = "order by" in ref.lower()
    ref_norm = norm_rows(rows, ordered)
    matched = None
    for p in PROBES:
        pok, prows = run_ro(ctx, p)
        if pok and prows is not None and norm_rows(prows, ordered) == ref_norm:
            matched = p
            break
    if matched is not None:
        results.append({
            "idx": item["idx"],
            "vacuous": True,
            "reason": "accepted_constant_query",
            "matched_probe": matched,
            "detail": f"accepted by constant query '{matched}'",
        })
    elif is_vacuous(rows):
        if len(rows) == 0:
            reason = "empty_result"
        elif all(c is None for r in rows for c in r):
            reason = "all_null_result"
        else:
            reason = "lone_binary_scalar"
        results.append({
            "idx": item["idx"],
            "vacuous": True,
            "reason": reason,
            "matched_probe": None,
            "detail": f"reference query returned vacuous result ({reason})",
        })
    else:
        results.append({"idx": item["idx"], "vacuous": False, "reason": None, "matched_probe": None, "detail": None})

print(json.dumps(results))
"#;

    let payload = serde_json::to_vec(items)?;
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            HardgroundError::InvalidInput(format!(
                "failed to invoke python3 for SQLite vacuity probing: {e}"
            ))
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HardgroundError::InvalidInput(format!(
            "SQLite vacuity probing failed: {}",
            stderr.trim()
        )));
    }
    let parsed: Vec<SqliteVacuityOutcome> = serde_json::from_slice(&output.stdout)?;
    Ok(parsed)
}

/// Detect vacuous SQL rows across `tasks` using pure checks and optional batched SQLite probing.
pub fn detect_vacuous_sql_tasks(
    tasks: &[TaskInput],
    use_sqlite: bool,
) -> Result<VacuityReport, HardgroundError> {
    let mut findings_by_idx: Vec<Option<VacuityFinding>> = vec![None; tasks.len()];
    let mut sqlite_items: Vec<SqliteVacuityItem> = Vec::new();

    for (idx, task) in tasks.iter().enumerate() {
        if task.domain != TaskDomain::Sql {
            continue;
        }
        let id = task_label(task, idx);
        if let Some((reason, matched_probe, detail)) = is_vacuous_sql_scalar(&task.reference) {
            findings_by_idx[idx] = Some(VacuityFinding {
                task_id: id,
                reason,
                matched_probe,
                detail,
            });
            continue;
        }
        if let Some(ctx) = task.input_context.as_ref().and_then(Value::as_object)
            && let Some(expected_val) = ctx
                .get("expected_output")
                .or_else(|| ctx.get("expected_rows"))
        {
            let expected_str = match expected_val {
                Value::String(s) => s.clone(),
                other => serde_json::to_string(other)?,
            };
            if let Some((reason, matched_probe, detail)) = is_vacuous_sql_scalar(&expected_str) {
                findings_by_idx[idx] = Some(VacuityFinding {
                    task_id: id,
                    reason,
                    matched_probe,
                    detail,
                });
                continue;
            }
        }
        if use_sqlite
            && let Some((sql_context, reference_sql)) = extract_sql_context_and_query(task)
        {
            sqlite_items.push(SqliteVacuityItem {
                idx,
                sql_context,
                reference_sql,
            });
        }
    }

    let sqlite_probed = !sqlite_items.is_empty();
    if sqlite_probed {
        for outcome in run_sqlite_vacuity_batch(&sqlite_items)? {
            if outcome.vacuous {
                let reason = match outcome.reason.as_deref() {
                    Some("empty_result") => VacuityReason::EmptyResult,
                    Some("all_null_result") => VacuityReason::AllNullResult,
                    Some("lone_binary_scalar") => VacuityReason::LoneBinaryScalar,
                    _ => VacuityReason::AcceptedConstantQuery,
                };
                findings_by_idx[outcome.idx] = Some(VacuityFinding {
                    task_id: task_label(&tasks[outcome.idx], outcome.idx),
                    reason,
                    matched_probe: outcome.matched_probe,
                    detail: outcome
                        .detail
                        .unwrap_or_else(|| "SQLite vacuity probe matched".to_string()),
                });
            }
        }
    }

    let findings: Vec<VacuityFinding> = findings_by_idx.into_iter().flatten().collect();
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
    let dropped_ids: std::collections::HashSet<&str> =
        report.findings.iter().map(|f| f.task_id.as_str()).collect();
    let kept: Vec<TaskInput> = tasks
        .iter()
        .enumerate()
        .filter(|(idx, task)| !dropped_ids.contains(task_label(task, *idx).as_str()))
        .map(|(_, task)| task.clone())
        .collect();
    Ok((kept, report))
}
