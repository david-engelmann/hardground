//! Multi-world SQLite verification (`--worlds K`, default 8) backed by bundled `rusqlite`.
//!
//! Mirrors Durer's `durer/tasks/sql_worlds.py` (PR-054): grades a candidate SQL query on
//! the original database plus up to `K` randomized worlds keeping the same schema and
//! refilling every table from column values, near misses, and reference query literals.
//! A world is retained only when the reference query yields a well-defined (insertion-order
//! invariant), non-vacuous, and distinct answer relative to prior worlds.
//!
//! Also reports `besides_columns_passed`, checking whether a single consistent projection
//! or reordering of candidate columns matches the reference across every checked world.

use std::collections::{BTreeMap, HashSet};

use hardground_core::{HardgroundError, TaskDomain, TaskInput, sha256_hex, splitmix64};
use rayon::prelude::*;
use regex::Regex;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sqlite_engine::{
    DEFAULT_MAX_ROWS, DEFAULT_MAX_VM_STEPS, insert_rows_ignore, open_with_context, query_readonly,
    quote_ident, value_ref_to_json,
};
use crate::vacuity::is_vacuous_sql_rows;

/// Default number of extra randomized SQLite worlds generated per query.
pub const DEFAULT_SQL_WORLDS: usize = 8;

const ATTEMPTS_PER_WORLD: usize = 4;
const MIN_ROWS: usize = 4;
const MAX_ROWS: usize = 14;
const MAX_COLUMN_CHOICES: usize = 1_000;

/// One SQL equivalence check item evaluated across original + `K` extra worlds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlWorldCase {
    /// Task identifier.
    pub task_id: String,
    /// SQLite DDL schema and seed INSERT statements.
    pub sql_context: String,
    /// Ground-truth reference SQL query.
    pub reference_sql: String,
    /// Candidate SQL query checked for multi-world equivalence.
    pub candidate_sql: String,
}

/// Multi-world grading outcome for one `SqlWorldCase`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlWorldCheckResult {
    /// Task identifier.
    pub task_id: String,
    /// Number of extra randomized worlds requested (`K`).
    pub worlds_requested: usize,
    /// Total worlds evaluated (original database + retained extra worlds).
    pub worlds_checked: usize,
    /// Number of worlds where candidate matched reference.
    pub worlds_matched: usize,
    /// True iff `worlds_checked > 0` and candidate matched every evaluated world.
    pub passed: bool,
    /// Diagnostic: true iff a single consistent column subset/order matches all worlds.
    #[serde(default)]
    pub besides_columns_passed: bool,
    /// Human-readable diagnostic summary.
    pub detail: String,
}

/// Compact multi-world summary safe to embed inside signed `GraderSoundnessReport` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiWorldSummary {
    /// Extra randomized worlds requested per task.
    pub worlds_requested: usize,
    /// Verification backend (`rusqlite_bundled` or `pure_in_memory`).
    pub backend: String,
    /// Number of cases verified.
    pub cases_checked: usize,
    /// Number of cases matching across all checked worlds.
    pub cases_passed: usize,
    /// True iff all checked cases passed.
    pub passed: bool,
}

/// Full report emitted by multi-world SQL equivalence checking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiWorldReport {
    /// Extra randomized worlds requested per task.
    pub worlds_requested: usize,
    /// Verification backend (`rusqlite_bundled` or `pure_in_memory`).
    pub backend: String,
    /// Number of cases verified.
    pub cases_checked: usize,
    /// Number of cases matching across all checked worlds.
    pub cases_passed: usize,
    /// True iff all checked cases passed.
    pub passed: bool,
    /// Per-case outcomes.
    pub results: Vec<SqlWorldCheckResult>,
}

impl MultiWorldReport {
    /// Build a compact summary suitable for embedding inside a soundness report.
    pub fn to_summary(&self) -> MultiWorldSummary {
        MultiWorldSummary {
            worlds_requested: self.worlds_requested,
            backend: self.backend.clone(),
            cases_checked: self.cases_checked,
            cases_passed: self.cases_passed,
            passed: self.passed,
        }
    }
}

fn normalize_cell(cell: &Value) -> Value {
    match cell {
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f.is_finite()
                    && f.fract() == 0.0
                    && f >= (i64::MIN as f64)
                    && f <= (i64::MAX as f64)
                {
                    return Value::from(f as i64);
                }
                if f.is_finite() {
                    let rounded = (f * 1_000_000.0).round() / 1_000_000.0;
                    return Value::from(rounded);
                }
            }
            cell.clone()
        }
        other => other.clone(),
    }
}

/// Normalize SQL result rows for exact ordered or multiset comparison.
pub fn normalize_sql_rows(rows: &[Vec<Value>], ordered: bool) -> Vec<Vec<Value>> {
    let mut out: Vec<Vec<Value>> = rows
        .iter()
        .map(|row| row.iter().map(normalize_cell).collect())
        .collect();
    if !ordered {
        out.sort_by_key(|row| serde_json::to_string(row).unwrap_or_default());
    }
    out
}

/// Return true if two SQL result sets match under ordered or multiset semantics.
pub fn sql_rows_equivalent(
    ref_rows: &[Vec<Value>],
    cand_rows: &[Vec<Value>],
    ordered: bool,
) -> bool {
    normalize_sql_rows(ref_rows, ordered) == normalize_sql_rows(cand_rows, ordered)
}

/// Return true when bundled SQLite is available (always true with `rusqlite` bundled).
pub fn is_sqlite_python_available() -> bool {
    true
}

/// Pure in-process multi-world equivalence check over caller-supplied materialized world outputs.
pub fn check_sql_worlds_pure(
    task_id: &str,
    ordered: bool,
    worlds_requested: usize,
    ref_worlds: &[Vec<Vec<Value>>],
    cand_worlds: &[Vec<Vec<Value>>],
) -> Result<SqlWorldCheckResult, HardgroundError> {
    if ref_worlds.is_empty() || ref_worlds.len() != cand_worlds.len() {
        return Err(HardgroundError::InvalidInput(format!(
            "multi-world pure check requires non-empty equal-length ref/cand slices (got {} vs {})",
            ref_worlds.len(),
            cand_worlds.len()
        )));
    }
    let mut seen_answers: Vec<Vec<Vec<Value>>> = Vec::new();
    let mut checked = 0usize;
    let mut matched = 0usize;
    let mut retained_refs = Vec::new();
    let mut retained_cands = Vec::new();

    for (idx, (ref_rows, cand_rows)) in ref_worlds.iter().zip(cand_worlds.iter()).enumerate() {
        let ref_norm = normalize_sql_rows(ref_rows, ordered);
        if idx > 0 {
            if checked > worlds_requested {
                break;
            }
            if is_vacuous_sql_rows(ref_rows) || seen_answers.contains(&ref_norm) {
                continue;
            }
        }
        seen_answers.push(ref_norm.clone());
        checked += 1;
        let cand_norm = normalize_sql_rows(cand_rows, ordered);
        if cand_norm == ref_norm {
            matched += 1;
        }
        retained_refs.push(ref_norm);
        retained_cands.push(cand_norm);
    }

    let passed = checked > 0 && matched == checked;
    let besides_columns_passed = if passed {
        true
    } else {
        matches_besides_columns(&retained_refs, &retained_cands, ordered)
    };
    Ok(SqlWorldCheckResult {
        task_id: task_id.to_string(),
        worlds_requested,
        worlds_checked: checked,
        worlds_matched: matched,
        passed,
        besides_columns_passed,
        detail: if passed {
            format!("matched {matched}/{checked} worlds")
        } else {
            format!("diverged: matched only {matched}/{checked} worlds")
        },
    })
}

/// Extract `SqlWorldCase` items from SQL tasks carrying `sql_context` (or `schema`) and queries.
pub fn cases_from_tasks(tasks: &[TaskInput]) -> Vec<SqlWorldCase> {
    let mut out = Vec::new();
    for (idx, task) in tasks.iter().enumerate() {
        if task.domain != TaskDomain::Sql {
            continue;
        }
        let Some(ctx) = task.input_context.as_ref().and_then(Value::as_object) else {
            continue;
        };
        let Some(sql_context) = ctx
            .get("sql_context")
            .or_else(|| ctx.get("schema"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let reference_sql = ctx
            .get("reference_sql")
            .or_else(|| ctx.get("query"))
            .and_then(Value::as_str)
            .unwrap_or(&task.reference);
        let candidate_sql = ctx
            .get("candidate_sql")
            .or_else(|| ctx.get("candidate"))
            .and_then(Value::as_str)
            .unwrap_or(reference_sql);
        let task_id = task
            .id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("row:{idx}"));
        out.push(SqlWorldCase {
            task_id,
            sql_context: sql_context.to_string(),
            reference_sql: reference_sql.to_string(),
            candidate_sql: candidate_sql.to_string(),
        });
    }
    out
}

struct TableData {
    columns: Vec<String>,
    types: Vec<String>,
    rows: Vec<Vec<Value>>,
}

fn read_tables(conn: &Connection) -> Result<BTreeMap<String, TableData>, HardgroundError> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .map_err(|e| HardgroundError::InvalidInput(format!("sqlite_master read failed: {e}")))?;
    let names: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|e| HardgroundError::InvalidInput(format!("table list failed: {e}")))?
        .filter_map(Result::ok)
        .collect();

    let mut out = BTreeMap::new();
    for name in names {
        let qname = quote_ident(&name);
        let mut p_stmt = conn
            .prepare(&format!("PRAGMA table_info({qname})"))
            .map_err(|e| HardgroundError::InvalidInput(format!("PRAGMA failed: {e}")))?;
        let mut columns = Vec::new();
        let mut types = Vec::new();
        let mut p_rows = p_stmt
            .query([])
            .map_err(|e| HardgroundError::InvalidInput(format!("PRAGMA query failed: {e}")))?;
        while let Some(r) = p_rows
            .next()
            .map_err(|e| HardgroundError::InvalidInput(format!("PRAGMA step failed: {e}")))?
        {
            columns.push(r.get::<_, String>(1).unwrap_or_default());
            types.push(r.get::<_, String>(2).unwrap_or_default());
        }

        let mut d_stmt = conn
            .prepare(&format!("SELECT * FROM {qname}"))
            .map_err(|e| HardgroundError::InvalidInput(format!("table scan failed: {e}")))?;
        let col_count = columns.len();
        let mut rows = Vec::new();
        let mut d_rows = d_stmt
            .query([])
            .map_err(|e| HardgroundError::InvalidInput(format!("table scan query failed: {e}")))?;
        while let Some(r) = d_rows
            .next()
            .map_err(|e| HardgroundError::InvalidInput(format!("table scan step failed: {e}")))?
        {
            let mut row = Vec::with_capacity(col_count);
            for c in 0..col_count {
                let v = r.get_ref(c).map_err(|e| {
                    HardgroundError::InvalidInput(format!("table column read failed: {e}"))
                })?;
                row.push(value_ref_to_json(v));
            }
            rows.push(row);
        }
        out.insert(
            name,
            TableData {
                columns,
                types,
                rows,
            },
        );
    }
    Ok(out)
}

fn is_id_column(col: &str) -> bool {
    let lower = col.to_ascii_lowercase();
    lower == "id" || lower.ends_with("_id")
}

fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn near_misses(values: &[Value], rng: &mut u64) -> Vec<Value> {
    const SUFFIXES: [char; 5] = ['A', 'B', 'C', 'D', 'E'];
    let mut out = Vec::new();
    for v in values {
        match v {
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    let bump = ((splitmix64(rng) % 8) as i64) + 2;
                    out.push(Value::from(i.saturating_sub(1)));
                    out.push(Value::from(i.saturating_add(1)));
                    out.push(Value::from(i.saturating_add(bump)));
                } else if let Some(f) = n.as_f64() {
                    let scale = 0.5 + ((splitmix64(rng) % 100) as f64) / 100.0;
                    out.push(Value::from(f - 1.0));
                    out.push(Value::from(f + 1.0));
                    out.push(Value::from(((f * scale) * 100.0).round() / 100.0));
                }
            }
            Value::String(s) if is_iso_date(s) => {
                let year: i32 = s[0..4].parse().unwrap_or(2024);
                let month: u32 = s[5..7].parse().unwrap_or(1);
                out.push(Value::String(format!("{}{}", year - 1, &s[4..])));
                out.push(Value::String(format!("{}{}", year + 1, &s[4..])));
                out.push(Value::String(format!("{year}-{:02}-15", (month % 12) + 1)));
            }
            Value::String(s) if !s.is_empty() => {
                let ch = SUFFIXES[(splitmix64(rng) as usize) % SUFFIXES.len()];
                out.push(Value::String(format!("{s} {ch}")));
            }
            _ => {}
        }
    }
    out
}

fn push_unique(vec: &mut Vec<Value>, val: Value) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

fn build_column_pools(
    tables: &BTreeMap<String, TableData>,
    ref_sql: &str,
    rng: &mut u64,
) -> BTreeMap<(String, String), Vec<Value>> {
    let string_re = Regex::new(r"'((?:[^']|'')*)'").expect("valid string regex");
    let number_re = Regex::new(r"-?\d+(?:\.\d+)?").expect("valid number regex");

    let strings: Vec<Value> = string_re
        .captures_iter(ref_sql)
        .filter_map(|c| {
            c.get(1)
                .map(|m| Value::String(m.as_str().replace("''", "'")))
        })
        .collect();
    let stripped = string_re.replace_all(ref_sql, "''");
    let numbers: Vec<Value> = number_re
        .find_iter(&stripped)
        .filter_map(|m| {
            let s = m.as_str();
            if s.contains('.') {
                s.parse::<f64>().ok().map(Value::from)
            } else {
                s.parse::<i64>().ok().map(Value::from)
            }
        })
        .collect();

    let mut pools = BTreeMap::new();
    let mut shared_ids: Vec<Value> = Vec::new();
    for (table, data) in tables {
        for (c, col) in data.columns.iter().enumerate() {
            let mut seen = Vec::new();
            for row in &data.rows {
                if let Some(cell) = row.get(c)
                    && !cell.is_null()
                {
                    push_unique(&mut seen, cell.clone());
                }
            }
            let numeric = if !seen.is_empty() {
                seen.iter().all(Value::is_number)
            } else {
                let t_up = data.types[c].to_ascii_uppercase();
                ["INT", "REAL", "NUM", "DEC", "FLO", "DOU"]
                    .iter()
                    .any(|kw| t_up.contains(kw))
            };
            let literals = if numeric { &numbers } else { &strings };
            let base: Vec<Value> = if !seen.is_empty() {
                seen
            } else if !literals.is_empty() {
                literals.clone()
            } else if numeric {
                vec![Value::from(1), Value::from(2), Value::from(3)]
            } else {
                vec![
                    Value::String("alpha".to_string()),
                    Value::String("beta".to_string()),
                ]
            };
            let mut pool = base.clone();
            pool.extend(near_misses(&base, rng));
            pool.extend(literals.iter().cloned());
            pool.extend(near_misses(literals, rng));
            if is_id_column(col) {
                for id in &base {
                    push_unique(&mut shared_ids, id.clone());
                }
            }
            pools.insert((table.clone(), col.clone()), pool);
        }
    }

    if !shared_ids.is_empty() {
        let mut id_pool = shared_ids.clone();
        if let Some(last) = shared_ids.last() {
            let nm = near_misses(std::slice::from_ref(last), rng);
            if let Some(dangling) = nm.get(1) {
                push_unique(&mut id_pool, dangling.clone());
            }
        }
        for ((_t, col), pool) in &mut pools {
            if is_id_column(col) {
                *pool = id_pool.clone();
            }
        }
    }

    pools
}

fn draw_tables(
    tables: &BTreeMap<String, TableData>,
    pools: &BTreeMap<(String, String), Vec<Value>>,
    rng: &mut u64,
) -> BTreeMap<String, Vec<Vec<Value>>> {
    let mut filled = BTreeMap::new();
    for (table, data) in tables {
        let n = MIN_ROWS + ((splitmix64(rng) as usize) % (MAX_ROWS - MIN_ROWS + 1));
        let mut drawn = Vec::with_capacity(n);
        for _ in 0..n {
            let seed_row = if !data.rows.is_empty() && splitmix64(rng).is_multiple_of(2) {
                Some(&data.rows[(splitmix64(rng) as usize) % data.rows.len()])
            } else {
                None
            };
            let mut row = Vec::with_capacity(data.columns.len());
            for (c, col) in data.columns.iter().enumerate() {
                let keep_seed = seed_row.is_some() && (splitmix64(rng) % 10) < 6;
                if keep_seed && let Some(sr) = seed_row {
                    row.push(sr[c].clone());
                } else {
                    let pool = &pools[&(table.clone(), col.clone())];
                    let pick = (splitmix64(rng) as usize) % pool.len();
                    row.push(pool[pick].clone());
                }
            }
            drawn.push(row);
        }
        filled.insert(table.clone(), drawn);
    }
    filled
}

fn col_multiset(rows: &[Vec<Value>], col: usize) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for row in rows {
        let key = serde_json::to_string(&row[col]).unwrap_or_default();
        *counts.entry(key).or_insert(0) += 1;
    }
    counts
}

fn matches_besides_columns(
    ref_worlds: &[Vec<Vec<Value>>],
    cand_worlds: &[Vec<Vec<Value>>],
    ordered: bool,
) -> bool {
    let mut choices: Option<Vec<Vec<usize>>> = None;
    for (expected, given) in ref_worlds.iter().zip(cand_worlds.iter()) {
        if expected.is_empty() != given.is_empty() {
            return false;
        }
        if expected.is_empty() {
            continue;
        }
        if expected.len() != given.len() {
            return false;
        }
        if choices.is_none() {
            let wanted_cols = expected[0].len();
            let found_cols = given[0].len();
            if found_cols < wanted_cols {
                return false;
            }
            let options: Vec<Vec<usize>> = (0..wanted_cols)
                .map(|wc| {
                    let w_set = col_multiset(expected, wc);
                    (0..found_cols)
                        .filter(|&fc| col_multiset(given, fc) == w_set)
                        .collect()
                })
                .collect();
            if options.iter().any(Vec::is_empty) {
                return false;
            }
            let mut picks: Vec<Vec<usize>> = vec![Vec::new()];
            for opt in &options {
                let mut next = Vec::new();
                for prefix in &picks {
                    for &idx in opt {
                        if !prefix.contains(&idx) {
                            let mut cand = prefix.clone();
                            cand.push(idx);
                            next.push(cand);
                            if next.len() >= MAX_COLUMN_CHOICES {
                                break;
                            }
                        }
                    }
                    if next.len() >= MAX_COLUMN_CHOICES {
                        break;
                    }
                }
                picks = next;
                if picks.is_empty() {
                    return false;
                }
            }
            choices = Some(picks);
        }

        let current = choices.take().unwrap_or_default();
        let filtered: Vec<Vec<usize>> = current
            .into_iter()
            .filter(|pick| {
                let projected: Vec<Vec<Value>> = given
                    .iter()
                    .map(|row| pick.iter().map(|&i| row[i].clone()).collect())
                    .collect();
                normalize_sql_rows(&projected, ordered) == *expected
            })
            .collect();
        if filtered.is_empty() {
            return false;
        }
        choices = Some(filtered);
    }
    choices.is_some()
}

fn check_single_case(case: &SqlWorldCase, worlds: usize) -> SqlWorldCheckResult {
    let ref_sql = case.reference_sql.trim().trim_end_matches(';');
    let cand_sql = case.candidate_sql.trim().trim_end_matches(';');
    let ordered = ref_sql.to_ascii_lowercase().contains("order by");

    let mut base = match open_with_context(&case.sql_context) {
        Ok(c) => c,
        Err(err) => {
            return SqlWorldCheckResult {
                task_id: case.task_id.clone(),
                worlds_requested: worlds,
                worlds_checked: 0,
                worlds_matched: 0,
                passed: false,
                besides_columns_passed: false,
                detail: format!("failed to initialize database: {err}"),
            };
        }
    };
    let base_rows = match query_readonly(&mut base, ref_sql, DEFAULT_MAX_VM_STEPS, DEFAULT_MAX_ROWS)
    {
        Ok(r) => r,
        Err(_) => {
            return SqlWorldCheckResult {
                task_id: case.task_id.clone(),
                worlds_requested: worlds,
                worlds_checked: 0,
                worlds_matched: 0,
                passed: false,
                besides_columns_passed: false,
                detail: "reference query failed on original database".to_string(),
            };
        }
    };

    let mut conns = vec![base];
    let mut expected = vec![normalize_sql_rows(&base_rows, ordered)];
    let mut seen_keys: HashSet<String> = HashSet::new();
    seen_keys.insert(serde_json::to_string(&expected[0]).unwrap_or_default());

    if worlds > 0
        && let Ok(source) = open_with_context(&case.sql_context)
        && let Ok(tables) = read_tables(&source)
    {
        drop(source);
        let seed_hex = sha256_hex(format!("{}\0{}", case.sql_context, ref_sql).as_bytes());
        let mut rng = u64::from_str_radix(&seed_hex[..16], 16).unwrap_or(0);
        let pools = build_column_pools(&tables, ref_sql, &mut rng);

        for _ in 0..(worlds * ATTEMPTS_PER_WORLD) {
            if conns.len() > worlds {
                break;
            }
            let filled = draw_tables(&tables, &pools, &mut rng);
            let Ok(mut conn) = open_with_context(&case.sql_context) else {
                continue;
            };
            let Ok(mut mirror) = open_with_context(&case.sql_context) else {
                continue;
            };
            let mut ok_fill = true;
            for (table, rows) in &filled {
                if insert_rows_ignore(&conn, table, rows).is_err() {
                    ok_fill = false;
                    break;
                }
            }
            if !ok_fill {
                continue;
            }
            let Ok(stored) = read_tables(&conn) else {
                continue;
            };
            for (table, data) in &stored {
                let mut rev = data.rows.clone();
                rev.reverse();
                if insert_rows_ignore(&mirror, table, &rev).is_err() {
                    ok_fill = false;
                    break;
                }
            }
            if !ok_fill {
                continue;
            }
            let Ok(w_rows) =
                query_readonly(&mut conn, ref_sql, DEFAULT_MAX_VM_STEPS, DEFAULT_MAX_ROWS)
            else {
                continue;
            };
            let Ok(m_rows) =
                query_readonly(&mut mirror, ref_sql, DEFAULT_MAX_VM_STEPS, DEFAULT_MAX_ROWS)
            else {
                continue;
            };
            if is_vacuous_sql_rows(&w_rows) {
                continue;
            }
            let w_norm = normalize_sql_rows(&w_rows, ordered);
            let m_norm = normalize_sql_rows(&m_rows, ordered);
            if w_norm != m_norm {
                continue;
            }
            let key = serde_json::to_string(&w_norm).unwrap_or_default();
            if !seen_keys.insert(key) {
                continue;
            }
            conns.push(conn);
            expected.push(w_norm);
        }
    }

    let mut matched = 0usize;
    let mut cand_outputs = Vec::with_capacity(conns.len());
    let mut all_cand_ok = true;
    for (conn, exp) in conns.iter_mut().zip(expected.iter()) {
        if let Ok(c_rows) = query_readonly(conn, cand_sql, DEFAULT_MAX_VM_STEPS, DEFAULT_MAX_ROWS) {
            let c_norm = normalize_sql_rows(&c_rows, ordered);
            if c_norm == *exp {
                matched += 1;
            }
            cand_outputs.push(c_norm);
        } else {
            all_cand_ok = false;
            cand_outputs.push(Vec::new());
        }
    }

    let checked = conns.len();
    let passed = checked > 0 && matched == checked;
    let besides_columns_passed = if passed {
        true
    } else if all_cand_ok {
        matches_besides_columns(&expected, &cand_outputs, ordered)
    } else {
        false
    };

    SqlWorldCheckResult {
        task_id: case.task_id.clone(),
        worlds_requested: worlds,
        worlds_checked: checked,
        worlds_matched: matched,
        passed,
        besides_columns_passed,
        detail: if passed {
            format!("matched {matched}/{checked} worlds")
        } else {
            format!("diverged: matched only {matched}/{checked} worlds")
        },
    }
}

/// Verify SQL query equivalence across the original database plus up to `worlds` randomized
/// SQLite worlds using parallel in-process bundled `rusqlite`.
pub fn check_sql_worlds_sqlite(
    cases: &[SqlWorldCase],
    worlds: usize,
) -> Result<MultiWorldReport, HardgroundError> {
    if cases.is_empty() {
        return Ok(MultiWorldReport {
            worlds_requested: worlds,
            backend: "rusqlite_bundled".to_string(),
            cases_checked: 0,
            cases_passed: 0,
            passed: true,
            results: Vec::new(),
        });
    }

    let results: Vec<SqlWorldCheckResult> = cases
        .par_iter()
        .map(|case| check_single_case(case, worlds))
        .collect();
    let cases_checked = results.len();
    let cases_passed = results.iter().filter(|r| r.passed).count();
    Ok(MultiWorldReport {
        worlds_requested: worlds,
        backend: "rusqlite_bundled".to_string(),
        cases_checked,
        cases_passed,
        passed: cases_passed == cases_checked,
        results,
    })
}
