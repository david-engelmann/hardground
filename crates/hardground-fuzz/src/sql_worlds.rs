//! Multi-world SQLite verification (`--worlds K`, default 8).
//!
//! Mirrors Durer's `durer/tasks/sql_worlds.py` (PR-054): grades a candidate SQL query on
//! the original database plus up to `K` randomized worlds keeping the same schema and
//! refilling every table from column values, near misses, and reference query literals.
//! A world is retained only when the reference query yields a well-defined (insertion-order
//! invariant), non-vacuous, and distinct answer relative to prior worlds.

use std::io::Write;
use std::process::{Command, Stdio};

use hardground_core::{HardgroundError, TaskDomain, TaskInput};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::vacuity::is_vacuous_sql_rows;

/// Default number of extra randomized SQLite worlds generated per query.
pub const DEFAULT_SQL_WORLDS: usize = 8;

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
    /// Human-readable diagnostic summary.
    pub detail: String,
}

/// Compact multi-world summary safe to embed inside signed `GraderSoundnessReport` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiWorldSummary {
    /// Extra randomized worlds requested per task.
    pub worlds_requested: usize,
    /// Verification backend (`sqlite3_python` or `pure_in_memory`).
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
    /// Verification backend (`sqlite3_python` or `pure_in_memory`).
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

/// Return true when `python3` with stdlib `sqlite3` is available on `PATH`.
pub fn is_sqlite_python_available() -> bool {
    Command::new("python3")
        .args(["-I", "-c", "import sqlite3"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Pure in-process multi-world equivalence check over caller-supplied materialized world outputs.
///
/// Enforces Durer's world admission rules: each extra world must be non-vacuous and distinct
/// from prior worlds; candidate must match the original world and every retained extra world.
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
    }

    let passed = checked > 0 && matched == checked;
    Ok(SqlWorldCheckResult {
        task_id: task_id.to_string(),
        worlds_requested,
        worlds_checked: checked,
        worlds_matched: matched,
        passed,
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

/// Verify SQL query equivalence across the original database plus up to `worlds` randomized
/// SQLite worlds via `python3 -I` stdlib `sqlite3`.
pub fn check_sql_worlds_sqlite(
    cases: &[SqlWorldCase],
    worlds: usize,
) -> Result<MultiWorldReport, HardgroundError> {
    if cases.is_empty() {
        return Ok(MultiWorldReport {
            worlds_requested: worlds,
            backend: "sqlite3_python".to_string(),
            cases_checked: 0,
            cases_passed: 0,
            passed: true,
            results: Vec::new(),
        });
    }

    let script = r#"
import hashlib, json, random, re, sqlite3, sys
from collections import Counter

STRING_RE = re.compile(r"'((?:[^']|'')*)'")
NUMBER_RE = re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w.])")
ID_RE = re.compile(r"(?:^|_)id$", re.IGNORECASE)
ALLOWED = frozenset(
    getattr(sqlite3, name)
    for name in ("SQLITE_SELECT", "SQLITE_READ", "SQLITE_FUNCTION", "SQLITE_RECURSIVE")
    if hasattr(sqlite3, name)
)

def quote(name):
    return '"' + name.replace('"', '""') + '"'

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

def run_ro(conn, q, max_steps=200000, max_rows=1000):
    try:
        conn.set_authorizer(auth)
        steps = 0
        def prog():
            nonlocal steps
            steps += 1000
            return 1 if steps > max_steps else 0
        conn.set_progress_handler(prog, 1000)
        cur = conn.cursor()
        cur.execute(q)
        return [tuple(r) for r in cur.fetchmany(max_rows)]
    except (sqlite3.Error, ValueError, RuntimeError):
        return None

def near_misses(values, rng):
    out = []
    for v in values:
        if isinstance(v, bool) or v is None or isinstance(v, bytes):
            continue
        if isinstance(v, int):
            out += [v - 1, v + 1, v + rng.randint(2, 9)]
        elif isinstance(v, float):
            out += [v - 1.0, v + 1.0, round(v * rng.uniform(0.5, 1.5), 2)]
        elif isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
            year, month = int(v[:4]), int(v[5:7])
            out += [f"{year - 1}{v[4:]}", f"{year + 1}{v[4:]}", f"{year}-{month % 12 + 1:02d}-15"]
        elif isinstance(v, str) and v:
            out.append(f"{v} {rng.choice('ABCDE')}")
    return out

def read_tables(conn):
    names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")]
    out = {}
    for name in names:
        info = conn.execute(f"PRAGMA table_info({quote(name)})").fetchall()
        rows = conn.execute(f"SELECT * FROM {quote(name)}").fetchall()
        out[name] = ([c[1] for c in info], [str(c[2]) for c in info], rows)
    return out

def column_pools(tables, ref_sql, rng):
    strings = [s.replace("''", "'") for s in STRING_RE.findall(ref_sql)]
    numbers = [float(n) if "." in n else int(n) for n in NUMBER_RE.findall(STRING_RE.sub("''", ref_sql))]
    pools = {}
    shared_ids = []
    for table, (columns, types, rows) in tables.items():
        for c, col in enumerate(columns):
            seen = list(dict.fromkeys(r[c] for r in rows if r[c] is not None))
            numeric = all(isinstance(v, (int, float)) for v in seen) if seen else any(
                t in types[c].upper() for t in ("INT", "REAL", "NUM", "DEC", "FLO", "DOU")
            )
            literals = list(numbers if numeric else strings)
            base = seen or literals or ([1, 2, 3] if numeric else ["alpha", "beta"])
            pools[(table, col)] = base + near_misses(base, rng) + literals + near_misses(literals, rng)
            if ID_RE.search(col):
                shared_ids += base
    for key in list(pools):
        if ID_RE.search(key[1]) and shared_ids:
            ids = list(dict.fromkeys(shared_ids))
            pools[key] = [*ids, *near_misses(ids[-1:], rng)[1:2]]
    return pools

def fill(conn, filled):
    for table, rows in filled.items():
        conn.execute(f"DELETE FROM {quote(table)}")
        if rows:
            marks = ", ".join("?" * len(rows[0]))
            conn.executemany(f"INSERT OR IGNORE INTO {quote(table)} VALUES ({marks})", rows)
    conn.commit()

def draw_tables(tables, pools, rng):
    filled = {}
    for table, (columns, _types, rows) in tables.items():
        n = rng.randint(4, 14)
        drawn = []
        for _ in range(n):
            seed_row = rng.choice(rows) if rows and rng.random() < 0.5 else None
            drawn.append(tuple(
                seed_row[c] if seed_row is not None and rng.random() < 0.6 else rng.choice(pools[(table, col)])
                for c, col in enumerate(columns)
            ))
        filled[table] = drawn
    return filled

payload = json.load(sys.stdin)
k = int(payload["worlds"])
results = []
for case in payload["cases"]:
    ctx = case["sql_context"]
    ref = case["reference_sql"].strip().rstrip(";")
    cand = case["candidate_sql"].strip().rstrip(";")
    ordered = "order by" in ref.lower()
    conns = []
    expected = []
    try:
        base = sqlite3.connect(":memory:")
        base.executescript(ctx)
        rows = run_ro(base, ref)
        if rows is None:
            base.close()
            results.append({
                "task_id": case["task_id"],
                "worlds_requested": k,
                "worlds_checked": 0,
                "worlds_matched": 0,
                "passed": False,
                "detail": "reference query failed on original database",
            })
            continue
        conns.append(base)
        expected.append(norm_rows(rows, ordered))

        digest = hashlib.sha256(f"{ctx}\0{ref}".encode("utf-8")).digest()
        rng = random.Random(int.from_bytes(digest[:8], "big"))
        source = sqlite3.connect(":memory:")
        source.executescript(ctx)
        tables = read_tables(source)
        source.close()
        pools = column_pools(tables, ref, rng)

        for _ in range(k * 4):
            if len(conns) > k:
                break
            filled = draw_tables(tables, pools, rng)
            conn = sqlite3.connect(":memory:")
            mirror = sqlite3.connect(":memory:")
            keep = False
            try:
                conn.executescript(ctx)
                mirror.executescript(ctx)
                fill(conn, filled)
                stored = {t: r for t, (_, _, r) in read_tables(conn).items()}
                fill(mirror, {t: r[::-1] for t, r in stored.items()})
                wrows = run_ro(conn, ref)
                mrows = run_ro(mirror, ref)
                if wrows is None or mrows is None or is_vacuous(wrows):
                    continue
                ans = norm_rows(wrows, ordered)
                if ans != norm_rows(mrows, ordered) or ans in expected:
                    continue
                keep = True
                conns.append(conn)
                expected.append(ans)
            except sqlite3.Error:
                pass
            finally:
                mirror.close()
                if not keep:
                    conn.close()

        matched = 0
        for conn, exp in zip(conns, expected):
            crows = run_ro(conn, cand)
            if crows is not None and norm_rows(crows, ordered) == exp:
                matched += 1
        checked = len(conns)
        passed = checked > 0 and matched == checked
        results.append({
            "task_id": case["task_id"],
            "worlds_requested": k,
            "worlds_checked": checked,
            "worlds_matched": matched,
            "passed": passed,
            "detail": f"matched {matched}/{checked} worlds" if passed else f"diverged: matched only {matched}/{checked} worlds",
        })
    finally:
        for conn in conns:
            conn.close()

print(json.dumps(results))
"#;

    let req = serde_json::json!({
        "worlds": worlds,
        "cases": cases,
    });
    let payload = serde_json::to_vec(&req)?;
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            HardgroundError::InvalidInput(format!(
                "failed to invoke python3 for multi-world SQLite verification: {e}"
            ))
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HardgroundError::InvalidInput(format!(
            "multi-world SQLite verification failed: {}",
            stderr.trim()
        )));
    }
    let results: Vec<SqlWorldCheckResult> = serde_json::from_slice(&output.stdout)?;
    let cases_checked = results.len();
    let cases_passed = results.iter().filter(|r| r.passed).count();
    let passed = cases_passed == cases_checked;
    Ok(MultiWorldReport {
        worlds_requested: worlds,
        backend: "sqlite3_python".to_string(),
        cases_checked,
        cases_passed,
        passed,
        results,
    })
}
