//! In-process read-only SQLite execution engine backed by bundled `rusqlite`.
//!
//! Eliminates the `python3` subprocess dependency for SQL vacuity probing and multi-world
//! SQLite equivalence verification, while enforcing a read-only authorizer and VM step cap.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hardground_core::HardgroundError;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, ToSql};
use serde_json::Value;

/// Default VM step limit per read-only query execution.
pub const DEFAULT_MAX_VM_STEPS: usize = 200_000;

/// Default maximum result rows fetched per query.
pub const DEFAULT_MAX_ROWS: usize = 1_000;

/// Open an ephemeral `:memory:` SQLite database and execute DDL/seed `sql_context`.
pub fn open_with_context(sql_context: &str) -> Result<Connection, HardgroundError> {
    let conn = Connection::open_in_memory()
        .map_err(|e| HardgroundError::InvalidInput(format!("failed to open SQLite DB: {e}")))?;
    conn.execute_batch(sql_context)
        .map_err(|e| HardgroundError::InvalidInput(format!("SQLite context error: {e}")))?;
    Ok(conn)
}

/// Convert a SQLite `ValueRef` into a normalized JSON value matching Durer's conventions.
pub fn value_ref_to_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => {
            if f.is_finite() && f.fract() == 0.0 && f >= (i64::MIN as f64) && f <= (i64::MAX as f64)
            {
                Value::from(f as i64)
            } else if f.is_finite() {
                Value::from((f * 1_000_000.0).round() / 1_000_000.0)
            } else {
                Value::Null
            }
        }
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => {
            let mut hex_str = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                use std::fmt::Write;
                let _ = write!(&mut hex_str, "{b:02x}");
            }
            Value::String(hex_str)
        }
    }
}

/// Convert a JSON value into an owned `rusqlite::types::Value` parameter.
pub fn json_to_sql_value(val: &Value) -> rusqlite::types::Value {
    match val {
        Value::Null => rusqlite::types::Value::Null,
        Value::Bool(b) => rusqlite::types::Value::Integer(if *b { 1 } else { 0 }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                rusqlite::types::Value::Integer(i)
            } else if let Some(u) = n.as_u64() {
                rusqlite::types::Value::Integer(u.min(i64::MAX as u64) as i64)
            } else if let Some(f) = n.as_f64() {
                rusqlite::types::Value::Real(f)
            } else {
                rusqlite::types::Value::Null
            }
        }
        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
        other => rusqlite::types::Value::Text(other.to_string()),
    }
}

/// Execute a single read-only SQL query against `conn` with authorizer and VM step cap.
///
/// The connection stays read-only after this call.
pub fn query_readonly(
    conn: &mut Connection,
    sql: &str,
    max_vm_steps: usize,
    max_rows: usize,
) -> Result<Vec<Vec<Value>>, HardgroundError> {
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Select
        | AuthAction::Read { .. }
        | AuthAction::Function { .. }
        | AuthAction::Recursive => Authorization::Allow,
        _ => Authorization::Deny,
    }))
    .map_err(|e| HardgroundError::InvalidInput(format!("SQLite authorizer setup failed: {e}")))?;

    let steps = Arc::new(AtomicUsize::new(0));
    let steps_cb = Arc::clone(&steps);
    conn.progress_handler(
        1000,
        Some(move || {
            let cur = steps_cb.fetch_add(1000, Ordering::Relaxed) + 1000;
            cur > max_vm_steps
        }),
    )
    .map_err(|e| HardgroundError::InvalidInput(format!("SQLite progress handler error: {e}")))?;

    let cleaned = sql.trim().trim_end_matches(';').trim();
    if cleaned.is_empty() {
        return Err(HardgroundError::InvalidInput("empty SQL query".to_string()));
    }

    let mut stmt = conn
        .prepare(cleaned)
        .map_err(|e| HardgroundError::InvalidInput(format!("SQL prepare error: {e}")))?;
    let col_count = stmt.column_count();
    let mut rows_iter = stmt
        .query([])
        .map_err(|e| HardgroundError::InvalidInput(format!("SQL query error: {e}")))?;

    let mut out = Vec::new();
    while out.len() < max_rows {
        let Some(row) = rows_iter
            .next()
            .map_err(|e| HardgroundError::InvalidInput(format!("SQL step error: {e}")))?
        else {
            break;
        };
        let mut r = Vec::with_capacity(col_count);
        for c in 0..col_count {
            let v = row
                .get_ref(c)
                .map_err(|e| HardgroundError::InvalidInput(format!("SQL column error: {e}")))?;
            r.push(value_ref_to_json(v));
        }
        out.push(r);
    }
    Ok(out)
}

/// Insert rows using `INSERT OR IGNORE` (preserving table keys and `CHECK` constraints).
pub fn insert_rows_ignore(
    conn: &Connection,
    table: &str,
    rows: &[Vec<Value>],
) -> Result<(), HardgroundError> {
    let quoted = quote_ident(table);
    conn.execute(&format!("DELETE FROM {quoted}"), [])
        .map_err(|e| HardgroundError::InvalidInput(format!("SQL DELETE failed on {table}: {e}")))?;
    if rows.is_empty() {
        return Ok(());
    }
    let cols = rows[0].len();
    if cols == 0 {
        return Ok(());
    }
    let marks = vec!["?"; cols].join(", ");
    let sql = format!("INSERT OR IGNORE INTO {quoted} VALUES ({marks})");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| HardgroundError::InvalidInput(format!("SQL INSERT prepare failed: {e}")))?;
    for row in rows {
        if row.len() != cols {
            continue;
        }
        let owned: Vec<rusqlite::types::Value> = row.iter().map(json_to_sql_value).collect();
        let params: Vec<&dyn ToSql> = owned.iter().map(|v| v as &dyn ToSql).collect();
        let _ = stmt.execute(params.as_slice());
    }
    Ok(())
}

/// Safely double-quote a SQLite identifier.
pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
