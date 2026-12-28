//! Preset dataset importers converting public JSONL, CSV, and Parquet datasets into `TaskInput` records.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use arrow_array::{
    Array, BooleanArray, Float32Array, Float64Array, Int8Array, Int16Array, Int32Array, Int64Array,
    LargeStringArray, ListArray, StringArray, StringViewArray, UInt8Array, UInt16Array,
    UInt32Array, UInt64Array,
};
use arrow_schema::DataType;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value, json};

use crate::error::HardgroundError;
use crate::schema::{GraderSpec, TaskDomain, TaskInput, TaskOrigin, TaskProvenance};

/// Supported built-in public dataset import presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportPreset {
    /// `gretelai/synthetic_text_to_sql` schema (`sql_prompt`, `sql_context`, `sql`).
    Text2Sql,
    /// `openai/gsm8k` schema (`question`, `answer`).
    Gsm8k,
    /// `mbpp` schema (`task_id`, `text`/`prompt`, `code`, `test_list`).
    Mbpp,
    /// `humaneval` schema (`task_id`, `prompt`, `canonical_solution`, `test`).
    HumanEval,
    /// `spider` schema (`question`, `query`, `db_id`, optional `sql_context`).
    Spider,
    /// `TPL-1` schema (`id`, `prompt`/`question`, `reference_program`/`answer`, optional `test_cases`).
    Tpl1,
}

impl ImportPreset {
    /// Parse a preset name from CLI or API input.
    pub fn parse(s: &str) -> Result<Self, HardgroundError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text2sql" | "text-2-sql" | "gretelai" => Ok(Self::Text2Sql),
            "gsm8k" => Ok(Self::Gsm8k),
            "mbpp" => Ok(Self::Mbpp),
            "humaneval" | "human_eval" | "human-eval" => Ok(Self::HumanEval),
            "spider" => Ok(Self::Spider),
            "tpl1" | "tpl-1" | "tpl_1" => Ok(Self::Tpl1),
            other => Err(HardgroundError::InvalidInput(format!(
                "unsupported import preset '{other}', expected one of: text2sql, gsm8k, mbpp, humaneval, spider, tpl1"
            ))),
        }
    }

    /// Canonical lowercase preset identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text2Sql => "text2sql",
            Self::Gsm8k => "gsm8k",
            Self::Mbpp => "mbpp",
            Self::HumanEval => "humaneval",
            Self::Spider => "spider",
            Self::Tpl1 => "tpl1",
        }
    }
}

fn require_str<'a>(
    obj: &'a Map<String, Value>,
    keys: &[&str],
    preset: ImportPreset,
    row_idx: usize,
) -> Result<&'a str, HardgroundError> {
    for k in keys {
        if let Some(s) = obj.get(*k).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return Ok(s);
        }
    }
    Err(HardgroundError::InvalidInput(format!(
        "{} import line {} missing required field (one of: {})",
        preset.as_str(),
        row_idx + 1,
        keys.join(", ")
    )))
}

fn optional_id(obj: &Map<String, Value>, prefix: &str, row_idx: usize) -> String {
    for k in ["id", "task_id"] {
        if let Some(v) = obj.get(k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => return format!("{prefix}:{s}"),
                Value::Number(n) => return format!("{prefix}:{n}"),
                _ => {}
            }
        }
    }
    format!("{prefix}:{row_idx}")
}

fn escape_regex_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn require_tpl1_reference(
    obj: &Map<String, Value>,
    preset: ImportPreset,
    row_idx: usize,
) -> Result<(String, bool), HardgroundError> {
    for k in ["reference_program", "answer", "reference"] {
        if let Some(v) = obj.get(k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => {
                    let is_program = k == "reference_program";
                    let val = if is_program {
                        s.to_string()
                    } else {
                        s.trim().to_string()
                    };
                    return Ok((val, is_program));
                }
                Value::Number(n) => return Ok((n.to_string(), false)),
                Value::Bool(b) => return Ok((b.to_string(), false)),
                _ => {}
            }
        }
    }
    Err(HardgroundError::InvalidInput(format!(
        "{} import line {} missing required field (one of: reference_program, answer, reference)",
        preset.as_str(),
        row_idx + 1,
    )))
}

fn optional_tpl1_test_cases(obj: &Map<String, Value>) -> Option<Value> {
    match obj.get("test_cases") {
        Some(Value::Null) | None => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(serde_json::from_str::<Value>(trimmed).unwrap_or_else(|_| json!([trimmed])))
            }
        }
        Some(other) => Some(other.clone()),
    }
}

fn task_from_preset_map(
    preset: ImportPreset,
    obj: &Map<String, Value>,
    row_idx: usize,
    source_uri: &str,
    license: &str,
    origin: TaskOrigin,
    human_verified: bool,
) -> Result<TaskInput, HardgroundError> {
    let provenance = TaskProvenance {
        origin,
        human_verified,
        source_uri: source_uri.to_string(),
        license: license.to_string(),
        regime: None,
        solve_rate_estimate: None,
    };

    let task = match preset {
        ImportPreset::Text2Sql => {
            let prompt = require_str(obj, &["sql_prompt", "prompt", "question"], preset, row_idx)?;
            let sql_ctx = require_str(obj, &["sql_context", "schema"], preset, row_idx)?;
            let ref_sql =
                require_str(obj, &["sql", "reference_sql", "reference"], preset, row_idx)?
                    .trim()
                    .trim_end_matches(';');
            TaskInput {
                id: Some(optional_id(obj, "text2sql", row_idx)),
                domain: TaskDomain::Sql,
                prompt: format!(
                    "SQLite schema and seed statements:\n```sql\n{sql_ctx}\n```\n\nRequest: {prompt}"
                ),
                input_context: Some(json!({
                    "sql_context": sql_ctx,
                    "reference_sql": ref_sql,
                })),
                reference: ref_sql.to_string(),
                grader: GraderSpec::new("sql", "sqlite_readonly", 2000),
                provenance,
            }
        }
        ImportPreset::Gsm8k => {
            let question = require_str(obj, &["question", "prompt"], preset, row_idx)?;
            let answer = require_str(obj, &["answer", "reference"], preset, row_idx)?;
            let final_num = answer
                .rsplit("####")
                .next()
                .map(str::trim)
                .unwrap_or(answer.trim());
            TaskInput {
                id: Some(optional_id(obj, "gsm8k", row_idx)),
                domain: TaskDomain::Math,
                prompt: question.trim().to_string(),
                input_context: Some(json!({ "full_answer": answer })),
                reference: final_num.to_string(),
                grader: GraderSpec::new("json_regex", format!("^{final_num}$"), 1000),
                provenance,
            }
        }
        ImportPreset::Mbpp => {
            let prompt = require_str(obj, &["text", "prompt", "question"], preset, row_idx)?;
            let code = require_str(
                obj,
                &["code", "reference", "canonical_solution"],
                preset,
                row_idx,
            )?;
            let tests = match obj.get("test_list") {
                Some(Value::String(s)) => {
                    serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!([s]))
                }
                Some(other) => other.clone(),
                None => json!([]),
            };
            TaskInput {
                id: Some(optional_id(obj, "mbpp", row_idx)),
                domain: TaskDomain::Python,
                prompt: prompt.trim().to_string(),
                input_context: Some(json!({ "test_list": tests })),
                reference: code.to_string(),
                grader: GraderSpec::new("python_pytest", serde_json::to_string(&tests)?, 3000),
                provenance,
            }
        }
        ImportPreset::HumanEval => {
            let prompt = require_str(obj, &["prompt", "question"], preset, row_idx)?;
            let solution = require_str(
                obj,
                &["canonical_solution", "code", "reference"],
                preset,
                row_idx,
            )?;
            let test_code = obj.get("test").and_then(Value::as_str).unwrap_or("");
            let entry_point = obj.get("entry_point").and_then(Value::as_str).unwrap_or("");
            TaskInput {
                id: Some(optional_id(obj, "humaneval", row_idx)),
                domain: TaskDomain::Python,
                prompt: prompt.to_string(),
                input_context: Some(json!({
                    "test": test_code,
                    "entry_point": entry_point,
                })),
                reference: solution.to_string(),
                grader: GraderSpec::new("python_pytest", test_code, 3000),
                provenance,
            }
        }
        ImportPreset::Spider => {
            let question = require_str(obj, &["question", "prompt"], preset, row_idx)?;
            let query = require_str(obj, &["query", "sql", "reference"], preset, row_idx)?
                .trim()
                .trim_end_matches(';');
            let db_id = obj
                .get("db_id")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let mut ctx = json!({
                "db_id": db_id,
                "reference_sql": query,
            });
            if let Some(sql_ctx) = obj.get("sql_context").and_then(Value::as_str) {
                ctx["sql_context"] = Value::String(sql_ctx.to_string());
            }
            TaskInput {
                id: Some(optional_id(obj, "spider", row_idx)),
                domain: TaskDomain::Sql,
                prompt: question.trim().to_string(),
                input_context: Some(ctx),
                reference: query.to_string(),
                grader: GraderSpec::new("sql", format!("spider:{db_id}"), 2000),
                provenance,
            }
        }
        ImportPreset::Tpl1 => {
            let prompt = require_str(obj, &["prompt", "question"], preset, row_idx)?;
            let (reference, is_program) = require_tpl1_reference(obj, preset, row_idx)?;
            let test_cases = optional_tpl1_test_cases(obj);
            let mut ctx = Map::new();
            if is_program {
                ctx.insert(
                    "reference_program".to_string(),
                    Value::String(reference.clone()),
                );
                if let Some(ans) = obj.get("answer").filter(|v| !v.is_null()) {
                    ctx.insert("answer".to_string(), ans.clone());
                }
            } else {
                ctx.insert("answer".to_string(), Value::String(reference.clone()));
            }
            if let Some(ref tc) = test_cases {
                ctx.insert("test_cases".to_string(), tc.clone());
            }
            let (domain, grader) = if is_program {
                let spec = match &test_cases {
                    Some(tc) => serde_json::to_string(tc)?,
                    None => "tpl1_program".to_string(),
                };
                (
                    TaskDomain::Python,
                    GraderSpec::new("python_pytest", spec, 3000),
                )
            } else {
                (
                    TaskDomain::General,
                    GraderSpec::new(
                        "json_regex",
                        format!("^{}$", escape_regex_literal(reference.trim())),
                        1000,
                    ),
                )
            };
            TaskInput {
                id: Some(optional_id(obj, "tpl1", row_idx)),
                domain,
                prompt: prompt.trim().to_string(),
                input_context: Some(Value::Object(ctx)),
                reference,
                grader,
                provenance,
            }
        }
    };
    Ok(task)
}

/// Parse a JSONL string matching `preset` into normalized `TaskInput` items.
pub fn import_preset_jsonl(
    preset: ImportPreset,
    raw_jsonl: &str,
    source_uri: &str,
    license: &str,
    human_verified: bool,
) -> Result<Vec<TaskInput>, HardgroundError> {
    let origin = if human_verified {
        TaskOrigin::HumanGolden
    } else {
        TaskOrigin::Hybrid
    };
    let mut out = Vec::new();
    for (line_no, line) in raw_jsonl.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            HardgroundError::InvalidInput(format!(
                "invalid JSON on line {} for preset '{}': {e}",
                line_no + 1,
                preset.as_str()
            ))
        })?;
        let obj = val.as_object().ok_or_else(|| {
            HardgroundError::InvalidInput(format!(
                "expected JSON object on line {} for preset '{}'",
                line_no + 1,
                preset.as_str()
            ))
        })?;
        out.push(task_from_preset_map(
            preset,
            obj,
            line_no,
            source_uri,
            license,
            origin,
            human_verified,
        )?);
    }
    Ok(out)
}

/// Pure-Rust RFC 4180 CSV parser returning header-keyed JSON object rows.
pub fn parse_csv_records(raw_csv: &str) -> Result<Vec<Map<String, Value>>, HardgroundError> {
    let input = raw_csv.strip_prefix('\u{feff}').unwrap_or(raw_csv);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty()) {
                        rows.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                other => field.push(other),
            }
        }
    }
    if in_quotes {
        return Err(HardgroundError::InvalidInput(
            "unterminated quoted field in CSV input".to_string(),
        ));
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if !(row.len() == 1 && row[0].is_empty()) {
            rows.push(row);
        }
    }
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let headers: Vec<String> = rows
        .remove(0)
        .into_iter()
        .map(|h| h.trim().to_string())
        .collect();
    if headers.iter().all(String::is_empty) {
        return Err(HardgroundError::InvalidInput(
            "CSV header row is empty".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(rows.len());
    for (idx, r) in rows.into_iter().enumerate() {
        if r.len() != headers.len() {
            return Err(HardgroundError::InvalidInput(format!(
                "CSV row {} has {} column(s), expected {}",
                idx + 2,
                r.len(),
                headers.len()
            )));
        }
        let mut map = Map::with_capacity(headers.len());
        for (h, v) in headers.iter().zip(r) {
            map.insert(h.clone(), Value::String(v));
        }
        out.push(map);
    }
    Ok(out)
}

/// Parse an RFC 4180 CSV string matching `preset` into normalized `TaskInput` items.
pub fn import_preset_csv(
    preset: ImportPreset,
    raw_csv: &str,
    source_uri: &str,
    license: &str,
    human_verified: bool,
) -> Result<Vec<TaskInput>, HardgroundError> {
    let origin = if human_verified {
        TaskOrigin::HumanGolden
    } else {
        TaskOrigin::Hybrid
    };
    let records = parse_csv_records(raw_csv)?;
    let mut out = Vec::with_capacity(records.len());
    for (idx, obj) in records.iter().enumerate() {
        out.push(task_from_preset_map(
            preset,
            obj,
            idx,
            source_uri,
            license,
            origin,
            human_verified,
        )?);
    }
    Ok(out)
}

fn array_value_at(col: &Arc<dyn Array>, row: usize) -> Result<Value, HardgroundError> {
    if col.is_null(row) {
        return Ok(Value::Null);
    }
    match col.data_type() {
        DataType::Utf8 => {
            let arr = col.as_any().downcast_ref::<StringArray>().ok_or_else(|| {
                HardgroundError::Parquet("failed to downcast Utf8 column".to_string())
            })?;
            Ok(Value::String(arr.value(row).to_string()))
        }
        DataType::LargeUtf8 => {
            let arr = col
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| {
                    HardgroundError::Parquet("failed to downcast LargeUtf8 column".to_string())
                })?;
            Ok(Value::String(arr.value(row).to_string()))
        }
        DataType::Utf8View => {
            let arr = col
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| {
                    HardgroundError::Parquet("failed to downcast Utf8View column".to_string())
                })?;
            Ok(Value::String(arr.value(row).to_string()))
        }
        DataType::Boolean => {
            let arr = col.as_any().downcast_ref::<BooleanArray>().ok_or_else(|| {
                HardgroundError::Parquet("failed to downcast Boolean column".to_string())
            })?;
            Ok(Value::Bool(arr.value(row)))
        }
        DataType::Int8 => {
            let a = col.as_any().downcast_ref::<Int8Array>().expect("Int8");
            Ok(Value::from(a.value(row)))
        }
        DataType::Int16 => {
            let a = col.as_any().downcast_ref::<Int16Array>().expect("Int16");
            Ok(Value::from(a.value(row)))
        }
        DataType::Int32 => {
            let a = col.as_any().downcast_ref::<Int32Array>().expect("Int32");
            Ok(Value::from(a.value(row)))
        }
        DataType::Int64 => {
            let a = col.as_any().downcast_ref::<Int64Array>().expect("Int64");
            Ok(Value::from(a.value(row)))
        }
        DataType::UInt8 => {
            let a = col.as_any().downcast_ref::<UInt8Array>().expect("UInt8");
            Ok(Value::from(a.value(row)))
        }
        DataType::UInt16 => {
            let a = col.as_any().downcast_ref::<UInt16Array>().expect("UInt16");
            Ok(Value::from(a.value(row)))
        }
        DataType::UInt32 => {
            let a = col.as_any().downcast_ref::<UInt32Array>().expect("UInt32");
            Ok(Value::from(a.value(row)))
        }
        DataType::UInt64 => {
            let a = col.as_any().downcast_ref::<UInt64Array>().expect("UInt64");
            Ok(Value::from(a.value(row)))
        }
        DataType::Float32 => {
            let a = col
                .as_any()
                .downcast_ref::<Float32Array>()
                .expect("Float32");
            let v = f64::from(a.value(row));
            Ok(Number::from_f64(v)
                .map(Value::Number)
                .unwrap_or(Value::Null))
        }
        DataType::Float64 => {
            let a = col
                .as_any()
                .downcast_ref::<Float64Array>()
                .expect("Float64");
            Ok(Number::from_f64(a.value(row))
                .map(Value::Number)
                .unwrap_or(Value::Null))
        }
        DataType::List(_) => {
            let list = col.as_any().downcast_ref::<ListArray>().ok_or_else(|| {
                HardgroundError::Parquet("failed to downcast List column".to_string())
            })?;
            let child = list.value(row);
            let mut items = Vec::with_capacity(child.len());
            for i in 0..child.len() {
                items.push(array_value_at(&child, i)?);
            }
            Ok(Value::Array(items))
        }
        other => Err(HardgroundError::Parquet(format!(
            "unsupported Parquet column data type: {other:?}"
        ))),
    }
}

/// Read rows from a Parquet file into header-keyed JSON object maps.
pub fn read_parquet_records(path: &Path) -> Result<Vec<Map<String, Value>>, HardgroundError> {
    if !path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "Parquet file not found: {}",
            path.display()
        )));
    }
    let file = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file)
        .map_err(|e| HardgroundError::Parquet(e.to_string()))?;
    let schema = builder.schema().clone();
    let reader = builder
        .build()
        .map_err(|e| HardgroundError::Parquet(e.to_string()))?;

    let mut rows = Vec::new();
    for batch_res in reader {
        let batch = batch_res.map_err(|e| HardgroundError::Parquet(e.to_string()))?;
        let n_rows = batch.num_rows();
        let n_cols = batch.num_columns();
        for r in 0..n_rows {
            let mut map = Map::with_capacity(n_cols);
            for c in 0..n_cols {
                let name = schema.field(c).name().clone();
                let val = array_value_at(batch.column(c), r)?;
                map.insert(name, val);
            }
            rows.push(map);
        }
    }
    Ok(rows)
}

/// Read a Parquet file matching `preset` into normalized `TaskInput` items.
pub fn import_preset_parquet(
    preset: ImportPreset,
    path: &Path,
    source_uri: &str,
    license: &str,
    human_verified: bool,
) -> Result<Vec<TaskInput>, HardgroundError> {
    let origin = if human_verified {
        TaskOrigin::HumanGolden
    } else {
        TaskOrigin::Hybrid
    };
    let records = read_parquet_records(path)?;
    let mut out = Vec::with_capacity(records.len());
    for (idx, obj) in records.iter().enumerate() {
        out.push(task_from_preset_map(
            preset,
            obj,
            idx,
            source_uri,
            license,
            origin,
            human_verified,
        )?);
    }
    Ok(out)
}

/// Read `TaskInput` rows directly from a Parquet file (decoding JSON-stringified object columns if present).
pub fn read_tasks_parquet(path: &Path) -> Result<Vec<TaskInput>, HardgroundError> {
    let records = read_parquet_records(path)?;
    let mut out = Vec::with_capacity(records.len());
    for (idx, mut map) in records.into_iter().enumerate() {
        for json_col in ["input_context", "grader", "provenance"] {
            if let Some(Value::String(s)) = map.get(json_col).cloned() {
                if s.trim().is_empty() {
                    if json_col == "input_context" {
                        map.insert(json_col.to_string(), Value::Null);
                    }
                } else {
                    let parsed: Value = serde_json::from_str(&s).map_err(|e| {
                        HardgroundError::InvalidInput(format!(
                            "invalid JSON in Parquet column '{json_col}' at row {}: {e}",
                            idx + 1
                        ))
                    })?;
                    map.insert(json_col.to_string(), parsed);
                }
            }
        }
        let task: TaskInput = serde_json::from_value(Value::Object(map)).map_err(|e| {
            HardgroundError::InvalidInput(format!(
                "invalid TaskInput in Parquet row {}: {e}",
                idx + 1
            ))
        })?;
        out.push(task);
    }
    Ok(out)
}
