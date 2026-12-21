//! Preset dataset importers converting common public JSONL schemas into `TaskInput` records.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
            other => Err(HardgroundError::InvalidInput(format!(
                "unsupported import preset '{other}', expected one of: text2sql, gsm8k, mbpp, humaneval, spider"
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
        }
    }
}

fn require_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    keys: &[&str],
    preset: ImportPreset,
    line_no: usize,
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
        line_no + 1,
        keys.join(", ")
    )))
}

fn optional_id(obj: &serde_json::Map<String, Value>, prefix: &str, line_no: usize) -> String {
    for k in ["id", "task_id"] {
        if let Some(v) = obj.get(k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => return format!("{prefix}:{s}"),
                Value::Number(n) => return format!("{prefix}:{n}"),
                _ => {}
            }
        }
    }
    format!("{prefix}:{line_no}")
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
                let prompt =
                    require_str(obj, &["sql_prompt", "prompt", "question"], preset, line_no)?;
                let sql_ctx = require_str(obj, &["sql_context", "schema"], preset, line_no)?;
                let ref_sql =
                    require_str(obj, &["sql", "reference_sql", "reference"], preset, line_no)?
                        .trim()
                        .trim_end_matches(';');
                TaskInput {
                    id: Some(optional_id(obj, "text2sql", line_no)),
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
                let question = require_str(obj, &["question", "prompt"], preset, line_no)?;
                let answer = require_str(obj, &["answer", "reference"], preset, line_no)?;
                let final_num = answer
                    .rsplit("####")
                    .next()
                    .map(str::trim)
                    .unwrap_or(answer.trim());
                TaskInput {
                    id: Some(optional_id(obj, "gsm8k", line_no)),
                    domain: TaskDomain::Math,
                    prompt: question.trim().to_string(),
                    input_context: Some(json!({ "full_answer": answer })),
                    reference: final_num.to_string(),
                    grader: GraderSpec::new("json_regex", format!("^{final_num}$"), 1000),
                    provenance,
                }
            }
            ImportPreset::Mbpp => {
                let prompt = require_str(obj, &["text", "prompt", "question"], preset, line_no)?;
                let code = require_str(
                    obj,
                    &["code", "reference", "canonical_solution"],
                    preset,
                    line_no,
                )?;
                let tests = obj.get("test_list").cloned().unwrap_or_else(|| json!([]));
                TaskInput {
                    id: Some(optional_id(obj, "mbpp", line_no)),
                    domain: TaskDomain::Python,
                    prompt: prompt.trim().to_string(),
                    input_context: Some(json!({ "test_list": tests })),
                    reference: code.to_string(),
                    grader: GraderSpec::new("python_pytest", serde_json::to_string(&tests)?, 3000),
                    provenance,
                }
            }
            ImportPreset::HumanEval => {
                let prompt = require_str(obj, &["prompt", "question"], preset, line_no)?;
                let solution = require_str(
                    obj,
                    &["canonical_solution", "code", "reference"],
                    preset,
                    line_no,
                )?;
                let test_code = obj.get("test").and_then(Value::as_str).unwrap_or("");
                let entry_point = obj.get("entry_point").and_then(Value::as_str).unwrap_or("");
                TaskInput {
                    id: Some(optional_id(obj, "humaneval", line_no)),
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
                let question = require_str(obj, &["question", "prompt"], preset, line_no)?;
                let query = require_str(obj, &["query", "sql", "reference"], preset, line_no)?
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
                    id: Some(optional_id(obj, "spider", line_no)),
                    domain: TaskDomain::Sql,
                    prompt: question.trim().to_string(),
                    input_context: Some(ctx),
                    reference: query.to_string(),
                    grader: GraderSpec::new("sql", format!("spider:{db_id}"), 2000),
                    provenance,
                }
            }
        };
        out.push(task);
    }
    Ok(out)
}
