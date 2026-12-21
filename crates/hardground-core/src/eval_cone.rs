//! Frozen evaluation cone digest pinning (`hardground.eval_cone.v1`).
//!
//! Conceptually mirrors Durer's `durer/tasks/eval_cone.py`: captures one canonical
//! BLAKE3 digest over everything that determines an evaluation score except the model
//! weights (task name, settings, grader source/spec digests, manifest SHA-256, test rows
//! BLAKE3, and evaluation config). Reusing an output directory with a mismatched cone
//! fails closed.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::blake3_hex;
use crate::error::HardgroundError;
use crate::schema::{SplitName, VtbBundle};

/// Schema identifier for frozen evaluation cones.
pub const EVAL_CONE_SCHEMA: &str = "hardground.eval_cone.v1";

/// Default filename written when pinning an evaluation cone to disk.
pub const EVAL_CONE_FILENAME: &str = "eval_cone.json";

/// Frozen evaluation cone document pinned alongside exported evaluation artifacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalCone {
    /// Schema identifier (`hardground.eval_cone.v1`).
    pub schema: String,
    /// Task suite identifier.
    pub task: String,
    /// Deterministic scalar task and split settings.
    pub task_settings: BTreeMap<String, Value>,
    /// BLAKE3/SHA-256 digests of grader specifications and optional source artifacts.
    pub grader_sources: BTreeMap<String, String>,
    /// Canonical SHA-256 hex digest of the associated split manifest.
    pub manifest_sha256: String,
    /// BLAKE3 hex digest over canonical test-split row payloads.
    pub test_rows_blake3: String,
    /// Evaluation parameters (such as `worlds`, `drop_vacuous`, `sealed_exam`).
    pub eval_config: BTreeMap<String, Value>,
    /// BLAKE3 hex digest over all fields above (canonical sorted JSON).
    #[serde(alias = "blake3")]
    pub eval_cone_blake3: String,
}

#[derive(Serialize)]
struct EvalConeHashPayload<'a> {
    eval_config: &'a BTreeMap<String, Value>,
    grader_sources: &'a BTreeMap<String, String>,
    manifest_sha256: &'a str,
    schema: &'a str,
    task: &'a str,
    task_settings: &'a BTreeMap<String, Value>,
    test_rows_blake3: &'a str,
}

#[derive(Serialize)]
struct CanonicalConeTestRow<'a> {
    digests_blake3: &'a str,
    domain: &'a str,
    grader_kind: &'a str,
    grader_sha256: &'a str,
    id: &'a str,
    input_context: Option<Value>,
    prompt: &'a str,
    reference: &'a str,
}

/// Recursively canonicalize JSON object key order so hashing is deterministic.
fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_value(v));
            }
            let out: serde_json::Map<String, Value> = sorted.into_iter().collect();
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn canonical_eval_cone_bytes(cone: &EvalCone) -> Result<Vec<u8>, HardgroundError> {
    let canonical_settings: BTreeMap<String, Value> = cone
        .task_settings
        .iter()
        .map(|(k, v)| (k.clone(), canonicalize_value(v)))
        .collect();
    let canonical_eval_cfg: BTreeMap<String, Value> = cone
        .eval_config
        .iter()
        .map(|(k, v)| (k.clone(), canonicalize_value(v)))
        .collect();
    let payload = EvalConeHashPayload {
        eval_config: &canonical_eval_cfg,
        grader_sources: &cone.grader_sources,
        manifest_sha256: &cone.manifest_sha256,
        schema: &cone.schema,
        task: &cone.task,
        task_settings: &canonical_settings,
        test_rows_blake3: &cone.test_rows_blake3,
    };
    Ok(serde_json::to_vec(&payload)?)
}

/// Compute a deterministic BLAKE3 digest over the `test` split tasks of `bundle`.
pub fn compute_test_rows_blake3(bundle: &VtbBundle) -> Result<String, HardgroundError> {
    let mut rows: Vec<CanonicalConeTestRow<'_>> = bundle
        .tasks
        .iter()
        .filter(|t| t.split == SplitName::Test)
        .map(|t| CanonicalConeTestRow {
            digests_blake3: &t.digests.content_blake3,
            domain: t.domain.as_str(),
            grader_kind: &t.grader.kind,
            grader_sha256: &t.grader.sha256,
            id: &t.id,
            input_context: t.input_context.as_ref().map(canonicalize_value),
            prompt: &t.prompt,
            reference: &t.reference,
        })
        .collect();
    rows.sort_by(|a, b| a.id.cmp(b.id));
    let bytes = serde_json::to_vec(&rows)?;
    Ok(blake3_hex(&bytes))
}

/// Build a canonical `EvalCone` document and compute its `eval_cone_blake3` digest.
pub fn build_eval_cone(
    bundle: &VtbBundle,
    manifest_sha256: &str,
    eval_config: BTreeMap<String, Value>,
    extra_grader_sources: BTreeMap<String, String>,
) -> Result<EvalCone, HardgroundError> {
    let mut task_settings: BTreeMap<String, Value> = BTreeMap::new();
    task_settings.insert("seed".to_string(), Value::from(bundle.split_config.seed));
    task_settings.insert(
        "dev_size".to_string(),
        Value::from(bundle.split_config.dev_size),
    );
    task_settings.insert(
        "anchor_size".to_string(),
        Value::from(bundle.split_config.anchor_size),
    );
    task_settings.insert(
        "exclude_tail".to_string(),
        Value::from(bundle.split_config.exclude_tail),
    );
    task_settings.insert(
        "max_cross_split_jaccard".to_string(),
        Value::from(bundle.split_config.max_cross_split_jaccard),
    );
    task_settings.insert(
        "min_human_golden_floor".to_string(),
        Value::from(bundle.split_config.min_human_golden_floor),
    );

    let mut grader_buckets: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for task in &bundle.tasks {
        grader_buckets
            .entry(task.grader.kind.clone())
            .or_default()
            .push(task.grader.sha256.clone());
    }
    let mut grader_sources: BTreeMap<String, String> = BTreeMap::new();
    for (kind, mut digests) in grader_buckets {
        digests.sort();
        digests.dedup();
        let joined = digests.join(",");
        grader_sources.insert(format!("grader_spec:{kind}"), blake3_hex(joined.as_bytes()));
    }
    if let Some(ref sref) = bundle.grader_soundness_ref {
        grader_sources.insert(
            format!("grader_soundness_ref:{}", sref.grader_kind),
            sref.report_blake3.clone(),
        );
    }
    for (k, v) in extra_grader_sources {
        grader_sources.insert(k, v);
    }

    let test_rows_blake3 = compute_test_rows_blake3(bundle)?;

    let mut cone = EvalCone {
        schema: EVAL_CONE_SCHEMA.to_string(),
        task: bundle.task_suite.clone(),
        task_settings,
        grader_sources,
        manifest_sha256: manifest_sha256.to_string(),
        test_rows_blake3,
        eval_config: eval_config
            .into_iter()
            .map(|(k, v)| (k, canonicalize_value(&v)))
            .collect(),
        eval_cone_blake3: String::new(),
    };
    let bytes = canonical_eval_cone_bytes(&cone)?;
    cone.eval_cone_blake3 = blake3_hex(&bytes);
    Ok(cone)
}

/// Recompute and verify `cone.eval_cone_blake3` and schema identifier.
pub fn verify_eval_cone(cone: &EvalCone) -> Result<(), HardgroundError> {
    if cone.schema != EVAL_CONE_SCHEMA {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported eval cone schema '{}', expected '{EVAL_CONE_SCHEMA}'",
            cone.schema
        )));
    }
    let bytes = canonical_eval_cone_bytes(cone)?;
    let expected = blake3_hex(&bytes);
    if cone.eval_cone_blake3 != expected {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "eval_cone_blake3 mismatch: expected {expected}, got {}",
            cone.eval_cone_blake3
        )));
    }
    Ok(())
}

/// Write `out_dir/eval_cone.json` if absent, or fail closed if an existing cone differs.
pub fn pin_eval_cone(out_dir: &Path, cone: &EvalCone) -> Result<String, HardgroundError> {
    verify_eval_cone(cone)?;
    let path = out_dir.join(EVAL_CONE_FILENAME);
    if path.is_file() {
        let raw = fs::read_to_string(&path)?;
        let pinned: EvalCone = serde_json::from_str(&raw)?;
        verify_eval_cone(&pinned)?;
        if pinned.eval_cone_blake3 != cone.eval_cone_blake3 {
            let mut changed = Vec::new();
            if pinned.task != cone.task {
                changed.push("task");
            }
            if pinned.task_settings != cone.task_settings {
                changed.push("task_settings");
            }
            if pinned.grader_sources != cone.grader_sources {
                changed.push("grader_sources");
            }
            if pinned.manifest_sha256 != cone.manifest_sha256 {
                changed.push("manifest_sha256");
            }
            if pinned.test_rows_blake3 != cone.test_rows_blake3 {
                changed.push("test_rows_blake3");
            }
            if pinned.eval_config != cone.eval_config {
                changed.push("eval_config");
            }
            return Err(HardgroundError::IntegrityMismatch(format!(
                "{} holds artifacts pinned under another eval cone (changed: {})",
                out_dir.display(),
                changed.join(", ")
            )));
        }
        return Ok(pinned.eval_cone_blake3);
    }

    fs::create_dir_all(out_dir)?;
    let mut body = serde_json::to_string_pretty(cone)?;
    body.push('\n');
    fs::write(&path, body.as_bytes())?;
    Ok(cone.eval_cone_blake3.clone())
}
