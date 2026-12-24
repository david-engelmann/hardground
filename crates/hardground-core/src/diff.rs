//! Deterministic structural diffing for VTB v1 bundles and frozen `EvalCone` manifests.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::eval_cone::EvalCone;
use crate::schema::{SPLIT_NAMES, SplitName, VtbBundle, VtbTask};

/// Schema identifier for VTB bundle diff reports.
pub const BUNDLE_DIFF_SCHEMA: &str = "hardground.bundle_diff.v1";

/// Schema identifier for frozen evaluation cone diff reports.
pub const CONE_DIFF_SCHEMA: &str = "hardground.eval_cone_diff.v1";

/// One task that changed split assignment between two bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitMove {
    /// Task identifier.
    pub task_id: String,
    /// Split assignment in the left (baseline) bundle.
    pub from_split: SplitName,
    /// Split assignment in the right (candidate) bundle.
    pub to_split: SplitName,
}

/// Deterministic comparison between two `VtbBundle` manifests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundleDiffReport {
    /// Schema identifier (`hardground.bundle_diff.v1`).
    pub schema_version: String,
    /// Left (baseline) bundle identifier.
    pub left_bundle_id: String,
    /// Right (candidate) bundle identifier.
    pub right_bundle_id: String,
    /// Left manifest SHA-256 digest.
    pub left_manifest_sha256: String,
    /// Right manifest SHA-256 digest.
    pub right_manifest_sha256: String,
    /// True iff tasks, splits, provenance, digests, and leakage metrics match.
    pub identical: bool,
    /// Task count difference (`right - left`).
    pub total_tasks_delta: isize,
    /// Human golden ratio difference (`right - left`).
    pub human_golden_ratio_delta: f64,
    /// Observed max cross-split Jaccard difference (`right - left`).
    pub observed_max_jaccard_delta: f64,
    /// Per-split task count deltas (`right - left`).
    pub split_count_deltas: BTreeMap<String, isize>,
    /// Task IDs present only in the right bundle (sorted).
    pub added_task_ids: Vec<String>,
    /// Task IDs present only in the left bundle (sorted).
    pub removed_task_ids: Vec<String>,
    /// Task IDs present in both bundles with different `content_sha256` (sorted).
    pub modified_task_ids: Vec<String>,
    /// Task IDs that moved across splits (sorted by `task_id`).
    pub split_moves: Vec<SplitMove>,
    /// True iff the manifest SHA-256 changed.
    pub manifest_digest_changed: bool,
    /// True iff the tasks Merkle BLAKE3 root changed.
    pub merkle_root_changed: bool,
    /// True iff signing state or key_id changed.
    pub signature_changed: bool,
    /// Concise human-readable list of detected drift reasons.
    pub drift_reasons: Vec<String>,
}

/// One changed field or map entry in an `EvalConeDiffReport`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldChange {
    /// Dotted field path (e.g. `eval_config.worlds` or `manifest_sha256`).
    pub field: String,
    /// Value in the left cone (`None` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<Value>,
    /// Value in the right cone (`None` when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right: Option<Value>,
}

/// Deterministic comparison between two frozen `EvalCone` manifests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalConeDiffReport {
    /// Schema identifier (`hardground.eval_cone_diff.v1`).
    pub schema_version: String,
    /// Left cone `eval_cone_blake3`.
    pub left_eval_cone_blake3: String,
    /// Right cone `eval_cone_blake3`.
    pub right_eval_cone_blake3: String,
    /// True iff both cones share identical `eval_cone_blake3` and fields.
    pub identical: bool,
    /// Sorted list of all differing fields and nested config keys.
    pub changes: Vec<FieldChange>,
    /// Concise human-readable drift summary lines.
    pub drift_reasons: Vec<String>,
}

/// Compute a deterministic structural diff between two `VtbBundle` manifests.
pub fn diff_bundles(left: &VtbBundle, right: &VtbBundle) -> BundleDiffReport {
    let left_map: BTreeMap<&str, &VtbTask> =
        left.tasks.iter().map(|t| (t.id.as_str(), t)).collect();
    let right_map: BTreeMap<&str, &VtbTask> =
        right.tasks.iter().map(|t| (t.id.as_str(), t)).collect();

    let mut added_task_ids = Vec::new();
    let mut removed_task_ids = Vec::new();
    let mut modified_task_ids = Vec::new();
    let mut split_moves = Vec::new();

    for (&id, &lt) in &left_map {
        match right_map.get(id) {
            None => removed_task_ids.push(id.to_string()),
            Some(&rt) => {
                if lt.digests.content_sha256 != rt.digests.content_sha256 {
                    modified_task_ids.push(id.to_string());
                }
                if lt.split != rt.split {
                    split_moves.push(SplitMove {
                        task_id: id.to_string(),
                        from_split: lt.split,
                        to_split: rt.split,
                    });
                }
            }
        }
    }
    for &id in right_map.keys() {
        if !left_map.contains_key(id) {
            added_task_ids.push(id.to_string());
        }
    }

    let mut split_count_deltas = BTreeMap::new();
    for name in SPLIT_NAMES {
        let lc = left
            .provenance_summary
            .counts_by_split
            .get(name)
            .copied()
            .unwrap_or(0) as isize;
        let rc = right
            .provenance_summary
            .counts_by_split
            .get(name)
            .copied()
            .unwrap_or(0) as isize;
        split_count_deltas.insert(name.to_string(), rc - lc);
    }

    let total_tasks_delta = (right.provenance_summary.total_tasks as isize)
        - (left.provenance_summary.total_tasks as isize);
    let human_golden_ratio_delta =
        right.provenance_summary.human_golden_ratio - left.provenance_summary.human_golden_ratio;
    let observed_max_jaccard_delta =
        right.leakage_report.observed_max_jaccard - left.leakage_report.observed_max_jaccard;

    let manifest_digest_changed = left.integrity.manifest_sha256 != right.integrity.manifest_sha256;
    let merkle_root_changed =
        left.integrity.tasks_merkle_blake3 != right.integrity.tasks_merkle_blake3;
    let left_sig = left
        .signature
        .as_ref()
        .map(|s| (&s.key_id, &s.signature_hex));
    let right_sig = right
        .signature
        .as_ref()
        .map(|s| (&s.key_id, &s.signature_hex));
    let signature_changed = left_sig != right_sig;

    let mut drift_reasons = Vec::new();
    if !added_task_ids.is_empty() {
        drift_reasons.push(format!("{} task(s) added", added_task_ids.len()));
    }
    if !removed_task_ids.is_empty() {
        drift_reasons.push(format!("{} task(s) removed", removed_task_ids.len()));
    }
    if !modified_task_ids.is_empty() {
        drift_reasons.push(format!("{} task(s) modified", modified_task_ids.len()));
    }
    if !split_moves.is_empty() {
        drift_reasons.push(format!("{} task(s) moved across splits", split_moves.len()));
    }
    if human_golden_ratio_delta.abs() > 1e-12 {
        drift_reasons.push(format!(
            "human_golden_ratio shifted by {human_golden_ratio_delta:+.4}"
        ));
    }
    if observed_max_jaccard_delta.abs() > 1e-12 {
        drift_reasons.push(format!(
            "observed_max_jaccard shifted by {observed_max_jaccard_delta:+.4}"
        ));
    }
    if merkle_root_changed {
        drift_reasons.push("tasks_merkle_blake3 changed".to_string());
    }
    if manifest_digest_changed {
        drift_reasons.push("manifest_sha256 changed".to_string());
    }
    if signature_changed {
        drift_reasons.push("bundle signature changed".to_string());
    }

    let identical = drift_reasons.is_empty();

    BundleDiffReport {
        schema_version: BUNDLE_DIFF_SCHEMA.to_string(),
        left_bundle_id: left.bundle_id.clone(),
        right_bundle_id: right.bundle_id.clone(),
        left_manifest_sha256: left.integrity.manifest_sha256.clone(),
        right_manifest_sha256: right.integrity.manifest_sha256.clone(),
        identical,
        total_tasks_delta,
        human_golden_ratio_delta,
        observed_max_jaccard_delta,
        split_count_deltas,
        added_task_ids,
        removed_task_ids,
        modified_task_ids,
        split_moves,
        manifest_digest_changed,
        merkle_root_changed,
        signature_changed,
        drift_reasons,
    }
}

fn diff_value_maps(
    prefix: &str,
    left: &BTreeMap<String, Value>,
    right: &BTreeMap<String, Value>,
    changes: &mut Vec<FieldChange>,
) {
    let keys: BTreeSet<&str> = left
        .keys()
        .chain(right.keys())
        .map(String::as_str)
        .collect();
    for key in keys {
        let lv = left.get(key);
        let rv = right.get(key);
        if lv != rv {
            changes.push(FieldChange {
                field: format!("{prefix}.{key}"),
                left: lv.cloned(),
                right: rv.cloned(),
            });
        }
    }
}

fn diff_string_maps(
    prefix: &str,
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
    changes: &mut Vec<FieldChange>,
) {
    let keys: BTreeSet<&str> = left
        .keys()
        .chain(right.keys())
        .map(String::as_str)
        .collect();
    for key in keys {
        let lv = left.get(key);
        let rv = right.get(key);
        if lv != rv {
            changes.push(FieldChange {
                field: format!("{prefix}.{key}"),
                left: lv.map(|s| Value::String(s.clone())),
                right: rv.map(|s| Value::String(s.clone())),
            });
        }
    }
}

/// Compute a deterministic field-level diff between two frozen `EvalCone` manifests.
pub fn diff_eval_cones(left: &EvalCone, right: &EvalCone) -> EvalConeDiffReport {
    let mut changes = Vec::new();
    let mut drift_reasons = Vec::new();

    if left.task != right.task {
        changes.push(FieldChange {
            field: "task".to_string(),
            left: Some(Value::String(left.task.clone())),
            right: Some(Value::String(right.task.clone())),
        });
        drift_reasons.push("task changed".to_string());
    }
    if left.manifest_sha256 != right.manifest_sha256 {
        changes.push(FieldChange {
            field: "manifest_sha256".to_string(),
            left: Some(Value::String(left.manifest_sha256.clone())),
            right: Some(Value::String(right.manifest_sha256.clone())),
        });
        drift_reasons.push("manifest_sha256 changed".to_string());
    }
    if left.test_rows_blake3 != right.test_rows_blake3 {
        changes.push(FieldChange {
            field: "test_rows_blake3".to_string(),
            left: Some(Value::String(left.test_rows_blake3.clone())),
            right: Some(Value::String(right.test_rows_blake3.clone())),
        });
        drift_reasons.push("test_rows_blake3 changed".to_string());
    }

    let before_settings = changes.len();
    diff_value_maps(
        "task_settings",
        &left.task_settings,
        &right.task_settings,
        &mut changes,
    );
    if changes.len() > before_settings {
        drift_reasons.push("task_settings changed".to_string());
    }

    let before_graders = changes.len();
    diff_string_maps(
        "grader_sources",
        &left.grader_sources,
        &right.grader_sources,
        &mut changes,
    );
    if changes.len() > before_graders {
        drift_reasons.push("grader_sources changed".to_string());
    }

    let before_eval_cfg = changes.len();
    diff_value_maps(
        "eval_config",
        &left.eval_config,
        &right.eval_config,
        &mut changes,
    );
    if changes.len() > before_eval_cfg {
        drift_reasons.push("eval_config changed".to_string());
    }

    if left.eval_cone_blake3 != right.eval_cone_blake3 && drift_reasons.is_empty() {
        changes.push(FieldChange {
            field: "eval_cone_blake3".to_string(),
            left: Some(Value::String(left.eval_cone_blake3.clone())),
            right: Some(Value::String(right.eval_cone_blake3.clone())),
        });
        drift_reasons.push("eval_cone_blake3 changed".to_string());
    }

    let identical = changes.is_empty() && left.eval_cone_blake3 == right.eval_cone_blake3;

    EvalConeDiffReport {
        schema_version: CONE_DIFF_SCHEMA.to_string(),
        left_eval_cone_blake3: left.eval_cone_blake3.clone(),
        right_eval_cone_blake3: right.eval_cone_blake3.clone(),
        identical,
        changes,
        drift_reasons,
    }
}
