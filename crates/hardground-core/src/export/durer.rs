//! Standalone Durer `SplitManifest` exporter (schema-compatible, zero Durer coupling).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::digest::sha256_hex;
use crate::error::HardgroundError;
use crate::eval_cone::{
    EVAL_CONE_FILENAME, build_eval_cone, compute_test_rows_blake3, pin_eval_cone,
};
use crate::export::{ExportFormat, ExportSummary, path_to_string};
use crate::schema::{SPLIT_NAMES, SplitName, VtbBundle, VtbTask};
use crate::splits::partition_indices;

/// Filename for the single-use test-slice ledger compatible with Durer's `claim_test_slice`.
pub const TEST_SLICES_FILENAME: &str = "test_slices.json";

/// Filename for sealed final-exam metadata written when `--sealed-exam` is enabled.
pub const SEALED_EXAM_FILENAME: &str = "sealed_exam.json";

/// One single-use test-slice claim matching Durer's `test_slices.json` entry schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSliceClaim {
    /// Task suite identifier.
    pub task: String,
    /// Inclusive starting pool index of the claimed slice.
    pub start: usize,
    /// Exclusive ending pool index of the claimed slice.
    pub end: usize,
    /// Decision/run owner that claimed this slice.
    pub owner: String,
}

/// Metadata marking a Durer export directory as a sealed single-read final exam.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedExamMetadata {
    /// Whether this export split is permanently sealed as a final exam.
    pub sealed: bool,
    /// Task suite identifier.
    pub task: String,
    /// BLAKE3 hex digest of the sealed test rows.
    pub test_rows_blake3: String,
    /// Number of test rows inside the sealed split.
    pub test_count: usize,
    /// Optional single authorized owner allowed to claim/read the sealed exam.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Optional human-readable seal note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Options controlling Durer export cone pinning, slice claiming, and sealed final-exam guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurerExportOptions {
    /// Extra randomized SQLite worlds recorded in the evaluation cone (`eval_config.worlds`).
    pub worlds: usize,
    /// Mark the exported test split as a sealed single-read final exam (`sealed_exam.json`).
    pub sealed_exam: bool,
    /// Optional owner recorded on `sealed_exam.json` and/or used to claim a test slice.
    pub slice_owner: Option<String>,
    /// Optional single-use slice index to claim in `test_slices.json`.
    pub slice_index: Option<usize>,
    /// Optional single-use slice size to claim in `test_slices.json`.
    pub slice_size: Option<usize>,
    /// Optional note persisted in `sealed_exam.json`.
    pub sealed_note: Option<String>,
}

impl Default for DurerExportOptions {
    fn default() -> Self {
        Self {
            worlds: 8,
            sealed_exam: false,
            slice_owner: None,
            slice_index: None,
            slice_size: None,
            sealed_note: None,
        }
    }
}

/// Durer-compatible `SplitManifest` JSON structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurerSplitManifest {
    /// Number of anchor examples.
    pub anchor_size: usize,
    /// Counts per split (`anchor`, `dev`, `test`, `train`).
    pub counts: BTreeMap<String, usize>,
    /// Number of dev examples.
    pub dev_size: usize,
    /// Excluded tail count on the test pool.
    pub exclude_tail: usize,
    /// SHA-256 hex digest of the canonical `DurerSplitHashPayload`.
    pub manifest_sha256: String,
    /// Total test pool size.
    pub n_test_pool: usize,
    /// Total train pool size.
    pub n_train_pool: usize,
    /// Deterministic split seed.
    pub seed: u64,
    /// Canonical split IDs (`train:{i}` / `test:{i}`).
    pub splits_ids: BTreeMap<String, Vec<String>>,
    /// Zero-based indices into `train_pool` / `test_pool`.
    pub splits_indices: BTreeMap<String, Vec<usize>>,
    /// Task suite identifier.
    pub task: String,
    /// Frozen evaluation cone BLAKE3 digest (excluded from `manifest_sha256` for Durer parity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_cone_blake3: Option<String>,
    /// Optional sealed final-exam metadata (excluded from `manifest_sha256` for Durer parity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_exam: Option<SealedExamMetadata>,
}

#[derive(Debug, Serialize)]
struct DurerSplitHashPayload<'a> {
    anchor_size: usize,
    dev_size: usize,
    exclude_tail: usize,
    n_test_pool: usize,
    n_train_pool: usize,
    seed: u64,
    splits_ids: &'a BTreeMap<String, Vec<String>>,
    task: &'a str,
}

fn assert_durer_disjoint(
    splits_ids: &BTreeMap<String, Vec<String>>,
) -> Result<(), HardgroundError> {
    let mut seen: HashMap<&str, &str> = HashMap::new();
    for split_name in SPLIT_NAMES {
        if let Some(ids) = splits_ids.get(split_name) {
            for item_id in ids {
                if let Some(prev) = seen.insert(item_id.as_str(), split_name) {
                    return Err(HardgroundError::LeakageDetected(format!(
                        "Durer manifest leakage: '{item_id}' present in both '{prev}' and '{split_name}'"
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Build a Durer-compatible `DurerSplitManifest` from raw pool sizes and seed.
pub fn build_durer_split_manifest(
    task_name: &str,
    n_train: usize,
    n_test: usize,
    seed: u64,
    dev_size: usize,
    anchor_size: usize,
    exclude_tail: usize,
) -> Result<DurerSplitManifest, HardgroundError> {
    let part = partition_indices(n_train, n_test, seed, dev_size, anchor_size, exclude_tail)?;
    let mut splits_indices = BTreeMap::new();
    splits_indices.insert("anchor".to_string(), part.anchor.clone());
    splits_indices.insert("dev".to_string(), part.dev.clone());
    splits_indices.insert("test".to_string(), part.test.clone());
    splits_indices.insert("train".to_string(), part.train.clone());

    let mut splits_ids = BTreeMap::new();
    splits_ids.insert(
        "anchor".to_string(),
        part.anchor.iter().map(|i| format!("train:{i}")).collect(),
    );
    splits_ids.insert(
        "dev".to_string(),
        part.dev.iter().map(|i| format!("train:{i}")).collect(),
    );
    splits_ids.insert(
        "test".to_string(),
        part.test.iter().map(|i| format!("test:{i}")).collect(),
    );
    splits_ids.insert(
        "train".to_string(),
        part.train.iter().map(|i| format!("train:{i}")).collect(),
    );

    assert_durer_disjoint(&splits_ids)?;

    let payload = DurerSplitHashPayload {
        anchor_size,
        dev_size,
        exclude_tail,
        n_test_pool: n_test,
        n_train_pool: n_train,
        seed,
        splits_ids: &splits_ids,
        task: task_name,
    };
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&payload)?);
    let counts = splits_ids
        .iter()
        .map(|(k, v)| (k.clone(), v.len()))
        .collect();

    Ok(DurerSplitManifest {
        anchor_size,
        counts,
        dev_size,
        exclude_tail,
        manifest_sha256,
        n_test_pool: n_test,
        n_train_pool: n_train,
        seed,
        splits_ids,
        splits_indices,
        task: task_name.to_string(),
        eval_cone_blake3: None,
        sealed_exam: None,
    })
}

/// Read and validate an existing `test_slices.json` ledger (returns empty Vec if absent).
pub fn read_test_slice_ledger(ledger_path: &Path) -> Result<Vec<TestSliceClaim>, HardgroundError> {
    if !ledger_path.is_file() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(ledger_path)?;
    let claims: Vec<TestSliceClaim> = serde_json::from_str(&raw)?;
    for c in &claims {
        if c.task.trim().is_empty() || c.owner.trim().is_empty() || c.start >= c.end {
            return Err(HardgroundError::InvalidInput(format!(
                "invalid test slice claim entry in {}: task='{}' range={}..{} owner='{}'",
                ledger_path.display(),
                c.task,
                c.start,
                c.end,
                c.owner
            )));
        }
    }
    Ok(claims)
}

fn write_test_slice_ledger(
    ledger_path: &Path,
    claims: &[TestSliceClaim],
) -> Result<(), HardgroundError> {
    if let Some(parent) = ledger_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = ledger_path.with_extension("tmp");
    let mut body = serde_json::to_string_pretty(claims)?;
    body.push('\n');
    fs::write(&tmp_path, body.as_bytes())?;
    fs::rename(&tmp_path, ledger_path)?;
    Ok(())
}

/// Record a single-use test-slice claim in `ledger_path` matching Durer's `claim_test_slice`.
///
/// Rejects overlapping claims by different owners, enforces sibling `sealed_exam.json`
/// restrictions when present, and allows idempotent resume by the same owner over the exact
/// same `[start, end)` range.
pub fn claim_test_slice(
    ledger_path: &Path,
    task: &str,
    slice_index: usize,
    slice_size: usize,
    owner: &str,
) -> Result<TestSliceClaim, HardgroundError> {
    if task.trim().is_empty() {
        return Err(HardgroundError::InvalidInput(
            "slice claim task must be non-empty".to_string(),
        ));
    }
    if owner.trim().is_empty() {
        return Err(HardgroundError::InvalidInput(
            "slice claim owner must be non-empty".to_string(),
        ));
    }
    if slice_size == 0 {
        return Err(HardgroundError::InvalidInput(
            "slice_size must be positive".to_string(),
        ));
    }
    let start = slice_index
        .checked_mul(slice_size)
        .ok_or_else(|| HardgroundError::InvalidInput("slice start index overflow".to_string()))?;
    let end = start
        .checked_add(slice_size)
        .ok_or_else(|| HardgroundError::InvalidInput("slice end index overflow".to_string()))?;

    let mut claims = read_test_slice_ledger(ledger_path)?;

    if let Some(parent) = ledger_path.parent() {
        let sealed_path = parent.join(SEALED_EXAM_FILENAME);
        if sealed_path.is_file() {
            let sealed_raw = fs::read_to_string(&sealed_path)?;
            let sealed: SealedExamMetadata = serde_json::from_str(&sealed_raw)?;
            if sealed.sealed && sealed.task == task {
                if let Some(ref sealed_owner) = sealed.owner
                    && sealed_owner != owner
                {
                    return Err(HardgroundError::InvalidInput(format!(
                        "sealed final exam '{task}' is restricted to owner '{sealed_owner}', refusing claim by '{owner}'"
                    )));
                }
                for existing in &claims {
                    if existing.task == task
                        && (existing.owner != owner
                            || existing.start != start
                            || existing.end != end)
                    {
                        return Err(HardgroundError::InvalidInput(format!(
                            "sealed final exam '{task}' was already consumed by '{}' ({}-{}); refusing reuse by '{owner}' ({start}-{end})",
                            existing.owner, existing.start, existing.end
                        )));
                    }
                }
            }
        }
    }

    for existing in &claims {
        let overlap = existing.task == task && start < existing.end && existing.start < end;
        if overlap && existing.owner != owner {
            return Err(HardgroundError::InvalidInput(format!(
                "test rows {start}-{end} of '{task}' were already used by '{}'; pick an unused slice (ledger: {})",
                existing.owner,
                ledger_path.display()
            )));
        }
        if overlap && existing.start == start && existing.end == end {
            return Ok(existing.clone());
        }
    }

    let claim = TestSliceClaim {
        task: task.to_string(),
        start,
        end,
        owner: owner.to_string(),
    };
    claims.push(claim.clone());
    write_test_slice_ledger(ledger_path, &claims)?;
    Ok(claim)
}

fn task_to_pool_row(task: &VtbTask) -> serde_json::Value {
    json!({
        "source_task_id": task.id,
        "domain": task.domain.as_str(),
        "prompt": task.prompt,
        "input_context": task.input_context,
        "reference": task.reference,
        "answer": task.reference,
        "grader": task.grader,
        "provenance": task.provenance,
        "digests": {
            "content_sha256": task.digests.content_sha256,
            "content_blake3": task.digests.content_blake3,
        }
    })
}

/// Export `bundle` as a Durer `split_manifest.json`, `train_pool.jsonl`, `test_pool.jsonl`,
/// pinned `eval_cone.json`, and Durer-compatible `test_slices.json` ledger.
pub fn export_durer(bundle: &VtbBundle, out_dir: &Path) -> Result<ExportSummary, HardgroundError> {
    export_durer_with_options(bundle, out_dir, &DurerExportOptions::default())
}

/// Export `bundle` to Durer format with explicit eval-cone, single-use slice, and sealed-exam options.
pub fn export_durer_with_options(
    bundle: &VtbBundle,
    out_dir: &Path,
    options: &DurerExportOptions,
) -> Result<ExportSummary, HardgroundError> {
    let slice_args = (options.slice_index, options.slice_size);
    match slice_args {
        (Some(_), None) | (None, Some(_)) => {
            return Err(HardgroundError::InvalidInput(
                "specify both slice_index and slice_size when claiming a test slice".to_string(),
            ));
        }
        (Some(_), Some(_))
            if options
                .slice_owner
                .as_deref()
                .is_none_or(|s| s.trim().is_empty()) =>
        {
            return Err(HardgroundError::InvalidInput(
                "slice_owner is required when claiming a test slice".to_string(),
            ));
        }
        _ => {}
    }

    fs::create_dir_all(out_dir)?;

    let test_rows_blake3 = compute_test_rows_blake3(bundle)?;
    let sealed_path = out_dir.join(SEALED_EXAM_FILENAME);
    let mut existing_sealed: Option<SealedExamMetadata> = None;
    if sealed_path.is_file() {
        let raw = fs::read_to_string(&sealed_path)?;
        let meta: SealedExamMetadata = serde_json::from_str(&raw)?;
        if meta.sealed {
            if !options.sealed_exam {
                return Err(HardgroundError::InvalidInput(format!(
                    "{} holds a sealed final exam for '{}'; refusing non-sealed overwrite",
                    out_dir.display(),
                    meta.task
                )));
            }
            if meta.task != bundle.task_suite || meta.test_rows_blake3 != test_rows_blake3 {
                return Err(HardgroundError::InvalidInput(format!(
                    "{} holds a sealed final exam for '{}' with different test rows; refusing reuse",
                    out_dir.display(),
                    meta.task
                )));
            }
            if let Some(ref locked_owner) = meta.owner
                && options.slice_owner.as_deref() != Some(locked_owner.as_str())
            {
                return Err(HardgroundError::InvalidInput(format!(
                    "sealed final exam '{}' is locked to owner '{locked_owner}'",
                    meta.task
                )));
            }
            existing_sealed = Some(meta);
        }
    }

    let mut train_pool: Vec<&VtbTask> = Vec::new();
    let mut test_pool: Vec<&VtbTask> = Vec::new();

    let mut anchor_indices = Vec::new();
    let mut dev_indices = Vec::new();
    let mut train_indices = Vec::new();
    let mut test_indices = Vec::new();

    for task in &bundle.tasks {
        match task.split {
            SplitName::Train => {
                let idx = train_pool.len();
                train_pool.push(task);
                train_indices.push(idx);
            }
            SplitName::Dev => {
                let idx = train_pool.len();
                train_pool.push(task);
                dev_indices.push(idx);
            }
            SplitName::Anchor => {
                let idx = train_pool.len();
                train_pool.push(task);
                anchor_indices.push(idx);
            }
            SplitName::Test => {
                let idx = test_pool.len();
                test_pool.push(task);
                test_indices.push(idx);
            }
        }
    }

    let mut splits_indices = BTreeMap::new();
    splits_indices.insert("anchor".to_string(), anchor_indices.clone());
    splits_indices.insert("dev".to_string(), dev_indices.clone());
    splits_indices.insert("test".to_string(), test_indices.clone());
    splits_indices.insert("train".to_string(), train_indices.clone());

    let mut splits_ids = BTreeMap::new();
    splits_ids.insert(
        "anchor".to_string(),
        anchor_indices
            .iter()
            .map(|i| format!("train:{i}"))
            .collect(),
    );
    splits_ids.insert(
        "dev".to_string(),
        dev_indices.iter().map(|i| format!("train:{i}")).collect(),
    );
    splits_ids.insert(
        "test".to_string(),
        test_indices.iter().map(|i| format!("test:{i}")).collect(),
    );
    splits_ids.insert(
        "train".to_string(),
        train_indices.iter().map(|i| format!("train:{i}")).collect(),
    );

    assert_durer_disjoint(&splits_ids)?;

    let n_train_pool = train_pool.len();
    let n_test_pool = test_pool.len();
    let dev_size = dev_indices.len();
    let anchor_size = anchor_indices.len();
    let exclude_tail = 0usize;

    let hash_payload = DurerSplitHashPayload {
        anchor_size,
        dev_size,
        exclude_tail,
        n_test_pool,
        n_train_pool,
        seed: bundle.split_config.seed,
        splits_ids: &splits_ids,
        task: &bundle.task_suite,
    };
    let manifest_sha256 = sha256_hex(&serde_json::to_vec(&hash_payload)?);
    let counts: BTreeMap<String, usize> = splits_ids
        .iter()
        .map(|(k, v)| (k.clone(), v.len()))
        .collect();

    let mut eval_config: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    eval_config.insert("format".to_string(), json!("durer"));
    eval_config.insert("worlds".to_string(), json!(options.worlds));
    eval_config.insert("sealed_exam".to_string(), json!(options.sealed_exam));
    let cone = build_eval_cone(bundle, &manifest_sha256, eval_config, BTreeMap::new())?;
    let eval_cone_blake3 = pin_eval_cone(out_dir, &cone)?;

    let sealed_meta = if options.sealed_exam {
        let meta = existing_sealed.unwrap_or_else(|| SealedExamMetadata {
            sealed: true,
            task: bundle.task_suite.clone(),
            test_rows_blake3,
            test_count: n_test_pool,
            owner: options.slice_owner.clone(),
            note: options.sealed_note.clone(),
        });
        if !sealed_path.is_file() {
            let mut body = serde_json::to_string_pretty(&meta)?;
            body.push('\n');
            fs::write(&sealed_path, body.as_bytes())?;
        }
        Some(meta)
    } else {
        None
    };

    let manifest = DurerSplitManifest {
        anchor_size,
        counts: counts.clone(),
        dev_size,
        exclude_tail,
        manifest_sha256,
        n_test_pool,
        n_train_pool,
        seed: bundle.split_config.seed,
        splits_ids,
        splits_indices,
        task: bundle.task_suite.clone(),
        eval_cone_blake3: Some(eval_cone_blake3.clone()),
        sealed_exam: sealed_meta,
    };

    let ledger_path = out_dir.join(TEST_SLICES_FILENAME);
    if !ledger_path.is_file() {
        write_test_slice_ledger(&ledger_path, &[])?;
    } else {
        let _ = read_test_slice_ledger(&ledger_path)?;
    }

    if let (Some(slice_index), Some(slice_size)) = (options.slice_index, options.slice_size) {
        let owner = options.slice_owner.as_deref().unwrap_or("");
        claim_test_slice(
            &ledger_path,
            &bundle.task_suite,
            slice_index,
            slice_size,
            owner,
        )?;
    }

    let manifest_path = out_dir.join("split_manifest.json");
    let mut manifest_body = serde_json::to_string_pretty(&manifest)?;
    manifest_body.push('\n');
    fs::write(&manifest_path, manifest_body.as_bytes())?;

    let train_pool_path = out_dir.join("train_pool.jsonl");
    let mut train_lines = String::new();
    for task in &train_pool {
        train_lines.push_str(&serde_json::to_string(&task_to_pool_row(task))?);
        train_lines.push('\n');
    }
    fs::write(&train_pool_path, train_lines.as_bytes())?;

    let test_pool_path = out_dir.join("test_pool.jsonl");
    let mut test_lines = String::new();
    for task in &test_pool {
        test_lines.push_str(&serde_json::to_string(&task_to_pool_row(task))?);
        test_lines.push('\n');
    }
    fs::write(&test_pool_path, test_lines.as_bytes())?;

    let mut files_written = vec![
        path_to_string(&manifest_path),
        path_to_string(&train_pool_path),
        path_to_string(&test_pool_path),
        path_to_string(&out_dir.join(EVAL_CONE_FILENAME)),
        path_to_string(&ledger_path),
    ];
    if options.sealed_exam {
        files_written.push(path_to_string(&sealed_path));
    }

    Ok(ExportSummary {
        format: ExportFormat::Durer,
        out_dir: path_to_string(out_dir),
        files_written,
        counts_by_split: counts,
        eval_cone_blake3: Some(eval_cone_blake3),
    })
}
