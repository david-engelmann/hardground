//! Standalone Durer `SplitManifest` exporter (schema-compatible, zero Durer coupling).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::digest::sha256_hex;
use crate::error::HardgroundError;
use crate::export::{ExportFormat, ExportSummary, path_to_string};
use crate::schema::{SPLIT_NAMES, SplitName, VtbBundle, VtbTask};
use crate::splits::partition_indices;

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
    })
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

/// Export `bundle` as a Durer `split_manifest.json` plus `train_pool.jsonl` and `test_pool.jsonl`.
pub fn export_durer(bundle: &VtbBundle, out_dir: &Path) -> Result<ExportSummary, HardgroundError> {
    fs::create_dir_all(out_dir)?;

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
    };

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

    Ok(ExportSummary {
        format: ExportFormat::Durer,
        out_dir: path_to_string(out_dir),
        files_written: vec![
            path_to_string(&manifest_path),
            path_to_string(&train_pool_path),
            path_to_string(&test_pool_path),
        ],
        counts_by_split: counts,
    })
}
