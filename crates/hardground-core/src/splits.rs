//! Deterministic split partitioning, VTB v1 assembly, and offline bundle verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ed25519_dalek::VerifyingKey;
use serde::Serialize;

use crate::crypto::verify_vtb_bundle_signature;
use crate::digest::{blake3_hex, merkle_root_blake3, sha256_hex};
use crate::error::HardgroundError;
use crate::leakage::{ast_fingerprint, check_bundle_leakage, compute_minhash};
use crate::schema::{
    BundleIntegrity, GraderSoundnessRef, LeakageReport, MIN_HUMAN_GOLDEN_FLOOR, ProvenanceSummary,
    SPLIT_NAMES, SplitConfig, SplitName, TaskDigests, TaskInput, VTB_SCHEMA_VERSION, VtbBundle,
    VtbTask, content_hashes, is_human_golden, task_merkle_leaf_bytes,
};

/// Deterministic 64-bit SplitMix64 step.
pub fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Deterministic index partition for `(anchor, dev, train, test)`.
pub struct PartitionedIndices {
    /// Sorted indices from the train pool assigned to `anchor`.
    pub anchor: Vec<usize>,
    /// Sorted indices from the train pool assigned to `dev`.
    pub dev: Vec<usize>,
    /// Sorted indices from the train pool assigned to `train`.
    pub train: Vec<usize>,
    /// Sorted indices from the test pool assigned to `test`.
    pub test: Vec<usize>,
}

/// Partition `0..n_train` into disjoint `anchor`, `dev`, `train` and isolate `0..(n_test - exclude_tail)`.
pub fn partition_indices(
    n_train: usize,
    n_test: usize,
    seed: u64,
    dev_size: usize,
    anchor_size: usize,
    exclude_tail: usize,
) -> Result<PartitionedIndices, HardgroundError> {
    if exclude_tail > n_test {
        return Err(HardgroundError::InvalidInput(format!(
            "exclude_tail={exclude_tail} out of bounds for test size {n_test}"
        )));
    }
    if n_train <= dev_size + anchor_size {
        return Err(HardgroundError::InvalidInput(format!(
            "train pool size ({n_train}) must exceed dev_size ({dev_size}) + anchor_size ({anchor_size})"
        )));
    }

    let mut shuffled: Vec<usize> = (0..n_train).collect();
    let mut rng_state = seed;
    for i in (1..shuffled.len()).rev() {
        let j = (splitmix64(&mut rng_state) % ((i + 1) as u64)) as usize;
        shuffled.swap(i, j);
    }

    let mut anchor = shuffled[..anchor_size].to_vec();
    let mut dev = shuffled[anchor_size..anchor_size + dev_size].to_vec();
    let mut train = shuffled[anchor_size + dev_size..].to_vec();
    anchor.sort_unstable();
    dev.sort_unstable();
    train.sort_unstable();
    let test: Vec<usize> = (0..(n_test - exclude_tail)).collect();

    Ok(PartitionedIndices {
        anchor,
        dev,
        train,
        test,
    })
}

#[derive(Serialize)]
struct BundleHashPayload<'a> {
    bundle_id: &'a str,
    created_at: &'a str,
    grader_soundness_ref: &'a Option<GraderSoundnessRef>,
    leakage_report: &'a LeakageReport,
    provenance_summary: &'a ProvenanceSummary,
    schema_version: &'a str,
    split_config: &'a SplitConfig,
    splits: &'a BTreeMap<String, Vec<String>>,
    task_suite: &'a str,
    tasks: &'a [VtbTask],
    tasks_merkle_blake3: &'a str,
}

/// Serialize the canonical hash payload of a `VtbBundle` (excluding `integrity` and `signature`).
pub fn canonical_bundle_hash_payload(bundle: &VtbBundle) -> Result<Vec<u8>, HardgroundError> {
    let payload = BundleHashPayload {
        bundle_id: &bundle.bundle_id,
        created_at: &bundle.created_at,
        grader_soundness_ref: &bundle.grader_soundness_ref,
        leakage_report: &bundle.leakage_report,
        provenance_summary: &bundle.provenance_summary,
        schema_version: &bundle.schema_version,
        split_config: &bundle.split_config,
        splits: &bundle.splits,
        task_suite: &bundle.task_suite,
        tasks: &bundle.tasks,
        tasks_merkle_blake3: &bundle.integrity.tasks_merkle_blake3,
    };
    Ok(serde_json::to_vec(&payload)?)
}

fn materialize_task(
    input: &TaskInput,
    fallback_id: String,
    split: SplitName,
    config: &SplitConfig,
) -> Result<VtbTask, HardgroundError> {
    if input.prompt.trim().is_empty() {
        return Err(HardgroundError::InvalidInput(format!(
            "task '{fallback_id}' has an empty prompt"
        )));
    }
    let id = input
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or(fallback_id);

    let (content_sha256, content_blake3) = content_hashes(
        input.domain,
        &input.prompt,
        &input.input_context,
        &input.reference,
    )?;
    let fp = ast_fingerprint(input.domain, &input.reference);
    let combined = format!("{}\n{}", input.prompt, input.reference);
    let minhash_sig = compute_minhash(&combined, config.ngram_size, config.minhash_permutations);

    Ok(VtbTask {
        id,
        split,
        domain: input.domain,
        prompt: input.prompt.clone(),
        input_context: input.input_context.clone(),
        reference: input.reference.clone(),
        grader: input.grader.clone(),
        provenance: input.provenance.clone(),
        digests: TaskDigests {
            content_sha256,
            content_blake3,
            ast_fingerprint: fp,
            minhash_sig,
        },
    })
}

fn validate_config(config: &SplitConfig) -> Result<(), HardgroundError> {
    if !config.min_human_golden_floor.is_finite()
        || config.min_human_golden_floor < MIN_HUMAN_GOLDEN_FLOOR
        || config.min_human_golden_floor > 1.0
    {
        return Err(HardgroundError::HumanFloorViolation(format!(
            "min_human_golden_floor ({}) must be in [{MIN_HUMAN_GOLDEN_FLOOR}, 1.0]",
            config.min_human_golden_floor
        )));
    }
    if !config.max_cross_split_jaccard.is_finite()
        || config.max_cross_split_jaccard <= 0.0
        || config.max_cross_split_jaccard > 1.0
    {
        return Err(HardgroundError::InvalidInput(format!(
            "max_cross_split_jaccard ({}) must be in (0.0, 1.0]",
            config.max_cross_split_jaccard
        )));
    }
    if config.ngram_size == 0 || config.minhash_permutations == 0 {
        return Err(HardgroundError::InvalidInput(
            "ngram_size and minhash_permutations must be positive".to_string(),
        ));
    }
    Ok(())
}

/// Build a verified, leak-free VTB v1 bundle enforcing the >= 25% human golden floor.
pub fn build_vtb_bundle(
    bundle_id: &str,
    task_suite: &str,
    train_pool: &[TaskInput],
    test_pool: &[TaskInput],
    config: &SplitConfig,
    created_at: Option<&str>,
) -> Result<VtbBundle, HardgroundError> {
    if bundle_id.trim().is_empty() || task_suite.trim().is_empty() {
        return Err(HardgroundError::InvalidInput(
            "bundle_id and task_suite must be non-empty".to_string(),
        ));
    }
    validate_config(config)?;

    let part = partition_indices(
        train_pool.len(),
        test_pool.len(),
        config.seed,
        config.dev_size,
        config.anchor_size,
        config.exclude_tail,
    )?;

    let mut tasks =
        Vec::with_capacity(part.train.len() + part.dev.len() + part.anchor.len() + part.test.len());
    let mut splits: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in SPLIT_NAMES {
        splits.insert(name.to_string(), Vec::new());
    }

    for &idx in &part.train {
        let t = materialize_task(
            &train_pool[idx],
            format!("train:{idx}"),
            SplitName::Train,
            config,
        )?;
        splits
            .get_mut("train")
            .expect("train key initialized")
            .push(t.id.clone());
        tasks.push(t);
    }
    for &idx in &part.dev {
        let t = materialize_task(
            &train_pool[idx],
            format!("train:{idx}"),
            SplitName::Dev,
            config,
        )?;
        splits
            .get_mut("dev")
            .expect("dev key initialized")
            .push(t.id.clone());
        tasks.push(t);
    }
    for &idx in &part.anchor {
        let t = materialize_task(
            &train_pool[idx],
            format!("train:{idx}"),
            SplitName::Anchor,
            config,
        )?;
        splits
            .get_mut("anchor")
            .expect("anchor key initialized")
            .push(t.id.clone());
        tasks.push(t);
    }
    for &idx in &part.test {
        let t = materialize_task(
            &test_pool[idx],
            format!("test:{idx}"),
            SplitName::Test,
            config,
        )?;
        splits
            .get_mut("test")
            .expect("test key initialized")
            .push(t.id.clone());
        tasks.push(t);
    }

    let total_tasks = tasks.len();
    if total_tasks == 0 {
        return Err(HardgroundError::InvalidInput(
            "bundle cannot contain zero tasks".to_string(),
        ));
    }

    let human_golden_count = tasks
        .iter()
        .filter(|t| is_human_golden(&t.provenance))
        .count();
    let human_golden_ratio = (human_golden_count as f64) / (total_tasks as f64);
    if human_golden_ratio + 1e-12 < config.min_human_golden_floor {
        return Err(HardgroundError::HumanFloorViolation(format!(
            "human_golden_ratio={human_golden_ratio:.4} ({human_golden_count}/{total_tasks}) is below floor {:.4}",
            config.min_human_golden_floor
        )));
    }

    let mut counts_by_origin: BTreeMap<String, usize> = BTreeMap::new();
    for t in &tasks {
        *counts_by_origin
            .entry(t.provenance.origin.as_str().to_string())
            .or_insert(0) += 1;
    }
    let counts_by_split: BTreeMap<String, usize> =
        splits.iter().map(|(k, v)| (k.clone(), v.len())).collect();

    let provenance_summary = ProvenanceSummary {
        total_tasks,
        human_golden_count,
        human_golden_ratio,
        min_human_golden_floor: config.min_human_golden_floor,
        counts_by_origin,
        counts_by_split,
    };

    let leakage_report = check_bundle_leakage(&tasks, config);
    if !leakage_report.passed {
        return Err(HardgroundError::LeakageDetected(format!(
            "{} cross-split leakage violation(s) detected (exact={}, ast={}, minhash={})",
            leakage_report.violations.len(),
            leakage_report.exact_collisions,
            leakage_report.ast_near_duplicates,
            leakage_report.minhash_near_duplicates
        )));
    }

    let leaf_bytes: Vec<Vec<u8>> = tasks
        .iter()
        .map(task_merkle_leaf_bytes)
        .collect::<Result<_, _>>()?;
    let leaf_refs: Vec<&[u8]> = leaf_bytes.iter().map(Vec::as_slice).collect();
    let tasks_merkle_blake3 = merkle_root_blake3(&leaf_refs);

    let mut bundle = VtbBundle {
        schema_version: VTB_SCHEMA_VERSION.to_string(),
        bundle_id: bundle_id.to_string(),
        task_suite: task_suite.to_string(),
        created_at: created_at.unwrap_or("1970-01-01T00:00:00Z").to_string(),
        split_config: config.clone(),
        provenance_summary,
        leakage_report,
        grader_soundness_ref: None,
        splits,
        tasks,
        integrity: BundleIntegrity {
            manifest_sha256: String::new(),
            manifest_blake3: String::new(),
            tasks_merkle_blake3,
        },
        signature: None,
    };

    let payload = canonical_bundle_hash_payload(&bundle)?;
    bundle.integrity.manifest_sha256 = sha256_hex(&payload);
    bundle.integrity.manifest_blake3 = blake3_hex(&payload);

    Ok(bundle)
}

/// Verify digests, Merkle root, human golden floor, leakage report, and optional Ed25519 signature.
pub fn verify_vtb_bundle(
    bundle: &VtbBundle,
    expected_pub: Option<&VerifyingKey>,
) -> Result<(), HardgroundError> {
    if bundle.schema_version != VTB_SCHEMA_VERSION {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported schema_version '{}', expected '{VTB_SCHEMA_VERSION}'",
            bundle.schema_version
        )));
    }
    validate_config(&bundle.split_config)?;

    if bundle.tasks.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "bundle contains no tasks".to_string(),
        ));
    }

    for task in &bundle.tasks {
        let (sha, b3) = content_hashes(
            task.domain,
            &task.prompt,
            &task.input_context,
            &task.reference,
        )?;
        if task.digests.content_sha256 != sha || task.digests.content_blake3 != b3 {
            return Err(HardgroundError::IntegrityMismatch(format!(
                "task '{}' content digest mismatch",
                task.id
            )));
        }
        let fp = ast_fingerprint(task.domain, &task.reference);
        if task.digests.ast_fingerprint != fp {
            return Err(HardgroundError::IntegrityMismatch(format!(
                "task '{}' AST fingerprint mismatch",
                task.id
            )));
        }
    }

    let human_count = bundle
        .tasks
        .iter()
        .filter(|t| is_human_golden(&t.provenance))
        .count();
    let ratio = (human_count as f64) / (bundle.tasks.len() as f64);
    if ratio + 1e-12 < MIN_HUMAN_GOLDEN_FLOOR
        || ratio + 1e-12 < bundle.split_config.min_human_golden_floor
    {
        return Err(HardgroundError::HumanFloorViolation(format!(
            "verified human_golden_ratio={ratio:.4} violates >= {MIN_HUMAN_GOLDEN_FLOOR:.2} floor"
        )));
    }
    if bundle.provenance_summary.total_tasks != bundle.tasks.len()
        || bundle.provenance_summary.human_golden_count != human_count
    {
        return Err(HardgroundError::IntegrityMismatch(
            "provenance_summary counts do not match tasks".to_string(),
        ));
    }

    let mut expected_splits: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in SPLIT_NAMES {
        expected_splits.insert(name.to_string(), Vec::new());
    }
    for task in &bundle.tasks {
        expected_splits
            .get_mut(task.split.as_str())
            .expect("split key initialized")
            .push(task.id.clone());
    }
    if bundle.splits != expected_splits {
        return Err(HardgroundError::IntegrityMismatch(
            "splits index does not match materialized task splits".to_string(),
        ));
    }

    let leakage = check_bundle_leakage(&bundle.tasks, &bundle.split_config);
    if !leakage.passed {
        return Err(HardgroundError::LeakageDetected(format!(
            "bundle verification detected {} cross-split leakage violation(s)",
            leakage.violations.len()
        )));
    }

    let leaf_bytes: Vec<Vec<u8>> = bundle
        .tasks
        .iter()
        .map(task_merkle_leaf_bytes)
        .collect::<Result<_, _>>()?;
    let leaf_refs: Vec<&[u8]> = leaf_bytes.iter().map(Vec::as_slice).collect();
    let expected_merkle = merkle_root_blake3(&leaf_refs);
    if bundle.integrity.tasks_merkle_blake3 != expected_merkle {
        return Err(HardgroundError::IntegrityMismatch(
            "tasks_merkle_blake3 mismatch".to_string(),
        ));
    }

    let payload = canonical_bundle_hash_payload(bundle)?;
    if bundle.integrity.manifest_sha256 != sha256_hex(&payload) {
        return Err(HardgroundError::IntegrityMismatch(
            "manifest_sha256 mismatch".to_string(),
        ));
    }
    if bundle.integrity.manifest_blake3 != blake3_hex(&payload) {
        return Err(HardgroundError::IntegrityMismatch(
            "manifest_blake3 mismatch".to_string(),
        ));
    }

    if expected_pub.is_some() || bundle.signature.is_some() {
        verify_vtb_bundle_signature(bundle, expected_pub)?;
    }

    Ok(())
}

/// Write a `VtbBundle` as formatted canonical JSON to `path`.
pub fn write_vtb_bundle(bundle: &VtbBundle, path: &Path) -> Result<(), HardgroundError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut body = serde_json::to_string_pretty(bundle)?;
    body.push('\n');
    fs::write(path, body.as_bytes())?;
    Ok(())
}

/// Read a `VtbBundle` from `path` without modifying it.
pub fn load_vtb_bundle(path: &Path) -> Result<VtbBundle, HardgroundError> {
    if !path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "VTB bundle not found: {}",
            path.display()
        )));
    }
    let raw = fs::read(path)?;
    Ok(serde_json::from_slice(&raw)?)
}
