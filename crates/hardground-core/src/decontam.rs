//! External benchmark decontamination against holdout/reference evaluation sets.

use std::collections::{BTreeSet, HashMap};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::crypto::{sign_domain_message, verify_domain_message};
use crate::digest::{blake3_hex, sha256_hex};
use crate::error::HardgroundError;
use crate::leakage::{ast_fingerprint, compute_minhash, ngram_jaccard, normalize_text};
use crate::schema::{BundleSignature, LeakageKind, SplitName, TaskDomain, VtbBundle, VtbTask};

/// Schema identifier for external benchmark decontamination reports.
pub const DECONTAM_REPORT_SCHEMA: &str = "hardground.decontam.v1";

/// Domain separator for Ed25519 signatures over `DecontaminationReport`.
pub const DECONTAM_REPORT_DOMAIN: &[u8] = b"HARDGROUND-DECONTAM-V1\0";

/// External evaluation benchmark item checked for train/eval contamination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkItem {
    /// Benchmark item identifier.
    pub id: String,
    /// Benchmark suite/dataset name (e.g. `gsm8k`, `humaneval`, `swe_bench`).
    pub source: String,
    /// Optional domain for AST reference comparison.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<TaskDomain>,
    /// Benchmark prompt or problem statement.
    pub prompt: String,
    /// Optional reference answer or solution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// Configuration for external benchmark decontamination.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DecontamConfig {
    /// Character n-gram shingle width for Jaccard near-duplicate checks.
    pub ngram_size: usize,
    /// Maximum allowed n-gram Jaccard similarity before flagging contamination.
    pub max_ngram_jaccard: f64,
    /// Whether to run AST reference fingerprint comparison when domain & long reference match.
    pub check_ast: bool,
    /// Maximum detailed matches retained in `DecontaminationReport.matches`.
    pub max_matches_reported: usize,
}

impl Default for DecontamConfig {
    fn default() -> Self {
        Self {
            ngram_size: 5,
            max_ngram_jaccard: 0.70,
            check_ast: true,
            max_matches_reported: 128,
        }
    }
}

/// Detailed contamination match between a task and an external benchmark item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecontamMatch {
    /// Matched task identifier.
    pub task_id: String,
    /// Split assignment of the matched task, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_split: Option<SplitName>,
    /// Matched benchmark item identifier.
    pub benchmark_id: String,
    /// Benchmark source suite name.
    pub benchmark_source: String,
    /// Contamination mechanism detected.
    pub kind: LeakageKind,
    /// Similarity score (`1.0` for exact/AST matches).
    pub score: f64,
}

/// Signed report certifying zero (or listing detected) contamination against external benchmarks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecontaminationReport {
    /// Schema identifier (`hardground.decontam.v1`).
    pub schema_version: String,
    /// Overall pass verdict (`true` iff zero contamination matches were detected).
    pub passed: bool,
    /// Optional SHA-256 hex digest of the checked bundle manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<String>,
    /// SHA-256 hex digest over the normalized benchmark corpus.
    pub benchmark_sha256: String,
    /// BLAKE3 hex digest over the normalized benchmark corpus.
    pub benchmark_blake3: String,
    /// Number of bundle/dataset tasks checked.
    pub tasks_checked: usize,
    /// Number of external benchmark items checked.
    pub benchmarks_checked: usize,
    /// Count of normalized exact prompt matches.
    pub exact_matches: usize,
    /// Count of character n-gram Jaccard near-duplicate matches.
    pub ngram_matches: usize,
    /// Count of AST reference fingerprint matches.
    pub ast_matches: usize,
    /// Bounded list of detected contamination matches.
    pub matches: Vec<DecontamMatch>,
    /// SHA-256 hex digest of the canonical report payload.
    pub report_sha256: String,
    /// BLAKE3 hex digest of the canonical report payload.
    pub report_blake3: String,
    /// Optional Ed25519 signature over the canonical report payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<BundleSignature>,
}

#[derive(Deserialize)]
struct RawBenchmarkLine {
    id: Option<String>,
    task_id: Option<String>,
    source: Option<String>,
    dataset: Option<String>,
    domain: Option<TaskDomain>,
    prompt: Option<String>,
    question: Option<String>,
    problem: Option<String>,
    reference: Option<String>,
    answer: Option<String>,
    solution: Option<String>,
}

/// Parse external benchmark items from JSONL, accepting standard or common benchmark aliases.
pub fn parse_benchmark_jsonl(jsonl: &str) -> Result<Vec<BenchmarkItem>, HardgroundError> {
    let mut items = Vec::new();
    for (idx, line) in jsonl.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw: RawBenchmarkLine = serde_json::from_str(trimmed).map_err(|e| {
            HardgroundError::InvalidInput(format!(
                "invalid benchmark JSONL on line {}: {e}",
                idx + 1
            ))
        })?;
        let prompt = raw.prompt.or(raw.question).or(raw.problem).ok_or_else(|| {
            HardgroundError::InvalidInput(format!(
                "benchmark JSONL line {} missing prompt/question/problem",
                idx + 1
            ))
        })?;
        if prompt.trim().is_empty() {
            return Err(HardgroundError::InvalidInput(format!(
                "benchmark JSONL line {} has empty prompt",
                idx + 1
            )));
        }
        let id = raw
            .id
            .or(raw.task_id)
            .unwrap_or_else(|| format!("bench_{idx}"));
        let source = raw
            .source
            .or(raw.dataset)
            .unwrap_or_else(|| "external".to_string());
        let reference = raw.reference.or(raw.answer).or(raw.solution);
        items.push(BenchmarkItem {
            id,
            source,
            domain: raw.domain,
            prompt,
            reference,
        });
    }
    if items.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "benchmark corpus contains zero items".to_string(),
        ));
    }
    Ok(items)
}

#[derive(Serialize)]
struct DecontamHashPayload<'a> {
    ast_matches: usize,
    benchmark_blake3: &'a str,
    benchmark_sha256: &'a str,
    benchmarks_checked: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_sha256: &'a Option<String>,
    exact_matches: usize,
    matches: &'a [DecontamMatch],
    ngram_matches: usize,
    passed: bool,
    report_schema: &'a str,
    tasks_checked: usize,
}

fn canonical_decontam_bytes(report: &DecontaminationReport) -> Result<Vec<u8>, HardgroundError> {
    let payload = DecontamHashPayload {
        ast_matches: report.ast_matches,
        benchmark_blake3: &report.benchmark_blake3,
        benchmark_sha256: &report.benchmark_sha256,
        benchmarks_checked: report.benchmarks_checked,
        bundle_sha256: &report.bundle_sha256,
        exact_matches: report.exact_matches,
        matches: &report.matches,
        ngram_matches: report.ngram_matches,
        passed: report.passed,
        report_schema: &report.schema_version,
        tasks_checked: report.tasks_checked,
    };
    Ok(serde_json::to_vec(&payload)?)
}

/// Run external benchmark decontamination over a slice of `VtbTask` items.
pub fn decontaminate_tasks(
    tasks: &[VtbTask],
    benchmarks: &[BenchmarkItem],
    config: &DecontamConfig,
    bundle_sha256: Option<&str>,
    signing_key: Option<&SigningKey>,
) -> Result<DecontaminationReport, HardgroundError> {
    if config.ngram_size == 0
        || !config.max_ngram_jaccard.is_finite()
        || config.max_ngram_jaccard <= 0.0
        || config.max_ngram_jaccard > 1.0
    {
        return Err(HardgroundError::InvalidInput(
            "invalid DecontamConfig (require ngram_size >= 1 and 0 < max_ngram_jaccard <= 1.0)"
                .to_string(),
        ));
    }
    if benchmarks.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "benchmark corpus must not be empty".to_string(),
        ));
    }

    let benchmark_bytes = serde_json::to_vec(benchmarks)?;
    let benchmark_sha256 = sha256_hex(&benchmark_bytes);
    let benchmark_blake3 = blake3_hex(&benchmark_bytes);

    let mut prompt_index: HashMap<String, usize> = HashMap::with_capacity(benchmarks.len());
    let mut ast_index: HashMap<(TaskDomain, String), usize> = HashMap::new();
    for (b_idx, b) in benchmarks.iter().enumerate() {
        prompt_index
            .entry(normalize_text(&b.prompt))
            .or_insert(b_idx);
        if config.check_ast
            && let Some(ref_str) = &b.reference
            && ref_str.trim().len() >= 12
            && let Some(dom) = b.domain
        {
            ast_index
                .entry((dom, ast_fingerprint(dom, ref_str)))
                .or_insert(b_idx);
        }
    }

    // Pre-index untyped benchmark AST fingerprints lazily only for domains present in `tasks`.
    let mut untyped_ast_index: HashMap<(TaskDomain, String), usize> = HashMap::new();
    if config.check_ast {
        let task_domains: BTreeSet<TaskDomain> = tasks
            .iter()
            .filter(|t| t.reference.trim().len() >= 12)
            .map(|t| t.domain)
            .collect();
        let has_untyped = benchmarks.iter().any(|b| {
            b.domain.is_none() && b.reference.as_deref().is_some_and(|r| r.trim().len() >= 12)
        });
        if has_untyped {
            for dom in task_domains {
                for (b_idx, b) in benchmarks.iter().enumerate() {
                    if b.domain.is_some() {
                        continue;
                    }
                    if let Some(ref_str) = &b.reference
                        && ref_str.trim().len() >= 12
                    {
                        untyped_ast_index
                            .entry((dom, ast_fingerprint(dom, ref_str)))
                            .or_insert(b_idx);
                    }
                }
            }
        }
    }

    // Build 32-band x 4-u64 MinHash LSH index over benchmarks when pair count exceeds 25,000.
    let use_lsh = tasks.len().saturating_mul(benchmarks.len()) > 25_000;
    const LSH_PERMS: usize = 128;
    let lsh_bands: HashMap<(usize, [u64; 4]), Vec<usize>> = if use_lsh {
        let bench_sigs: Vec<Vec<u64>> = benchmarks
            .par_iter()
            .map(|b| compute_minhash(&b.prompt, config.ngram_size, LSH_PERMS))
            .collect();
        let mut bands: HashMap<(usize, [u64; 4]), Vec<usize>> = HashMap::new();
        for (b_idx, sig) in bench_sigs.iter().enumerate() {
            for (band_idx, &chunk) in sig.as_chunks::<4>().0.iter().enumerate() {
                bands.entry((band_idx, chunk)).or_default().push(b_idx);
            }
        }
        bands
    } else {
        HashMap::new()
    };

    enum TaskHit {
        Exact(DecontamMatch),
        Ast(DecontamMatch),
        Ngram(DecontamMatch),
    }

    let hits: Vec<Option<TaskHit>> = tasks
        .par_iter()
        .map(|task| {
            let norm_prompt = normalize_text(&task.prompt);
            if let Some(&b_idx) = prompt_index.get(&norm_prompt) {
                return Some(TaskHit::Exact(DecontamMatch {
                    task_id: task.id.clone(),
                    task_split: Some(task.split),
                    benchmark_id: benchmarks[b_idx].id.clone(),
                    benchmark_source: benchmarks[b_idx].source.clone(),
                    kind: LeakageKind::NormalizedPrompt,
                    score: 1.0,
                }));
            }

            if config.check_ast && task.reference.trim().len() >= 12 {
                let key = (task.domain, task.digests.ast_fingerprint.clone());
                let matched_ast_idx = ast_index
                    .get(&key)
                    .copied()
                    .or_else(|| untyped_ast_index.get(&key).copied());
                if let Some(b_idx) = matched_ast_idx {
                    return Some(TaskHit::Ast(DecontamMatch {
                        task_id: task.id.clone(),
                        task_split: Some(task.split),
                        benchmark_id: benchmarks[b_idx].id.clone(),
                        benchmark_source: benchmarks[b_idx].source.clone(),
                        kind: LeakageKind::AstNearDuplicate,
                        score: 1.0,
                    }));
                }
            }

            if use_lsh {
                let sig = compute_minhash(&task.prompt, config.ngram_size, LSH_PERMS);
                let mut candidates: BTreeSet<usize> = BTreeSet::new();
                for (band_idx, &chunk) in sig.as_chunks::<4>().0.iter().enumerate() {
                    if let Some(bucket) = lsh_bands.get(&(band_idx, chunk)) {
                        for &b_idx in bucket {
                            candidates.insert(b_idx);
                        }
                    }
                }
                for b_idx in candidates {
                    let b = &benchmarks[b_idx];
                    let score = ngram_jaccard(&task.prompt, &b.prompt, config.ngram_size);
                    if score >= config.max_ngram_jaccard {
                        return Some(TaskHit::Ngram(DecontamMatch {
                            task_id: task.id.clone(),
                            task_split: Some(task.split),
                            benchmark_id: b.id.clone(),
                            benchmark_source: b.source.clone(),
                            kind: LeakageKind::MinHashNearDuplicate,
                            score,
                        }));
                    }
                }
            } else {
                for b in benchmarks {
                    let score = ngram_jaccard(&task.prompt, &b.prompt, config.ngram_size);
                    if score >= config.max_ngram_jaccard {
                        return Some(TaskHit::Ngram(DecontamMatch {
                            task_id: task.id.clone(),
                            task_split: Some(task.split),
                            benchmark_id: b.id.clone(),
                            benchmark_source: b.source.clone(),
                            kind: LeakageKind::MinHashNearDuplicate,
                            score,
                        }));
                    }
                }
            }

            None
        })
        .collect();

    let mut exact_matches = 0usize;
    let mut ast_matches = 0usize;
    let mut ngram_matches = 0usize;
    let mut all_matches = Vec::new();
    for hit in hits.into_iter().flatten() {
        match hit {
            TaskHit::Exact(m) => {
                exact_matches += 1;
                all_matches.push(m);
            }
            TaskHit::Ast(m) => {
                ast_matches += 1;
                all_matches.push(m);
            }
            TaskHit::Ngram(m) => {
                ngram_matches += 1;
                all_matches.push(m);
            }
        }
    }
    all_matches.sort_by(|a, b| {
        a.task_id
            .cmp(&b.task_id)
            .then_with(|| a.benchmark_id.cmp(&b.benchmark_id))
            .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
    });
    all_matches.truncate(config.max_matches_reported);
    let matches = all_matches;

    let passed = exact_matches == 0 && ast_matches == 0 && ngram_matches == 0;
    let mut report = DecontaminationReport {
        schema_version: DECONTAM_REPORT_SCHEMA.to_string(),
        passed,
        bundle_sha256: bundle_sha256.map(ToOwned::to_owned),
        benchmark_sha256,
        benchmark_blake3,
        tasks_checked: tasks.len(),
        benchmarks_checked: benchmarks.len(),
        exact_matches,
        ngram_matches,
        ast_matches,
        matches,
        report_sha256: String::new(),
        report_blake3: String::new(),
        signature: None,
    };

    let bytes = canonical_decontam_bytes(&report)?;
    report.report_sha256 = sha256_hex(&bytes);
    report.report_blake3 = blake3_hex(&bytes);
    if let Some(sk) = signing_key {
        report.signature = Some(sign_domain_message(sk, DECONTAM_REPORT_DOMAIN, &bytes));
    }
    Ok(report)
}

/// Run external benchmark decontamination over all tasks in a `VtbBundle`.
pub fn decontaminate_bundle(
    bundle: &VtbBundle,
    benchmarks: &[BenchmarkItem],
    config: &DecontamConfig,
    signing_key: Option<&SigningKey>,
) -> Result<DecontaminationReport, HardgroundError> {
    decontaminate_tasks(
        &bundle.tasks,
        benchmarks,
        config,
        Some(&bundle.integrity.manifest_sha256),
        signing_key,
    )
}

/// Verify digests and optional Ed25519 signature of a `DecontaminationReport`.
pub fn verify_decontam_report(
    report: &DecontaminationReport,
    expected_pub: Option<&VerifyingKey>,
) -> Result<(), HardgroundError> {
    if report.schema_version != DECONTAM_REPORT_SCHEMA {
        return Err(HardgroundError::InvalidInput(format!(
            "unsupported decontam report schema '{}', expected '{DECONTAM_REPORT_SCHEMA}'",
            report.schema_version
        )));
    }
    let bytes = canonical_decontam_bytes(report)?;
    let sha = sha256_hex(&bytes);
    if report.report_sha256 != sha {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "decontam report SHA-256 mismatch: expected {sha}, got {}",
            report.report_sha256
        )));
    }
    let b3 = blake3_hex(&bytes);
    if report.report_blake3 != b3 {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "decontam report BLAKE3 mismatch: expected {b3}, got {}",
            report.report_blake3
        )));
    }
    match (&report.signature, expected_pub) {
        (Some(sig), pinned) => verify_domain_message(DECONTAM_REPORT_DOMAIN, &bytes, sig, pinned),
        (None, Some(_)) => Err(HardgroundError::InvalidSignature(
            "expected Ed25519 signature on decontam report, but none was present".to_string(),
        )),
        (None, None) => Ok(()),
    }
}
