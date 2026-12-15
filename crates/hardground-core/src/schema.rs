//! Open VTB v1 schema types and canonical digest helpers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::{blake3_hex, sha256_hex};
use crate::error::HardgroundError;

/// Version identifier for Verifiable Task Bundles v1.
pub const VTB_SCHEMA_VERSION: &str = "vtb.v1";

/// Canonical split names in VTB v1.
pub const SPLIT_NAMES: [&str; 4] = ["train", "dev", "anchor", "test"];

/// Immutable minimum fraction of human-verified golden tasks (anti-MAD guardrail).
pub const MIN_HUMAN_GOLDEN_FLOOR: f64 = 0.25;

/// Task verification domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskDomain {
    /// SQL query and relational schema tasks.
    Sql,
    /// Python programming and pytest tasks.
    Python,
    /// Lean 4 formal verification tasks.
    Lean4,
    /// JSON extraction or regex-verified tasks.
    Json,
    /// Shell command / CLI tasks.
    Shell,
    /// Symbolic or numeric math tasks.
    Math,
    /// General verifiable tasks.
    General,
}

impl TaskDomain {
    /// Return the canonical lowercase snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::Python => "python",
            Self::Lean4 => "lean4",
            Self::Json => "json",
            Self::Shell => "shell",
            Self::Math => "math",
            Self::General => "general",
        }
    }
}

/// Origin provenance of a task item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskOrigin {
    /// Human-authored and human-verified golden task.
    HumanGolden,
    /// Execution-grounded synthetic AZR triplet.
    SyntheticAzr,
    /// Hard-failure task ingested via STP frontier mining.
    FrontierStp,
    /// Human-curated hybrid task.
    Hybrid,
}

impl TaskOrigin {
    /// Return the canonical lowercase snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HumanGolden => "human_golden",
            Self::SyntheticAzr => "synthetic_azr",
            Self::FrontierStp => "frontier_stp",
            Self::Hybrid => "hybrid",
        }
    }
}

/// Reasoning regime for AZR triplet synthesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurriculumRegime {
    /// Given program/schema and input, predict output.
    Deduction,
    /// Given program/schema and output, synthesize valid input.
    Abduction,
    /// Given input/output examples, synthesize program/query.
    Induction,
}

impl CurriculumRegime {
    /// Return the canonical lowercase snake_case identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deduction => "deduction",
            Self::Abduction => "abduction",
            Self::Induction => "induction",
        }
    }
}

/// Split assignment within a VTB v1 bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitName {
    /// Training split.
    Train,
    /// Development / validation split.
    Dev,
    /// Immutable regression anchor split.
    Anchor,
    /// Isolated held-out evaluation split.
    Test,
}

impl SplitName {
    /// Return the canonical lowercase split name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Train => "train",
            Self::Dev => "dev",
            Self::Anchor => "anchor",
            Self::Test => "test",
        }
    }
}

/// Grader specification attached to a task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraderSpec {
    /// Grader family (`sql`, `python_pytest`, `lean4`, `json_regex`, `shell`, etc.).
    pub kind: String,
    /// Grader script, assertion spec, or comparator configuration.
    pub spec: String,
    /// Maximum execution timeout in milliseconds.
    pub timeout_ms: u64,
    /// SHA-256 hex digest of `spec`.
    pub sha256: String,
}

impl GraderSpec {
    /// Construct a `GraderSpec` and compute its canonical SHA-256 digest.
    pub fn new(kind: impl Into<String>, spec: impl Into<String>, timeout_ms: u64) -> Self {
        let spec_str = spec.into();
        let sha256 = sha256_hex(spec_str.as_bytes());
        Self {
            kind: kind.into(),
            spec: spec_str,
            timeout_ms,
            sha256,
        }
    }
}

/// Provenance metadata for anti-MAD accounting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskProvenance {
    /// Origin category of this task.
    pub origin: TaskOrigin,
    /// Whether this task has immutable human verification.
    pub human_verified: bool,
    /// Upstream dataset or generator URI.
    pub source_uri: String,
    /// SPDX license identifier.
    pub license: String,
    /// Optional AZR curriculum regime.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regime: Option<CurriculumRegime>,
    /// Optional empirical solve rate estimate in `[0.0, 1.0]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solve_rate_estimate: Option<f64>,
}

/// Content and structural digests for a task item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskDigests {
    /// SHA-256 hex digest of canonical task content.
    pub content_sha256: String,
    /// BLAKE3 hex digest of canonical task content.
    pub content_blake3: String,
    /// Structural AST/skeleton BLAKE3 fingerprint.
    pub ast_fingerprint: String,
    /// Deterministic MinHash signature over normalized content shingles.
    pub minhash_sig: Vec<u64>,
}

/// Unsplit input task record consumed by bundle builder and curriculum adapters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskInput {
    /// Optional caller-supplied canonical identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Task verification domain.
    pub domain: TaskDomain,
    /// Prompt text presented to the model/agent.
    pub prompt: String,
    /// Optional structured context (SQL schema, fixture files, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_context: Option<Value>,
    /// Ground-truth reference solution, answer, or proof.
    pub reference: String,
    /// Grader specification.
    pub grader: GraderSpec,
    /// Provenance metadata.
    pub provenance: TaskProvenance,
}

/// Materialized task item inside a VTB v1 bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VtbTask {
    /// Canonical task identifier, unique across the bundle.
    pub id: String,
    /// Assigned split (`train`, `dev`, `anchor`, or `test`).
    pub split: SplitName,
    /// Task verification domain.
    pub domain: TaskDomain,
    /// Prompt text.
    pub prompt: String,
    /// Optional structured input context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_context: Option<Value>,
    /// Ground-truth reference solution or answer.
    pub reference: String,
    /// Grader specification.
    pub grader: GraderSpec,
    /// Provenance metadata.
    pub provenance: TaskProvenance,
    /// Cryptographic and near-duplicate digests.
    pub digests: TaskDigests,
}

/// Deterministic splitting and anti-leakage configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SplitConfig {
    /// PRNG seed for deterministic `splitmix64` partitioning.
    pub seed: u64,
    /// Number of tasks carved from the train pool into `dev`.
    pub dev_size: usize,
    /// Number of tasks carved from the train pool into `anchor`.
    pub anchor_size: usize,
    /// Number of tail items excluded from `test`.
    pub exclude_tail: usize,
    /// Character shingle width `k` for n-gram / MinHash leakage checks.
    pub ngram_size: usize,
    /// Number of MinHash permutations.
    pub minhash_permutations: usize,
    /// Maximum allowed cross-split n-gram Jaccard similarity (`0.0..=1.0`).
    pub max_cross_split_jaccard: f64,
    /// Minimum required human-verified golden task fraction (`>= 0.25`).
    pub min_human_golden_floor: f64,
}

impl Default for SplitConfig {
    fn default() -> Self {
        Self {
            seed: 0,
            dev_size: 100,
            anchor_size: 32,
            exclude_tail: 0,
            ngram_size: 5,
            minhash_permutations: 128,
            max_cross_split_jaccard: 0.70,
            min_human_golden_floor: MIN_HUMAN_GOLDEN_FLOOR,
        }
    }
}

/// Aggregated provenance statistics for anti-MAD verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceSummary {
    /// Total materialized tasks across all splits.
    pub total_tasks: usize,
    /// Number of human-verified golden tasks.
    pub human_golden_count: usize,
    /// Ratio `human_golden_count / total_tasks`.
    pub human_golden_ratio: f64,
    /// Enforced human golden floor (`>= 0.25`).
    pub min_human_golden_floor: f64,
    /// Task counts keyed by origin string.
    pub counts_by_origin: BTreeMap<String, usize>,
    /// Task counts keyed by split name.
    pub counts_by_split: BTreeMap<String, usize>,
}

/// Classification of a cross-split leakage finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakageKind {
    /// Identical canonical task ID across splits.
    ExactId,
    /// Identical canonical content digest across splits.
    ExactContent,
    /// Identical normalized prompt across splits.
    NormalizedPrompt,
    /// Identical normalized reference across splits.
    NormalizedReference,
    /// Identical structural AST fingerprint across splits.
    AstNearDuplicate,
    /// Cross-split n-gram / MinHash similarity exceeded threshold.
    MinHashNearDuplicate,
}

/// Detailed cross-split leakage violation record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeakageViolation {
    /// Leakage classification.
    pub kind: LeakageKind,
    /// First task identifier.
    pub left_id: String,
    /// Split of the first task.
    pub left_split: SplitName,
    /// Second task identifier.
    pub right_id: String,
    /// Split of the second task.
    pub right_split: SplitName,
    /// Measured similarity score (`1.0` for exact/AST matches).
    pub similarity: f64,
}

/// Summary report emitted by cross-split leakage analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeakageReport {
    /// Whether the bundle passed with zero cross-split violations.
    pub passed: bool,
    /// Count of exact ID/content/prompt/reference collisions.
    pub exact_collisions: usize,
    /// Count of MinHash / n-gram near-duplicate violations.
    pub minhash_near_duplicates: usize,
    /// Count of structural AST near-duplicate violations.
    pub ast_near_duplicates: usize,
    /// Maximum observed cross-split n-gram Jaccard similarity.
    pub observed_max_jaccard: f64,
    /// Detailed list of cross-split violations.
    pub violations: Vec<LeakageViolation>,
}

/// Optional reference to an audited Grader Soundness Report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraderSoundnessRef {
    /// SHA-256 hex digest of the soundness report.
    pub report_sha256: String,
    /// BLAKE3 hex digest of the soundness report.
    pub report_blake3: String,
    /// Audited grader kind.
    pub grader_kind: String,
    /// Whether the grader passed anti-hack fuzzing.
    pub passed: bool,
}

/// Cryptographic integrity digests for a VTB v1 bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleIntegrity {
    /// SHA-256 hex digest of the canonical manifest payload.
    pub manifest_sha256: String,
    /// BLAKE3 hex digest of the canonical manifest payload.
    pub manifest_blake3: String,
    /// BLAKE3 Merkle root over canonical task records.
    pub tasks_merkle_blake3: String,
}

/// Ed25519 signature envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSignature {
    /// Signing algorithm (`ed25519`).
    pub algorithm: String,
    /// Short BLAKE3 prefix of the public key.
    pub key_id: String,
    /// Hex-encoded 32-byte Ed25519 verifying key.
    pub public_key_hex: String,
    /// Hex-encoded 64-byte Ed25519 signature.
    pub signature_hex: String,
}

/// External streaming sidecar file reference for large VTB v1 bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TasksSidecarRef {
    /// Relative path to the sidecar file from the manifest directory.
    pub path: String,
    /// Sidecar format (`jsonl`).
    pub format: String,
    /// Number of task records in the sidecar file.
    pub task_count: usize,
    /// SHA-256 hex digest of the raw sidecar file bytes.
    pub sha256: String,
    /// BLAKE3 hex digest of the raw sidecar file bytes.
    pub blake3: String,
}

/// Signed, verifiable VTB v1 task bundle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VtbBundle {
    /// Schema version (`vtb.v1`).
    pub schema_version: String,
    /// Bundle identifier slug.
    pub bundle_id: String,
    /// Logical task suite name (e.g. `text2sql`, `code_pytest`).
    pub task_suite: String,
    /// Creation timestamp (RFC-3339 UTC).
    pub created_at: String,
    /// Splitting and leakage configuration.
    pub split_config: SplitConfig,
    /// Anti-MAD provenance accounting summary.
    pub provenance_summary: ProvenanceSummary,
    /// Cross-split leakage audit results.
    pub leakage_report: LeakageReport,
    /// Optional linked grader soundness report reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grader_soundness_ref: Option<GraderSoundnessRef>,
    /// Mapping from split name to ordered canonical task IDs.
    pub splits: BTreeMap<String, Vec<String>>,
    /// Materialized tasks across all splits (empty when `tasks_sidecar` is used).
    #[serde(default)]
    pub tasks: Vec<VtbTask>,
    /// Optional external streaming sidecar reference for large bundles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tasks_sidecar: Option<TasksSidecarRef>,
    /// Content and Merkle integrity digests.
    pub integrity: BundleIntegrity,
    /// Optional Ed25519 signature over the canonical bundle payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<BundleSignature>,
}

#[derive(Serialize)]
struct CanonicalTaskContent<'a> {
    domain: TaskDomain,
    input_context: &'a Option<Value>,
    prompt: &'a str,
    reference: &'a str,
}

/// Serialize canonical task content deterministically for content hashing.
pub fn canonical_task_content_bytes(
    domain: TaskDomain,
    prompt: &str,
    input_context: &Option<Value>,
    reference: &str,
) -> Result<Vec<u8>, HardgroundError> {
    let payload = CanonicalTaskContent {
        domain,
        input_context,
        prompt,
        reference,
    };
    Ok(serde_json::to_vec(&payload)?)
}

/// Return true if a task satisfies the immutable human golden provenance criteria.
pub fn is_human_golden(provenance: &TaskProvenance) -> bool {
    provenance.origin == TaskOrigin::HumanGolden && provenance.human_verified
}

/// Compute `blake3_hex` of a serialized canonical task record for Merkle leaf hashing.
pub fn task_merkle_leaf_bytes(task: &VtbTask) -> Result<Vec<u8>, HardgroundError> {
    Ok(serde_json::to_vec(task)?)
}

/// Compute `sha256_hex` and `blake3_hex` over canonical task content.
pub fn content_hashes(
    domain: TaskDomain,
    prompt: &str,
    input_context: &Option<Value>,
    reference: &str,
) -> Result<(String, String), HardgroundError> {
    let bytes = canonical_task_content_bytes(domain, prompt, input_context, reference)?;
    Ok((sha256_hex(&bytes), blake3_hex(&bytes)))
}
