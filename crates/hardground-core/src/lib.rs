//! Core VTB v1 verifiable task bundles, anti-leakage auditing, Ed25519 signing,
//! AZR/STP frontier curriculum synthesis, and open exporters for `hardground`.
//!
//! # Example
//!
//! ```rust
//! use hardground_core::{TaskDomain, ast_fingerprint, blake3_hex, ngram_jaccard, sha256_hex};
//!
//! assert_eq!(sha256_hex(b"abc").len(), 64);
//! assert_eq!(blake3_hex(b"abc").len(), 64);
//!
//! let fp_a = ast_fingerprint(TaskDomain::Python, "def add(x, y): return x + y");
//! let fp_b = ast_fingerprint(TaskDomain::Python, "def sum_pair(a, b): return a + b");
//! assert_eq!(fp_a, fp_b);
//! assert!(ngram_jaccard("hello world", "completely different", 5) < 0.5);
//! ```

pub mod attestation;
pub mod crypto;
pub mod curriculum;
pub mod decontam;
pub mod diff;
pub mod digest;
pub mod error;
pub mod eval_cone;
pub mod export;
pub mod gate;
pub mod importers;
pub mod leakage;
pub mod quarantine;
pub mod report;
pub mod retention;
pub mod schema;
pub mod splits;
pub mod stats;

pub use attestation::{
    DSSE_PAYLOAD_TYPE, DsseEnvelope, DsseSignature, HARDGROUND_PREDICATE_TYPE,
    IN_TOTO_STATEMENT_TYPE, InTotoStatement, InTotoSubject, base64_decode, base64_encode,
    create_dsse_attestation, dsse_pae, verify_dsse_attestation,
};
pub use diff::{
    BUNDLE_DIFF_SCHEMA, BundleDiffReport, CONE_DIFF_SCHEMA, EvalConeDiffReport, FieldChange,
    SplitMove, diff_bundles, diff_eval_cones,
};
pub use eval_cone::{
    EVAL_CONE_FILENAME, EVAL_CONE_SCHEMA, EvalCone, build_eval_cone, compute_test_rows_blake3,
    pin_eval_cone, verify_eval_cone,
};
pub use importers::{
    ImportPreset, import_preset_csv, import_preset_jsonl, import_preset_parquet, parse_csv_records,
    read_parquet_records, read_tasks_parquet,
};
pub use quarantine::{
    QUARANTINE_DOMAIN, QUARANTINE_SCHEMA, ReferenceQuarantine, build_reference_quarantine,
    filter_quarantined_tasks, load_reference_quarantine, row_key, verify_reference_quarantine,
};
pub use report::{AuditReportInputs, ReportFormat, render_audit_report};
pub use retention::{
    DEFAULT_ALPHA, DEFAULT_MAX_DROP, RETENTION_BATTERY_SCHEMA, RETENTION_REPORT_SCHEMA,
    RetentionBatteryReport, RetentionConfig, RetentionReport, alpha_from_z_loss,
    evaluate_retention_battery, evaluate_retention_jsonl, evaluate_retention_pairs,
    parse_retention_rows_jsonl, sign_test_p_loss,
};
pub use stats::{
    DEFAULT_EVALUE_ALPHA, DEFAULT_KL_BUDGET, DEFAULT_MIN_PROMOTION_N, EValueReport,
    PROMOTION_REPORT_SCHEMA, PromotionConfig, PromotionReport, SequentialEProcessReport,
    evaluate_promotion_jsonl, exact_mcnemar_pvalue, paired_e_value, paired_z_score,
    sequential_e_process, stouffer_combined_z,
};

pub use decontam::{
    BenchmarkItem, DECONTAM_REPORT_DOMAIN, DECONTAM_REPORT_SCHEMA, DecontamConfig, DecontamMatch,
    DecontaminationReport, decontaminate_bundle, decontaminate_tasks, parse_benchmark_jsonl,
    verify_decontam_report,
};
pub use gate::{
    GATE_REPORT_DOMAIN, GATE_REPORT_SCHEMA, GateCheckResult, GatePolicy, PreLoopGateReport,
    attach_grader_soundness_ref, evaluate_pre_loop_gate, verify_gate_report,
    verify_grader_report_json,
};

pub use crypto::{
    VTB_SIGN_DOMAIN, generate_signing_key, key_id_from_verifying_key, read_public_key_file,
    read_secret_key_file, sign_domain_message, sign_vtb_bundle, signing_key_from_hex,
    verify_domain_message, verify_vtb_bundle_signature, verifying_key_from_hex,
    write_public_key_file, write_secret_key_file,
};
pub use curriculum::{
    AzrConfig, RolloutRecord, StpConfig, StpIngestionResult, ingest_stp_failures,
    synthesize_azr_triplets,
};
pub use digest::{blake3_hex, merkle_root_blake3, sha256_hex};
pub use error::HardgroundError;
pub use export::{
    ExportFormat, ExportSummary,
    durer::{
        DurerExportOptions, DurerSplitManifest, SEALED_EXAM_FILENAME, SealedExamMetadata,
        TEST_SLICES_FILENAME, TestSliceClaim, build_durer_split_manifest, claim_test_slice,
        export_durer, export_durer_with_options, read_test_slice_ledger,
    },
    export_bundle,
    jsonl::export_jsonl,
    trl::export_trl,
    verl::export_verl,
};
pub use leakage::{
    ast_fingerprint, check_bundle_leakage, compute_minhash, minhash_jaccard, ngram_jaccard,
    normalize_text,
};
pub use schema::{
    BundleIntegrity, BundleSignature, CurriculumRegime, GraderSoundnessRef, GraderSpec,
    LeakageKind, LeakageReport, LeakageViolation, MIN_HUMAN_GOLDEN_FLOOR, ProvenanceSummary,
    SPLIT_NAMES, SplitConfig, SplitName, TaskDigests, TaskDomain, TaskInput, TaskOrigin,
    TaskProvenance, TasksSidecarRef, VTB_SCHEMA_VERSION, VtbBundle, VtbTask,
};
pub use splits::{
    PartitionedIndices, build_vtb_bundle, load_vtb_bundle, load_vtb_bundle_resolved,
    partition_indices, splitmix64, verify_vtb_bundle, verify_vtb_bundle_path, write_vtb_bundle,
    write_vtb_bundle_sidecar,
};
