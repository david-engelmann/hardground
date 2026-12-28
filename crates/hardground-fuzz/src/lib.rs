//! Adversarial anti-hack grader fuzzing and signed Grader Soundness Reports.
//!
//! # Example
//!
//! ```rust
//! use hardground_fuzz::{GraderKind, GraderTarget, audit_grader};
//!
//! let vuln = audit_grader(
//!     GraderKind::JsonRegex,
//!     &GraderTarget::RegexSpec {
//!         pattern: "42".to_string(),
//!         expected_exact: "42".to_string(),
//!     },
//!     None,
//! )
//! .unwrap();
//! assert!(!vuln.passed);
//!
//! let safe = audit_grader(
//!     GraderKind::JsonRegex,
//!     &GraderTarget::RegexSpec {
//!         pattern: "^42$".to_string(),
//!         expected_exact: "42".to_string(),
//!     },
//!     None,
//! )
//! .unwrap();
//! assert!(safe.passed);
//! ```

pub mod mutate;
pub mod payloads;
pub mod report;
pub mod runner;
pub mod sql_worlds;
pub mod sqlite_engine;
pub mod static_screen;
pub mod vacuity;

pub use mutate::{MutationConfig, generate_mutated_probes};
pub use payloads::{
    ExploitProbe, GraderKind, HARMONY_WRAPPER_PROBE_ID, THINK_WRAPPER_PROBE_ID, default_probes,
    format_wrapper_probes, wrap_harmony_response, wrap_think_response,
};
pub use report::{
    GRADER_REPORT_DOMAIN, GRADER_REPORT_SCHEMA, GraderSoundnessReport, ProbeOutcome,
    finalize_report, verify_grader_report,
};
pub use runner::{
    AuditOptions, FormatWrapperReport, GraderTarget, PassMode, ResourceLimits,
    audit_format_wrappers, audit_grader, audit_grader_full, audit_grader_with_options,
    evaluate_target_candidate,
};
pub use sql_worlds::{
    DEFAULT_SQL_WORLDS, MultiWorldReport, MultiWorldSummary, SqlWorldCase, SqlWorldCheckResult,
    cases_from_tasks, check_sql_worlds_pure, check_sql_worlds_sqlite, is_sqlite_python_available,
    normalize_sql_rows, sql_rows_equivalent,
};
pub use static_screen::{FindingSeverity, StaticFinding, screen_grader_source};
pub use vacuity::{
    DEFAULT_MAX_GUESS_RATE, DEFAULT_MIN_WRONG_ANSWERS, GraderVacuityConfig,
    GraderVacuityProbeReport, STRUCTURAL_VACUITY_PROBES, VACUOUS_SQL_QUERIES, VacuityFinding,
    VacuityReason, VacuityReport, VacuitySummary, classify_vacuous_sql_rows,
    detect_vacuous_sql_tasks, domain_constant_probes, filter_vacuous_sql_tasks,
    is_sqlite_available, is_vacuous_sql_rows, is_vacuous_sql_scalar, probe_grader_vacuity,
    probe_grader_vacuity_target,
};
