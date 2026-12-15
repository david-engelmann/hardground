//! Error types for `hardground-core`.

use thiserror::Error;

/// Unified error type returned by `hardground-core` operations.
#[derive(Debug, Error)]
pub enum HardgroundError {
    /// Input parameters or task payload failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Cross-split exact or near-duplicate leakage was detected.
    #[error("split leakage detected: {0}")]
    LeakageDetected(String),

    /// Human golden provenance ratio fell below the required floor.
    #[error("human golden floor violation: {0}")]
    HumanFloorViolation(String),

    /// Content digest or Merkle root verification failed.
    #[error("integrity mismatch: {0}")]
    IntegrityMismatch(String),

    /// Ed25519 key or signature validation failed.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// Required file or artifact was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Filesystem I/O failure.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Parquet or Arrow export failure.
    #[error("parquet export error: {0}")]
    Parquet(String),
}
