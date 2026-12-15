//! Frontier curriculum synthesis (`AZR` and `STP` adapters).

pub mod azr;
pub mod stp;

pub use azr::{AzrConfig, synthesize_azr_triplets};
pub use stp::{
    FrontierBandSummary, RolloutRecord, StpConfig, StpIngestionResult, ingest_stp_failures,
    parse_runner_rollouts_jsonl,
};
