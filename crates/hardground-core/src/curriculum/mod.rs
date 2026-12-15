//! Frontier curriculum synthesis (`AZR` and `STP` adapters).

pub mod azr;
pub mod stp;

pub use azr::{AzrConfig, synthesize_azr_triplets};
pub use stp::{RolloutRecord, StpConfig, StpIngestionResult, ingest_stp_failures};
