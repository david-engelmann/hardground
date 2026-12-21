//! Open exporters for `Durer`, `verl`, `TRL`, and `JSONL`.

pub mod durer;
pub mod jsonl;
pub mod trl;
pub mod verl;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::HardgroundError;
use crate::schema::VtbBundle;

/// Supported open export targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// Durer-compatible `split_manifest.json` plus aligned `train_pool.jsonl` / `test_pool.jsonl`.
    Durer,
    /// `verl`-compatible Parquet shards (`train.parquet`, `val.parquet`, `anchor.parquet`, `test.parquet`).
    Verl,
    /// `TRL` / Hugging Face Datasets JSONL splits plus `dataset_infos.json`.
    Trl,
    /// Standard split-partitioned JSONL files plus `manifest.vtb.json`.
    Jsonl,
}

impl ExportFormat {
    /// Parse an export format name (`durer`, `verl`, `trl`, `jsonl`).
    pub fn parse(s: &str) -> Result<Self, HardgroundError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "durer" => Ok(Self::Durer),
            "verl" | "parquet" => Ok(Self::Verl),
            "trl" | "hf" => Ok(Self::Trl),
            "jsonl" => Ok(Self::Jsonl),
            other => Err(HardgroundError::InvalidInput(format!(
                "unsupported export format '{other}', expected one of: durer, verl, trl, jsonl"
            ))),
        }
    }
}

/// Summary returned after exporting a `VtbBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSummary {
    /// Export format identifier.
    pub format: ExportFormat,
    /// Destination directory.
    pub out_dir: String,
    /// Files written inside `out_dir`.
    pub files_written: Vec<String>,
    /// Row counts per split.
    pub counts_by_split: BTreeMap<String, usize>,
    /// Optional pinned evaluation cone BLAKE3 digest (populated for `durer` exports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eval_cone_blake3: Option<String>,
}

/// Export a `VtbBundle` to `out_dir` in the requested open format.
pub fn export_bundle(
    bundle: &VtbBundle,
    format: ExportFormat,
    out_dir: &Path,
) -> Result<ExportSummary, HardgroundError> {
    match format {
        ExportFormat::Durer => durer::export_durer(bundle, out_dir),
        ExportFormat::Verl => verl::export_verl(bundle, out_dir),
        ExportFormat::Trl => trl::export_trl(bundle, out_dir),
        ExportFormat::Jsonl => jsonl::export_jsonl(bundle, out_dir),
    }
}

pub(crate) fn path_to_string(p: &Path) -> String {
    let pb: PathBuf = p.to_path_buf();
    pb.to_string_lossy().into_owned()
}
