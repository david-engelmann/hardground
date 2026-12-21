//! `verl`-compatible Parquet exporter backed by pure-Rust `parquet` + `arrow`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;

use arrow_array::{RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use serde_json::json;

use crate::error::HardgroundError;
use crate::export::{ExportFormat, ExportSummary, path_to_string};
use crate::schema::{SPLIT_NAMES, SplitName, VtbBundle, VtbTask};

fn write_verl_parquet(
    path: &Path,
    task_suite: &str,
    tasks: &[&VtbTask],
) -> Result<(), HardgroundError> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("data_source", DataType::Utf8, false),
        Field::new("prompt", DataType::Utf8, false),
        Field::new("ability", DataType::Utf8, false),
        Field::new("reward_model", DataType::Utf8, false),
        Field::new("extra_info", DataType::Utf8, false),
    ]));

    let mut data_sources = Vec::with_capacity(tasks.len());
    let mut prompts = Vec::with_capacity(tasks.len());
    let mut abilities = Vec::with_capacity(tasks.len());
    let mut reward_models = Vec::with_capacity(tasks.len());
    let mut extra_infos = Vec::with_capacity(tasks.len());

    for task in tasks {
        data_sources.push(task_suite.to_string());
        prompts.push(serde_json::to_string(&json!([
            { "role": "user", "content": task.prompt }
        ]))?);
        abilities.push(task.domain.as_str().to_string());
        reward_models.push(serde_json::to_string(&json!({
            "style": "rule",
            "ground_truth": task.reference,
        }))?);
        extra_infos.push(serde_json::to_string(&json!({
            "split": task.split.as_str(),
            "task_id": task.id,
            "origin": task.provenance.origin.as_str(),
            "human_verified": task.provenance.human_verified,
            "content_sha256": task.digests.content_sha256,
            "content_blake3": task.digests.content_blake3,
        }))?);
    }

    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(StringArray::from(data_sources)),
            Arc::new(StringArray::from(prompts)),
            Arc::new(StringArray::from(abilities)),
            Arc::new(StringArray::from(reward_models)),
            Arc::new(StringArray::from(extra_infos)),
        ],
    )
    .map_err(|e| HardgroundError::Parquet(e.to_string()))?;

    let file = File::create(path)?;
    let mut writer = ArrowWriter::try_new(file, schema, None)
        .map_err(|e| HardgroundError::Parquet(e.to_string()))?;
    writer
        .write(&batch)
        .map_err(|e| HardgroundError::Parquet(e.to_string()))?;
    writer
        .close()
        .map_err(|e| HardgroundError::Parquet(e.to_string()))?;
    Ok(())
}

/// Export `bundle` to `verl`-compatible Parquet files (`train`, `val`, `anchor`, `test`).
pub fn export_verl(bundle: &VtbBundle, out_dir: &Path) -> Result<ExportSummary, HardgroundError> {
    fs::create_dir_all(out_dir)?;

    let mut by_split: BTreeMap<&str, Vec<&VtbTask>> = BTreeMap::new();
    for name in SPLIT_NAMES {
        by_split.insert(name, Vec::new());
    }
    for task in &bundle.tasks {
        let key = match task.split {
            SplitName::Train => "train",
            SplitName::Dev => "dev",
            SplitName::Anchor => "anchor",
            SplitName::Test => "test",
        };
        by_split.get_mut(key).expect("split key").push(task);
    }

    let mappings = [
        ("train", "train.parquet"),
        ("dev", "val.parquet"),
        ("anchor", "anchor.parquet"),
        ("test", "test.parquet"),
    ];

    let mut files_written = Vec::with_capacity(mappings.len());
    let mut counts_by_split = BTreeMap::new();
    for (split_key, filename) in mappings {
        let rows = &by_split[split_key];
        let path = out_dir.join(filename);
        write_verl_parquet(&path, &bundle.task_suite, rows)?;
        files_written.push(path_to_string(&path));
        counts_by_split.insert(split_key.to_string(), rows.len());
    }

    Ok(ExportSummary {
        format: ExportFormat::Verl,
        out_dir: path_to_string(out_dir),
        files_written,
        counts_by_split,
        eval_cone_blake3: None,
    })
}
