//! `TRL` and Hugging Face Datasets exporter.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::json;

use crate::digest::sha256_hex;
use crate::error::HardgroundError;
use crate::export::{ExportFormat, ExportSummary, path_to_string};
use crate::schema::{SPLIT_NAMES, VtbBundle, VtbTask};

/// Export `bundle` as `TRL` / Hugging Face Datasets JSONL files plus `dataset_infos.json`.
pub fn export_trl(bundle: &VtbBundle, out_dir: &Path) -> Result<ExportSummary, HardgroundError> {
    fs::create_dir_all(out_dir)?;

    let mut by_split: BTreeMap<&str, Vec<&VtbTask>> = BTreeMap::new();
    for name in SPLIT_NAMES {
        by_split.insert(name, Vec::new());
    }
    for task in &bundle.tasks {
        by_split
            .get_mut(task.split.as_str())
            .expect("split key")
            .push(task);
    }

    let mut files_written = Vec::new();
    let mut counts_by_split = BTreeMap::new();
    let mut splits_meta = BTreeMap::new();

    for split_name in SPLIT_NAMES {
        let rows = &by_split[split_name];
        let filename = format!("{split_name}.jsonl");
        let path = out_dir.join(&filename);
        let mut buf = String::new();
        for task in rows {
            let record = json!({
                "task_id": task.id,
                "split": task.split.as_str(),
                "domain": task.domain.as_str(),
                "prompt": task.prompt,
                "solution": task.reference,
                "input_context": task.input_context,
                "origin": task.provenance.origin.as_str(),
                "human_verified": task.provenance.human_verified,
                "grader": task.grader,
                "digests": {
                    "content_sha256": task.digests.content_sha256,
                    "content_blake3": task.digests.content_blake3,
                }
            });
            buf.push_str(&serde_json::to_string(&record)?);
            buf.push('\n');
        }
        fs::write(&path, buf.as_bytes())?;
        files_written.push(path_to_string(&path));
        counts_by_split.insert(split_name.to_string(), rows.len());
        splits_meta.insert(
            split_name.to_string(),
            json!({
                "name": split_name,
                "filename": filename,
                "num_examples": rows.len(),
                "num_bytes": buf.len(),
                "sha256": sha256_hex(buf.as_bytes()),
            }),
        );
    }

    let infos_path = out_dir.join("dataset_infos.json");
    let infos = json!({
        "bundle_id": bundle.bundle_id,
        "task_suite": bundle.task_suite,
        "schema_version": bundle.schema_version,
        "features": {
            "task_id": "string",
            "split": "string",
            "domain": "string",
            "prompt": "string",
            "solution": "string",
            "origin": "string",
            "human_verified": "bool"
        },
        "splits": splits_meta,
        "bundle_manifest_sha256": bundle.integrity.manifest_sha256,
        "bundle_manifest_blake3": bundle.integrity.manifest_blake3,
    });
    let mut infos_body = serde_json::to_string_pretty(&infos)?;
    infos_body.push('\n');
    fs::write(&infos_path, infos_body.as_bytes())?;
    files_written.push(path_to_string(&infos_path));

    Ok(ExportSummary {
        format: ExportFormat::Trl,
        out_dir: path_to_string(out_dir),
        files_written,
        counts_by_split,
        eval_cone_blake3: None,
    })
}
