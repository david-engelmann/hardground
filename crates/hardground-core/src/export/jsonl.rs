//! Standard split-partitioned JSONL exporter.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::error::HardgroundError;
use crate::export::{ExportFormat, ExportSummary, path_to_string};
use crate::schema::{SPLIT_NAMES, VtbBundle, VtbTask};
use crate::splits::write_vtb_bundle;

/// Export `bundle` to `{train,dev,anchor,test}.jsonl` plus `manifest.vtb.json`.
pub fn export_jsonl(bundle: &VtbBundle, out_dir: &Path) -> Result<ExportSummary, HardgroundError> {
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
    for split_name in SPLIT_NAMES {
        let rows = &by_split[split_name];
        let path = out_dir.join(format!("{split_name}.jsonl"));
        let mut buf = String::new();
        for task in rows {
            buf.push_str(&serde_json::to_string(task)?);
            buf.push('\n');
        }
        fs::write(&path, buf.as_bytes())?;
        files_written.push(path_to_string(&path));
        counts_by_split.insert(split_name.to_string(), rows.len());
    }

    let manifest_path = out_dir.join("manifest.vtb.json");
    write_vtb_bundle(bundle, &manifest_path)?;
    files_written.push(path_to_string(&manifest_path));

    Ok(ExportSummary {
        format: ExportFormat::Jsonl,
        out_dir: path_to_string(out_dir),
        files_written,
        counts_by_split,
        eval_cone_blake3: None,
    })
}
