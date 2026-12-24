//! Unit and integration tests for v1.1.0 core features:
//! CSV & Parquet importers, `read_tasks_parquet`, `diff_bundles`, `diff_eval_cones`,
//! and Markdown/HTML5 `render_audit_report`.

use std::collections::BTreeMap;
use std::fs::File;
use std::sync::Arc;

use arrow_array::builder::{ListBuilder, StringBuilder};
use arrow_array::{ArrayRef, Int64Array, ListArray, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use hardground_core::{
    AuditReportInputs, GraderSpec, ImportPreset, ReportFormat, SplitConfig, TaskDomain, TaskInput,
    TaskOrigin, TaskProvenance, build_eval_cone, build_vtb_bundle, diff_bundles, diff_eval_cones,
    import_preset_csv, import_preset_parquet, parse_csv_records, read_tasks_parquet,
    render_audit_report,
};
use parquet::arrow::ArrowWriter;
use serde_json::json;
use tempfile::tempdir;

fn make_sql_task(id: &str, prompt: &str, reference: &str, human: bool) -> TaskInput {
    TaskInput {
        id: Some(id.to_string()),
        domain: TaskDomain::Sql,
        prompt: prompt.to_string(),
        input_context: None,
        reference: reference.to_string(),
        grader: GraderSpec::new("sql", "expected=42", 1000),
        provenance: TaskProvenance {
            origin: if human {
                TaskOrigin::HumanGolden
            } else {
                TaskOrigin::SyntheticAzr
            },
            human_verified: human,
            source_uri: "hardground://test/v1_1".to_string(),
            license: "Apache-2.0".to_string(),
            regime: None,
            solve_rate_estimate: None,
        },
    }
}

#[test]
fn csv_parser_and_importers_handle_quotes_and_newlines() {
    let raw = "\u{feff}question,answer\n\"What is 2+2, really?\",\"Line 1\n\"\"quoted\"\" #### 4\"\n\"6*7?\",\"#### 42\"\n";
    let recs = parse_csv_records(raw).unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0]["question"], "What is 2+2, really?");
    let tasks = import_preset_csv(ImportPreset::Gsm8k, raw, "csv://gsm8k", "MIT", true).unwrap();
    assert_eq!(tasks.len(), 2);
    assert_eq!(tasks[0].reference, "4");
    assert_eq!(tasks[1].reference, "42");
    assert_eq!(tasks[0].domain, TaskDomain::Math);
}

#[test]
fn parquet_preset_import_and_read_tasks_parquet_roundtrip() {
    let dir = tempdir().unwrap();

    // 1. MBPP Parquet file with List<Utf8> test_list and Int64 task_id
    let mbpp_path = dir.path().join("mbpp.parquet");
    let mut list_builder = ListBuilder::new(StringBuilder::new());
    list_builder.values().append_value("assert add(1, 2) == 3");
    list_builder.append(true);
    let test_list_arr: ListArray = list_builder.finish();
    let schema = Arc::new(Schema::new(vec![
        Field::new("task_id", DataType::Int64, false),
        Field::new("text", DataType::Utf8, false),
        Field::new("code", DataType::Utf8, false),
        Field::new(
            "test_list",
            DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
            false,
        ),
    ]));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![7i64])) as ArrayRef,
            Arc::new(StringArray::from(vec!["Add two ints"])) as ArrayRef,
            Arc::new(StringArray::from(vec!["def add(a, b): return a + b"])) as ArrayRef,
            Arc::new(test_list_arr) as ArrayRef,
        ],
    )
    .unwrap();
    let mut writer = ArrowWriter::try_new(File::create(&mbpp_path).unwrap(), schema, None).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();

    let imported =
        import_preset_parquet(ImportPreset::Mbpp, &mbpp_path, "pq://mbpp", "CC-BY", true).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].id.as_deref(), Some("mbpp:7"));
    assert_eq!(imported[0].domain, TaskDomain::Python);

    // 2. Direct TaskInput Parquet file with JSON-serialized object columns
    let tasks_path = dir.path().join("tasks.parquet");
    let t_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Utf8, false),
        Field::new("domain", DataType::Utf8, false),
        Field::new("prompt", DataType::Utf8, false),
        Field::new("input_context", DataType::Utf8, true),
        Field::new("reference", DataType::Utf8, false),
        Field::new("grader", DataType::Utf8, false),
        Field::new("provenance", DataType::Utf8, false),
    ]));
    let grader_json =
        serde_json::to_string(&GraderSpec::new("sql", "sqlite_readonly", 1500)).unwrap();
    let prov_json = serde_json::to_string(&TaskProvenance {
        origin: TaskOrigin::HumanGolden,
        human_verified: true,
        source_uri: "pq://tasks".to_string(),
        license: "Apache-2.0".to_string(),
        regime: None,
        solve_rate_estimate: None,
    })
    .unwrap();
    let t_batch = RecordBatch::try_new(
        t_schema.clone(),
        vec![
            Arc::new(StringArray::from(vec!["pq_1"])) as ArrayRef,
            Arc::new(StringArray::from(vec!["sql"])) as ArrayRef,
            Arc::new(StringArray::from(vec!["Select active rows"])) as ArrayRef,
            Arc::new(StringArray::from(vec![
                json!({"schema": "CREATE TABLE x(id INT);"}).to_string(),
            ])) as ArrayRef,
            Arc::new(StringArray::from(vec!["SELECT id FROM x"])) as ArrayRef,
            Arc::new(StringArray::from(vec![grader_json])) as ArrayRef,
            Arc::new(StringArray::from(vec![prov_json])) as ArrayRef,
        ],
    )
    .unwrap();
    let mut tw = ArrowWriter::try_new(File::create(&tasks_path).unwrap(), t_schema, None).unwrap();
    tw.write(&t_batch).unwrap();
    tw.close().unwrap();

    let tasks = read_tasks_parquet(&tasks_path).unwrap();
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].id.as_deref(), Some("pq_1"));
    assert_eq!(tasks[0].domain, TaskDomain::Sql);
}

#[test]
fn diff_bundles_cones_and_render_markdown_html_reports() {
    let train_queries = [
        "SELECT SUM(val_0) FROM ledger_0 WHERE code_0 = 'alpha_0';",
        "SELECT COUNT(val_1), val_1 FROM ledger_1 WHERE code_1 = 'alpha_1' GROUP BY val_1;",
        "SELECT val_2 + 1 FROM ledger_2 WHERE code_2 = 'alpha_2' ORDER BY val_2 DESC;",
        "SELECT AVG(val_3) FROM ledger_3 WHERE code_3 = 'alpha_3' AND val_3 > 10;",
        "SELECT MAX(val_4), MIN(val_4) FROM ledger_4 WHERE code_4 = 'alpha_4';",
        "SELECT val_5 FROM ledger_5 WHERE code_5 IN ('alpha_5', 'beta_5') LIMIT 5;",
    ];
    let test_queries = [
        "SELECT COUNT(pk_0) FROM vault_0 WHERE region_0 = 'zeta_0' AND pk_0 > 0;",
        "SELECT pk_1, SUM(pk_1) FROM vault_1 WHERE region_1 = 'zeta_1' GROUP BY pk_1 ORDER BY pk_1;",
    ];
    let train_a: Vec<TaskInput> = (0..6)
        .map(|i| {
            make_sql_task(
                &format!("tr_{i}"),
                &format!("Diff test train {i} metric on ledger_{i}."),
                train_queries[i],
                true,
            )
        })
        .collect();
    let test_a: Vec<TaskInput> = (0..2)
        .map(|i| {
            make_sql_task(
                &format!("te_{i}"),
                &format!("Diff test holdout {i} metric on vault_{i}."),
                test_queries[i],
                true,
            )
        })
        .collect();
    let cfg = SplitConfig {
        seed: 0,
        dev_size: 1,
        anchor_size: 1,
        max_cross_split_jaccard: 0.85,
        ..SplitConfig::default()
    };
    let b1 = build_vtb_bundle("b1", "suite", &train_a, &test_a, &cfg, None).unwrap();
    let same = diff_bundles(&b1, &b1);
    assert!(same.identical);
    assert!(same.drift_reasons.is_empty());

    let mut train_b = train_a.clone();
    train_b[0].prompt = "Modified diff test train 0 prompt with new requirement.".to_string();
    train_b.push(make_sql_task(
        "tr_extra",
        "Brand new distinct cohort analysis task on archive_99.",
        "SELECT DISTINCT cohort_99, COUNT(uid_99) FROM archive_99 WHERE active_99 = 1 GROUP BY cohort_99;",
        false,
    ));
    let b2 = build_vtb_bundle("b2", "suite", &train_b, &test_a, &cfg, None).unwrap();
    let drifted = diff_bundles(&b1, &b2);
    assert!(!drifted.identical);
    assert_eq!(drifted.total_tasks_delta, 1);
    assert!(drifted.added_task_ids.contains(&"tr_extra".to_string()));
    assert!(drifted.modified_task_ids.contains(&"tr_0".to_string()));

    let c1 = build_eval_cone(
        &b1,
        &b1.integrity.manifest_sha256,
        BTreeMap::from([("worlds".to_string(), json!(8))]),
        BTreeMap::new(),
    )
    .unwrap();
    let c2 = build_eval_cone(
        &b1,
        &b1.integrity.manifest_sha256,
        BTreeMap::from([("worlds".to_string(), json!(4))]),
        BTreeMap::new(),
    )
    .unwrap();
    assert!(diff_eval_cones(&c1, &c1).identical);
    let cdiff = diff_eval_cones(&c1, &c2);
    assert!(!cdiff.identical);
    assert_eq!(cdiff.changes[0].field, "eval_config.worlds");

    let inputs = AuditReportInputs {
        title: Some("CI Audit <test>"),
        bundle: Some(&b1),
        eval_cone: Some(&c1),
        bundle_diff: Some(&drifted),
        cone_diff: Some(&cdiff),
        ..AuditReportInputs::default()
    };
    let md = render_audit_report(&inputs, ReportFormat::Markdown);
    assert!(md.is_ascii());
    assert!(md.contains("# CI Audit <test>"));
    assert!(md.contains("[DRIFT]"));
    assert!(md.contains("eval_config.worlds"));

    let html = render_audit_report(&inputs, ReportFormat::Html);
    assert!(html.is_ascii());
    assert!(html.contains("&lt;test&gt;"));
    assert!(!html.contains("<script"));
}
