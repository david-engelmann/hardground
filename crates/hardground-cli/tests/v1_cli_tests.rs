//! End-to-end tests for v1.0.0 CLI subcommands.

use std::fs;
use std::process::Command;

use hardground_core::{GraderSpec, TaskDomain, TaskInput, TaskOrigin, TaskProvenance, row_key};
use serde_json::Value;
use tempfile::tempdir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_hardground")
}

fn sql_task(id: &str, prompt: &str, reference: &str, sql_ctx: &str, human: bool) -> TaskInput {
    TaskInput {
        id: Some(id.to_string()),
        domain: TaskDomain::Sql,
        prompt: prompt.to_string(),
        input_context: Some(serde_json::json!({
            "sql_context": sql_ctx,
            "reference_sql": reference,
        })),
        reference: reference.to_string(),
        grader: GraderSpec::new("sql", "sqlite_readonly", 1000),
        provenance: TaskProvenance {
            origin: if human {
                TaskOrigin::HumanGolden
            } else {
                TaskOrigin::SyntheticAzr
            },
            human_verified: human,
            source_uri: "hardground://cli_v1".to_string(),
            license: "Apache-2.0".to_string(),
            regime: None,
            solve_rate_estimate: None,
        },
    }
}

fn write_jsonl(path: &std::path::Path, rows: &[TaskInput]) {
    let mut s = String::new();
    for r in rows {
        s.push_str(&serde_json::to_string(r).unwrap());
        s.push('\n');
    }
    fs::write(path, s).unwrap();
}

#[test]
fn cli_v1_end_to_end_quarantine_build_inspect_attest_and_verify() {
    let dir = tempdir().unwrap();
    let sk = dir.path().join("sk.hex");
    let pk = dir.path().join("pk.hex");
    let status = Command::new(bin())
        .args([
            "keygen",
            "--out-secret",
            sk.to_str().unwrap(),
            "--out-public",
            pk.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let ctx_a = "CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER); INSERT INTO accounts VALUES (1, 120), (2, 180), (3, 240);";
    let bad = sql_task(
        "bad_ref",
        "Bad reference query that should be quarantined.",
        "SELECT id, balance FROM accounts WHERE balance > 150",
        ctx_a,
        false,
    );
    let keys_file = dir.path().join("bad_keys.txt");
    fs::write(
        &keys_file,
        format!("{}\n", row_key(&bad.prompt, &bad.reference)),
    )
    .unwrap();

    let q_file = dir.path().join("quarantine.json");
    let out = Command::new(bin())
        .args([
            "quarantine",
            "build",
            "--task-suite",
            "sql_v1",
            "--reason",
            "ref_audit",
            "--keys",
            keys_file.to_str().unwrap(),
            "--signing-key",
            sk.to_str().unwrap(),
            "--out",
            q_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin())
        .args([
            "quarantine",
            "verify",
            "--manifest",
            q_file.to_str().unwrap(),
            "--public-key",
            pk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let train_templates = [
        "SELECT id, metric_0 FROM tbl_0 WHERE metric_0 BETWEEN 100 AND 300",
        "SELECT id, metric_1, metric_1 + 1 FROM tbl_1 WHERE metric_1 >= 120",
        "SELECT id, metric_2 FROM tbl_2 WHERE metric_2 > 100 ORDER BY metric_2 DESC",
        "SELECT id, SUM(metric_3) FROM tbl_3 WHERE metric_3 >= 100 GROUP BY id",
        "SELECT id, metric_4 FROM tbl_4 WHERE metric_4 IN (120, 180, 240)",
        "SELECT id, COUNT(metric_5), metric_5 FROM tbl_5 WHERE metric_5 != 0 GROUP BY id LIMIT 3",
    ];
    let mut train_rows: Vec<TaskInput> = (0..6)
        .map(|i| {
            let tbl = format!("tbl_{i}");
            let col = format!("metric_{i}");
            let ctx = format!(
                "CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, {col} INTEGER); INSERT INTO {tbl} VALUES (1, 120), (2, 180), (3, 240);"
            );
            sql_task(
                &format!("tr_{i}"),
                &format!("Query alpha_{i} over {tbl} computing {col} records above 100."),
                train_templates[i],
                &ctx,
                true,
            )
        })
        .collect();
    train_rows.push(bad);
    let test_templates = [
        "SELECT id, score_0 FROM vault_0 WHERE score_0 > 100 AND score_0 < 500 ORDER BY id ASC",
        "SELECT id, score_1 * 2 FROM vault_1 WHERE score_1 >= 110 LIMIT 5",
    ];
    let test_rows: Vec<TaskInput> = (0..2)
        .map(|i| {
            let tbl = format!("vault_{i}");
            let col = format!("score_{i}");
            let ctx = format!(
                "CREATE TABLE {tbl} (id INTEGER PRIMARY KEY, {col} INTEGER); INSERT INTO {tbl} VALUES (1, 110), (2, 190), (3, 260);"
            );
            sql_task(
                &format!("te_{i}"),
                &format!("Holdout omega_{i} inspecting {tbl} column {col} strictly above 100."),
                test_templates[i],
                &ctx,
                true,
            )
        })
        .collect();

    let train_path = dir.path().join("train.jsonl");
    let test_path = dir.path().join("test.jsonl");
    write_jsonl(&train_path, &train_rows);
    write_jsonl(&test_path, &test_rows);

    let bundle_path = dir.path().join("bundle.json");
    let out = Command::new(bin())
        .args([
            "build",
            "--train",
            train_path.to_str().unwrap(),
            "--test",
            test_path.to_str().unwrap(),
            "--bundle-id",
            "cli-v1",
            "--task-suite",
            "sql_v1",
            "--dev-size",
            "1",
            "--anchor-size",
            "1",
            "--max-jaccard",
            "0.85",
            "--drop-vacuous",
            "--quarantine",
            q_file.to_str().unwrap(),
            "--quarantine-pub-key",
            pk.to_str().unwrap(),
            "--signing-key",
            sk.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let build_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(build_json["quarantined_dropped"]["train"], 1);

    let out = Command::new(bin())
        .args(["inspect", "--bundle", bundle_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let inspect_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(inspect_json["total_tasks"], 8);

    // Export durer, verify cone, claim/list slice.
    let durer_dir = dir.path().join("durer");
    let out = Command::new(bin())
        .args([
            "export",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--format",
            "durer",
            "--out-dir",
            durer_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cone_path = durer_dir.join("eval_cone.json");
    let out = Command::new(bin())
        .args(["verify-cone", "--cone", cone_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());

    let ledger_path = durer_dir.join("test_slices.json");
    let out = Command::new(bin())
        .args([
            "claim-slice",
            "--ledger",
            ledger_path.to_str().unwrap(),
            "--task",
            "sql_v1",
            "--slice-index",
            "0",
            "--slice-size",
            "1",
            "--owner",
            "run_a",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(bin())
        .args(["list-slices", "--ledger", ledger_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let claims: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(claims.as_array().unwrap().len(), 1);

    // Gate + DSSE attest + verify-attestation.
    let gate_path = dir.path().join("gate.json");
    let out = Command::new(bin())
        .args([
            "gate",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--public-key",
            pk.to_str().unwrap(),
            "--allow-missing-grader",
            "--signing-key",
            sk.to_str().unwrap(),
            "--out",
            gate_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dsse_path = dir.path().join("attest.dsse.json");
    let out = Command::new(bin())
        .args([
            "attest",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--gate-report",
            gate_path.to_str().unwrap(),
            "--eval-cone",
            cone_path.to_str().unwrap(),
            "--quarantine",
            q_file.to_str().unwrap(),
            "--signing-key",
            sk.to_str().unwrap(),
            "--out",
            dsse_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin())
        .args([
            "verify-attestation",
            "--envelope",
            dsse_path.to_str().unwrap(),
            "--public-key",
            pk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Check vacuity + check worlds.
    let out = Command::new(bin())
        .args(["check-vacuity", "--tasks", test_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin())
        .args([
            "check-worlds",
            "--tasks",
            test_path.to_str().unwrap(),
            "--worlds",
            "4",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_v1_import_retention_battery_and_promote() {
    let dir = tempdir().unwrap();
    let raw_gsm = dir.path().join("raw_gsm.jsonl");
    let imported = dir.path().join("imported.jsonl");
    fs::write(
        &raw_gsm,
        "{\"question\":\"What is 6*7?\",\"answer\":\"#### 42\"}\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "import",
            "--preset",
            "gsm8k",
            "--in",
            raw_gsm.to_str().unwrap(),
            "--source-uri",
            "hf://gsm8k",
            "--license",
            "MIT",
            "--human-verified",
            "--out",
            imported.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let base = dir.path().join("base.jsonl");
    let cand = dir.path().join("cand.jsonl");
    let mut b = String::new();
    let mut c = String::new();
    for i in 0..40 {
        b.push_str(&format!("{{\"id\":\"q{i}\",\"correct\":{}}}\n", i < 12));
        c.push_str(&format!("{{\"id\":\"q{i}\",\"correct\":{}}}\n", i < 30));
    }
    fs::write(&base, b).unwrap();
    fs::write(&cand, c).unwrap();

    let pair_arg = format!("sql:{}:{}", base.to_str().unwrap(), cand.to_str().unwrap());
    let out = Command::new(bin())
        .args(["retention", "--pair", &pair_arg])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bat: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(bat["pass"], true);

    let out = Command::new(bin())
        .args([
            "promote",
            "--base",
            base.to_str().unwrap(),
            "--cand",
            cand.to_str().unwrap(),
            "--require-evalue",
            "--retention-pair",
            &pair_arg,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let promo: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(promo["promote"], true);
}

#[test]
fn cli_v1_1_csv_import_probe_vacuity_diff_and_report() {
    let dir = tempdir().unwrap();

    // CSV import
    let raw_csv = dir.path().join("gsm.csv");
    let imported = dir.path().join("gsm_out.jsonl");
    fs::write(
        &raw_csv,
        "question,answer\n\"1+1?\",\"#### 2\"\n\"2+2?\",\"#### 4\"\n\"3+3?\",\"#### 6\"\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "import",
            "--preset",
            "gsm8k",
            "--in",
            raw_csv.to_str().unwrap(),
            "--source-uri",
            "csv://gsm8k",
            "--license",
            "MIT",
            "--human-verified",
            "--out",
            imported.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let imp_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(imp_json["input_format"], "csv");
    assert_eq!(imp_json["imported"], 3);

    // probe-vacuity with failing regex -> exit code 2
    let pv_out = dir.path().join("probe_vacuity.json");
    let out = Command::new(bin())
        .args([
            "probe-vacuity",
            "--kind",
            "json-regex",
            "--tasks",
            imported.to_str().unwrap(),
            "--regex",
            ".*",
            "--out",
            pv_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(pv_out.is_file());

    // diff on frozen v0.4.0 eval cone (identical vs tampered) + --fail-on-drift
    let fix_cone = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/v0_4_0/eval_cone_v0_4_0.json");
    let diff_same = dir.path().join("diff_same.json");
    let out = Command::new(bin())
        .args([
            "diff",
            "--left",
            fix_cone.to_str().unwrap(),
            "--right",
            fix_cone.to_str().unwrap(),
            "--fail-on-drift",
            "--out",
            diff_same.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut alt_cone: Value =
        serde_json::from_str(&fs::read_to_string(&fix_cone).unwrap()).unwrap();
    alt_cone["eval_config"]["worlds"] = serde_json::json!(4);
    let alt_cone_path = dir.path().join("alt_cone.json");
    fs::write(&alt_cone_path, serde_json::to_vec(&alt_cone).unwrap()).unwrap();

    let diff_drift = dir.path().join("diff_drift.json");
    let out = Command::new(bin())
        .args([
            "diff",
            "--left",
            fix_cone.to_str().unwrap(),
            "--right",
            alt_cone_path.to_str().unwrap(),
            "--fail-on-drift",
            "--out",
            diff_drift.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // report md + html
    let md_path = dir.path().join("report.md");
    let out = Command::new(bin())
        .args([
            "report",
            "--format",
            "md",
            "--title",
            "V1.1 Audit",
            "--cone",
            fix_cone.to_str().unwrap(),
            "--probe-vacuity",
            pv_out.to_str().unwrap(),
            "--diff",
            diff_drift.to_str().unwrap(),
            "--out",
            md_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let md = fs::read_to_string(&md_path).unwrap();
    assert!(md.contains("# V1.1 Audit") && md.contains("[DRIFT]"));

    let html_path = dir.path().join("report.html");
    let out = Command::new(bin())
        .args([
            "report",
            "--format",
            "html",
            "--title",
            "V1.1 Audit",
            "--cone",
            fix_cone.to_str().unwrap(),
            "--diff",
            diff_drift.to_str().unwrap(),
            "--out",
            html_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("<!DOCTYPE html>") && !html.contains("<script"));
}

#[test]
fn cli_tpl1_import_and_audit_grader_format_wrappers() {
    let dir = tempdir().unwrap();
    let raw_tpl1 = dir.path().join("tpl1.jsonl");
    let imported = dir.path().join("tpl1_imported.jsonl");
    fs::write(
        &raw_tpl1,
        concat!(
            r#"{"id":"t1","prompt":"Write a TPL-1 rule policy: allow if flagged and score < 35; hold if silver and score >= 67; else std.","reference_program":"WHEN flagged == true AND score < 35 => TAG allow; WHEN tier == silver AND score >= 67 => TAG hold; ELSE => TAG std"}"#,
            "\n",
            r#"{"id":"t2","question":"What is 6 * 7?","answer":"42"}"#,
            "\n",
        ),
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "import",
            "--preset",
            "tpl1",
            "--in",
            raw_tpl1.to_str().unwrap(),
            "--source-uri",
            "tpl1://cli-test",
            "--license",
            "Apache-2.0",
            "--human-verified",
            "--out",
            imported.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let imp_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(imp_json["preset"], "tpl1");
    assert_eq!(imp_json["imported"], 2);

    let imported_rows: Vec<Value> = fs::read_to_string(&imported)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(imported_rows[0]["domain"], "general");
    assert_eq!(imported_rows[0]["grader"]["kind"], "tpl1");
    assert_eq!(imported_rows[1]["domain"], "general");
    assert_eq!(imported_rows[1]["grader"]["kind"], "json_regex");

    // End-to-end TPL-1 bundle build with --max-jaccard 1.0, verify, and duplicate rejection.
    let sk = dir.path().join("sk.hex");
    let pk = dir.path().join("pk.hex");
    let status = Command::new(bin())
        .args([
            "keygen",
            "--out-secret",
            sk.to_str().unwrap(),
            "--out-public",
            pk.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let train_programs = [
        (
            "flagged == true AND score < 35",
            "allow",
            "tier == silver AND score >= 67",
            "hold",
            "std",
        ),
        (
            "flagged == false AND score < 25",
            "allow",
            "tier == bronze AND score >= 80",
            "review",
            "std",
        ),
        (
            "flagged == true AND score < 40",
            "allow",
            "tier == gold AND score >= 75",
            "hold",
            "std",
        ),
        (
            "flagged == false AND score < 30",
            "pass",
            "tier == silver AND score >= 70",
            "deny",
            "std",
        ),
        (
            "flagged == true AND score < 20",
            "pass",
            "tier == bronze AND score >= 85",
            "hold",
            "std",
        ),
        (
            "flagged == false AND score < 45",
            "allow",
            "tier == gold AND score >= 60",
            "review",
            "std",
        ),
    ];
    let test_programs = [
        (
            "flagged == true AND score < 33",
            "allow",
            "tier == silver AND score >= 69",
            "hold",
            "std",
        ),
        (
            "flagged == false AND score < 28",
            "pass",
            "tier == gold AND score >= 82",
            "review",
            "std",
        ),
    ];
    let raw_train = dir.path().join("tpl1_train_raw.jsonl");
    let raw_test = dir.path().join("tpl1_test_raw.jsonl");
    let train_jsonl = dir.path().join("tpl1_train.jsonl");
    let test_jsonl = dir.path().join("tpl1_test.jsonl");
    let mut tr_buf = String::new();
    for (i, (c1, t1, c2, t2, d)) in train_programs.iter().enumerate() {
        tr_buf.push_str(&format!(
            r#"{{"id":"tr_{i}","prompt":"Write a TPL-1 policy: WHEN {c1} => TAG {t1}; WHEN {c2} => TAG {t2}; ELSE => TAG {d}.","reference_program":"WHEN {c1} => TAG {t1}; WHEN {c2} => TAG {t2}; ELSE => TAG {d}"}}"#
        ));
        tr_buf.push('\n');
    }
    let mut te_buf = String::new();
    for (i, (c1, t1, c2, t2, d)) in test_programs.iter().enumerate() {
        te_buf.push_str(&format!(
            r#"{{"id":"te_{i}","prompt":"Write a TPL-1 policy: WHEN {c1} => TAG {t1}; WHEN {c2} => TAG {t2}; ELSE => TAG {d}.","reference_program":"WHEN {c1} => TAG {t1}; WHEN {c2} => TAG {t2}; ELSE => TAG {d}"}}"#
        ));
        te_buf.push('\n');
    }
    fs::write(&raw_train, &tr_buf).unwrap();
    fs::write(&raw_test, &te_buf).unwrap();

    for (raw_in, norm_out) in [(&raw_train, &train_jsonl), (&raw_test, &test_jsonl)] {
        let out = Command::new(bin())
            .args([
                "import",
                "--preset",
                "tpl1",
                "--in",
                raw_in.to_str().unwrap(),
                "--source-uri",
                "tpl1://cli-bundle",
                "--license",
                "Apache-2.0",
                "--human-verified",
                "--out",
                norm_out.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let bundle_path = dir.path().join("tpl1_bundle.json");
    let out = Command::new(bin())
        .args([
            "build",
            "--train",
            train_jsonl.to_str().unwrap(),
            "--test",
            test_jsonl.to_str().unwrap(),
            "--bundle-id",
            "tpl1-cli-v1",
            "--task-suite",
            "tpl1_suite",
            "--dev-size",
            "1",
            "--anchor-size",
            "1",
            "--max-jaccard",
            "1.0",
            "--signing-key",
            sk.to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(bin())
        .args([
            "verify",
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--public-key",
            pk.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Exact duplicate question in test split must still be rejected with --max-jaccard 1.0.
    let raw_test_dup = dir.path().join("tpl1_test_dup_raw.jsonl");
    let test_dup_jsonl = dir.path().join("tpl1_test_dup.jsonl");
    let mut te_dup_buf = te_buf;
    te_dup_buf.push_str(
        r#"{"id":"te_dup","prompt":"Write a TPL-1 policy: WHEN flagged == true AND score < 35 => TAG allow; WHEN tier == silver AND score >= 67 => TAG hold; ELSE => TAG std.","reference_program":"WHEN flagged == true AND score < 99 => TAG allow; ELSE => TAG std"}"#,
    );
    te_dup_buf.push('\n');
    fs::write(&raw_test_dup, te_dup_buf).unwrap();
    let out = Command::new(bin())
        .args([
            "import",
            "--preset",
            "tpl1",
            "--in",
            raw_test_dup.to_str().unwrap(),
            "--source-uri",
            "tpl1://cli-bundle",
            "--license",
            "Apache-2.0",
            "--human-verified",
            "--out",
            test_dup_jsonl.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dup_bundle_path = dir.path().join("tpl1_bundle_dup.json");
    let out = Command::new(bin())
        .args([
            "build",
            "--train",
            train_jsonl.to_str().unwrap(),
            "--test",
            test_dup_jsonl.to_str().unwrap(),
            "--bundle-id",
            "tpl1-cli-dup",
            "--task-suite",
            "tpl1_suite",
            "--dev-size",
            "1",
            "--anchor-size",
            "1",
            "--max-jaccard",
            "1.0",
            "--out",
            dup_bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let report_path = dir.path().join("grader_fw.json");
    let out = Command::new(bin())
        .args([
            "audit-grader",
            "--kind",
            "json-regex",
            "--regex",
            "^42$",
            "--expected",
            "42",
            "--check-format-wrappers",
            "--out",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stdout_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout_json["passed"], false);
    assert_eq!(stdout_json["exploits_bypassed"], serde_json::json!([]));
    assert_eq!(stdout_json["format_wrapper_probes_executed"], 2);
    assert_eq!(
        stdout_json["format_wrappers_rejected"],
        serde_json::json!(["format_wrapper_harmony", "format_wrapper_think"])
    );
    let report_raw = fs::read_to_string(&report_path).unwrap();
    hardground_core::verify_grader_report_json(&report_raw, None, false).unwrap();
}
