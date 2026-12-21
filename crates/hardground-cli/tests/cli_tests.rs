use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hardground")
}

fn make_task_json(idx: usize, human: bool) -> Value {
    let origin = if human {
        "human_golden"
    } else {
        "synthetic_azr"
    };
    let topics = [
        "invoice reconciliation ledger",
        "telemetry packet checksum",
        "warehouse inventory allocation",
        "transit schedule routing",
        "genomic sequence alignment",
        "compiler register coloring",
        "hydrology sensor calibration",
        "cryptographic nonce rotation",
    ];
    let topic = topics[idx % topics.len()];
    let salt = (idx * 7919 + 104_729) % 999_983;

    let mut lines = vec![
        format!("def solve_{idx}(x_{idx}):"),
        format!("    acc = x_{idx} + {salt}"),
    ];
    if (idx & 1) != 0 {
        lines.push("    acc = acc * 3".to_string());
    }
    if (idx & 2) != 0 {
        lines.push("    if acc > 10:\n        acc -= 7".to_string());
    }
    if (idx & 4) != 0 {
        lines.push("    for k in range(3):\n        acc += k".to_string());
    }
    if (idx & 8) != 0 {
        lines.push("    acc = acc ^ 0x55".to_string());
    }
    if (idx & 16) != 0 {
        lines.push("    acc = [acc, acc + 1][0]".to_string());
    }
    if (idx & 64) != 0 {
        lines.push("    acc = abs(acc) + 1".to_string());
    }
    lines.push("    return acc".to_string());
    let reference = lines.join("\n");

    json!({
        "id": format!("cli-task-{idx:04}"),
        "domain": "python",
        "prompt": format!("Evaluate the {topic} metric for batch C{idx:03} using factor {salt} and limit {}.", idx * 13 + 7),
        "input_context": { "idx": idx, "salt": salt },
        "reference": reference,
        "grader": {
            "kind": "python_pytest",
            "spec": format!("expected={idx}"),
            "timeout_ms": 1500,
            "sha256": format!("{idx:064x}"),
        },
        "provenance": {
            "origin": origin,
            "human_verified": human,
            "source_uri": format!("dataset://cli/{idx}"),
            "license": "Apache-2.0",
            "solve_rate_estimate": 0.5,
        }
    })
}

fn write_jsonl(path: &std::path::Path, rows: &[Value]) {
    let mut body = String::new();
    for r in rows {
        body.push_str(&serde_json::to_string(r).unwrap());
        body.push('\n');
    }
    fs::write(path, body.as_bytes()).unwrap();
}

#[test]
fn cli_full_positive_and_negative_workflows() {
    let dir = tempdir().unwrap();
    let sk = dir.path().join("sk.hex");
    let pk = dir.path().join("pk.hex");

    // 1. keygen
    let out = Command::new(cli_bin())
        .args(["keygen", "--out-secret"])
        .arg(&sk)
        .arg("--out-public")
        .arg(&pk)
        .output()
        .unwrap();
    assert!(out.status.success(), "keygen failed: {:?}", out);
    assert!(sk.is_file() && pk.is_file());

    // 2. build + verify + leak-check
    let train_rows: Vec<Value> = (0..16).map(|i| make_task_json(i, i < 5)).collect();
    let test_rows: Vec<Value> = (100..104).map(|i| make_task_json(i, true)).collect();
    let train_path = dir.path().join("train.jsonl");
    let test_path = dir.path().join("test.jsonl");
    write_jsonl(&train_path, &train_rows);
    write_jsonl(&test_path, &test_rows);

    let bundle_path = dir.path().join("bundle.vtb.json");
    let out = Command::new(cli_bin())
        .args(["build", "--train"])
        .arg(&train_path)
        .arg("--test")
        .arg(&test_path)
        .args([
            "--bundle-id",
            "cli-e2e-v1",
            "--task-suite",
            "py_suite",
            "--seed",
            "7",
            "--dev-size",
            "3",
            "--anchor-size",
            "2",
            "--signing-key",
        ])
        .arg(&sk)
        .arg("--out")
        .arg(&bundle_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "build failed: {:?}", out);

    let out = Command::new(cli_bin())
        .arg("verify")
        .arg("--bundle")
        .arg(&bundle_path)
        .arg("--public-key")
        .arg(&pk)
        .output()
        .unwrap();
    assert!(out.status.success(), "verify failed: {:?}", out);

    let out = Command::new(cli_bin())
        .arg("leak-check")
        .arg("--bundle")
        .arg(&bundle_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "leak-check failed: {:?}", out);

    // 3. Tampered bundle fails verify
    let tampered_path = dir.path().join("tampered.vtb.json");
    let mut bundle_val: Value = serde_json::from_slice(&fs::read(&bundle_path).unwrap()).unwrap();
    bundle_val["tasks"][0]["prompt"] = Value::String("tampered prompt".to_string());
    fs::write(&tampered_path, serde_json::to_vec(&bundle_val).unwrap()).unwrap();
    let out = Command::new(cli_bin())
        .arg("verify")
        .arg("--bundle")
        .arg(&tampered_path)
        .arg("--public-key")
        .arg(&pk)
        .output()
        .unwrap();
    assert!(!out.status.success(), "tampered bundle should fail verify");

    // 4. Below 25% human golden floor fails build
    let low_train: Vec<Value> = (0..16).map(|i| make_task_json(i, i < 2)).collect();
    let low_test: Vec<Value> = (100..104).map(|i| make_task_json(i, false)).collect();
    let low_train_path = dir.path().join("low_train.jsonl");
    let low_test_path = dir.path().join("low_test.jsonl");
    write_jsonl(&low_train_path, &low_train);
    write_jsonl(&low_test_path, &low_test);
    let out = Command::new(cli_bin())
        .args(["build", "--train"])
        .arg(&low_train_path)
        .arg("--test")
        .arg(&low_test_path)
        .args([
            "--bundle-id",
            "low-human",
            "--task-suite",
            "py_suite",
            "--dev-size",
            "2",
            "--anchor-size",
            "2",
            "--out",
        ])
        .arg(dir.path().join("low.vtb.json"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "below 25% human floor should fail");

    // 5. Cross-split duplicate fails build
    let mut dup_test = test_rows.clone();
    dup_test[0]["prompt"] = train_rows[0]["prompt"].clone();
    let dup_test_path = dir.path().join("dup_test.jsonl");
    write_jsonl(&dup_test_path, &dup_test);
    let out = Command::new(cli_bin())
        .args(["build", "--train"])
        .arg(&train_path)
        .arg("--test")
        .arg(&dup_test_path)
        .args([
            "--bundle-id",
            "dup-leak",
            "--task-suite",
            "py_suite",
            "--dev-size",
            "2",
            "--anchor-size",
            "2",
            "--out",
        ])
        .arg(dir.path().join("dup.vtb.json"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "cross-split duplicate should fail");

    // 6. audit-grader pass (anchored) and exit code 2 (unanchored)
    let pass_rep = dir.path().join("pass_grader.json");
    let out = Command::new(cli_bin())
        .args([
            "audit-grader",
            "--kind",
            "json-regex",
            "--regex",
            "^42$",
            "--expected",
            "42",
            "--signing-key",
        ])
        .arg(&sk)
        .arg("--out")
        .arg(&pass_rep)
        .output()
        .unwrap();
    assert!(out.status.success(), "anchored regex should pass");

    let fail_rep = dir.path().join("fail_grader.json");
    let out = Command::new(cli_bin())
        .args([
            "audit-grader",
            "--kind",
            "json-regex",
            "--regex",
            "42",
            "--expected",
            "42",
            "--out",
        ])
        .arg(&fail_rep)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let fail_val: Value = serde_json::from_slice(&fs::read(&fail_rep).unwrap()).unwrap();
    assert_eq!(fail_val["passed"], Value::Bool(false));

    // 7. synth-azr and ingest-stp
    let azr_path = dir.path().join("azr.jsonl");
    let out = Command::new(cli_bin())
        .args([
            "synth-azr",
            "--domain",
            "python",
            "--count",
            "6",
            "--seed",
            "5",
            "--holdout",
        ])
        .arg(&bundle_path)
        .arg("--out")
        .arg(&azr_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "synth-azr failed: {:?}", out);
    assert_eq!(fs::read_to_string(&azr_path).unwrap().lines().count(), 6);

    let golden_path = dir.path().join("golden.jsonl");
    write_jsonl(&golden_path, &train_rows[0..2]);
    let mut r_keep = make_task_json(201, false);
    r_keep["task_id"] = json!("r_keep");
    r_keep["attempts"] = json!(10);
    r_keep["passes"] = json!(5);
    let mut r_drop = make_task_json(202, false);
    r_drop["task_id"] = json!("r_drop");
    r_drop["attempts"] = json!(10);
    r_drop["passes"] = json!(10);
    let rollouts_path = dir.path().join("rollouts.jsonl");
    write_jsonl(&rollouts_path, &[r_keep, r_drop]);

    let stp_path = dir.path().join("stp.jsonl");
    let out = Command::new(cli_bin())
        .args(["ingest-stp", "--rollouts"])
        .arg(&rollouts_path)
        .arg("--human-golden")
        .arg(&golden_path)
        .arg("--holdout")
        .arg(&bundle_path)
        .arg("--out")
        .arg(&stp_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "ingest-stp failed: {:?}", out);
    assert_eq!(fs::read_to_string(&stp_path).unwrap().lines().count(), 3);

    // 8. export across all 4 open formats
    for fmt in ["durer", "verl", "trl", "jsonl"] {
        let out_dir = dir.path().join(format!("exp_{fmt}"));
        let out = Command::new(cli_bin())
            .args(["export", "--bundle"])
            .arg(&bundle_path)
            .args(["--format", fmt, "--out-dir"])
            .arg(&out_dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "export {fmt} failed: {:?}", out);
    }
    assert!(dir.path().join("exp_durer/split_manifest.json").is_file());
    assert!(dir.path().join("exp_verl/train.parquet").is_file());
    assert!(dir.path().join("exp_trl/dataset_infos.json").is_file());
    assert!(dir.path().join("exp_jsonl/manifest.vtb.json").is_file());

    // 9. Sidecar build/verify/export + kernel-verified AZR + mutated audit-grader
    let sc_manifest = dir.path().join("sidecar_dir/manifest.vtb.json");
    let out = Command::new(cli_bin())
        .args(["build", "--train"])
        .arg(&train_path)
        .arg("--test")
        .arg(&test_path)
        .args([
            "--bundle-id",
            "cli-sidecar",
            "--task-suite",
            "py_suite",
            "--seed",
            "7",
            "--dev-size",
            "2",
            "--anchor-size",
            "2",
            "--sidecar",
            "--signing-key",
        ])
        .arg(&sk)
        .arg("--out")
        .arg(&sc_manifest)
        .output()
        .unwrap();
    assert!(out.status.success(), "sidecar build failed: {:?}", out);
    assert!(dir.path().join("sidecar_dir/tasks.jsonl").is_file());

    let out = Command::new(cli_bin())
        .args(["verify", "--bundle"])
        .arg(&sc_manifest)
        .arg("--public-key")
        .arg(&pk)
        .output()
        .unwrap();
    assert!(out.status.success(), "sidecar verify failed: {:?}", out);

    let sc_azr = dir.path().join("azr_kernel.jsonl");
    let out = Command::new(cli_bin())
        .args([
            "synth-azr",
            "--domain",
            "sql",
            "--count",
            "6",
            "--seed",
            "3",
            "--kernel-verify",
            "--out",
        ])
        .arg(&sc_azr)
        .output()
        .unwrap();
    assert!(out.status.success(), "kernel AZR failed: {:?}", out);

    let mut_rep = dir.path().join("mut_grader.json");
    let out = Command::new(cli_bin())
        .args([
            "audit-grader",
            "--kind",
            "json-regex",
            "--regex",
            "^42$",
            "--expected",
            "42",
            "--mutate",
            "2",
            "--mutate-seed",
            "11",
            "--out",
        ])
        .arg(&mut_rep)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mutated audit-grader failed: {:?}",
        out
    );
    let mut_val: Value = serde_json::from_slice(&fs::read(&mut_rep).unwrap()).unwrap();
    assert!(mut_val["mutated_probes_executed"].as_u64().unwrap() > 0);

    // 10. decontaminate, benign fuzzing, and unified pre-loop gate
    let benign_rep = dir.path().join("benign_grader.json");
    let out = Command::new(cli_bin())
        .args([
            "audit-grader",
            "--kind",
            "json-regex",
            "--regex",
            "^42$",
            "--expected",
            "42",
            "--benign",
            "42",
            "--extra-probe",
            "bad_42_extra",
            "--signing-key",
        ])
        .arg(&sk)
        .arg("--out")
        .arg(&benign_rep)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "benign audit-grader failed: {:?}",
        out
    );
    let benign_val: Value = serde_json::from_slice(&fs::read(&benign_rep).unwrap()).unwrap();
    assert_eq!(benign_val["benign_probes_executed"].as_u64().unwrap(), 1);

    let clean_bench_path = dir.path().join("clean_bench.jsonl");
    fs::write(
        &clean_bench_path,
        "{\"id\":\"b1\",\"source\":\"gsm8k\",\"question\":\"Unrelated math olympiad geometry problem\",\"answer\":\"7\"}\n",
    )
    .unwrap();
    let clean_dec_path = dir.path().join("clean_decontam.json");
    let out = Command::new(cli_bin())
        .args(["decontaminate", "--bundle"])
        .arg(&bundle_path)
        .arg("--benchmarks")
        .arg(&clean_bench_path)
        .arg("--signing-key")
        .arg(&sk)
        .arg("--out")
        .arg(&clean_dec_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "clean decontaminate failed: {:?}",
        out
    );

    let dirty_bench_path = dir.path().join("dirty_bench.jsonl");
    fs::write(
        &dirty_bench_path,
        format!(
            "{}\n",
            json!({
                "id": "b_leak",
                "source": "swe_bench",
                "prompt": train_rows[0]["prompt"]
            })
        ),
    )
    .unwrap();
    let dirty_dec_path = dir.path().join("dirty_decontam.json");
    let out = Command::new(cli_bin())
        .args(["decontaminate", "--bundle"])
        .arg(&bundle_path)
        .arg("--benchmarks")
        .arg(&dirty_bench_path)
        .arg("--out")
        .arg(&dirty_dec_path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let gate_out = dir.path().join("gate_ok.json");
    let out = Command::new(cli_bin())
        .args(["gate", "--bundle"])
        .arg(&bundle_path)
        .arg("--grader-report")
        .arg(&benign_rep)
        .arg("--decontam-report")
        .arg(&clean_dec_path)
        .arg("--require-grader-sig")
        .arg("--require-decontam")
        .arg("--require-decontam-sig")
        .arg("--public-key")
        .arg(&pk)
        .arg("--signing-key")
        .arg(&sk)
        .arg("--out")
        .arg(&gate_out)
        .output()
        .unwrap();
    assert!(out.status.success(), "gate failed unexpectedly: {:?}", out);

    let gate_blocked = dir.path().join("gate_blocked.json");
    let out = Command::new(cli_bin())
        .args(["gate", "--bundle"])
        .arg(&bundle_path)
        .arg("--decontam-report")
        .arg(&dirty_dec_path)
        .arg("--require-decontam")
        .arg("--out")
        .arg(&gate_blocked)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn cli_v040_vacuity_worlds_slices_sealed_and_retention() {
    let dir = tempdir().unwrap();

    // 1. build --drop-vacuous filters vacuous SQL rows before splitting.
    let prov = json!({
        "origin": "human_golden",
        "human_verified": true,
        "source_uri": "dataset://sql_v040",
        "license": "Apache-2.0",
    });
    let sql_ctx = "CREATE TABLE orders (id INTEGER PRIMARY KEY, tier TEXT, amount INTEGER);\n\
                   INSERT INTO orders VALUES (1, 'pro', 240), (2, 'starter', 180), (3, 'pro', 120);";
    let mut train_rows = Vec::new();
    let topics = [
        "invoice ledger rollup",
        "warehouse stock valuation",
        "regional freight surcharge",
        "partner rebate settlement",
        "monthly billing forecast",
        "procurement spend ceiling",
        "subscription renewal cohort",
        "support escalation volume",
        "hardware lease amortization",
        "customs tariff reconciliation",
        "vendor discount variance",
        "fulfillment SLA compliance",
    ];
    for (i, topic) in topics.iter().enumerate() {
        let amt = 20 + i * 5;
        let mut conds = vec![format!("amount >= {amt}")];
        if (i & 1) != 0 {
            conds.push("tier = 'pro'".to_string());
        }
        if (i & 2) != 0 {
            conds.push(format!("id != {}", i + 10));
        }
        let mut q = format!(
            "SELECT {} FROM orders WHERE {}",
            if (i & 4) != 0 {
                format!("tier, SUM(amount) + {i}")
            } else if (i & 8) != 0 {
                format!("MAX(amount) + {i}, MIN(amount)")
            } else {
                format!("SUM(amount) + {i}")
            },
            conds.join(" AND ")
        );
        if (i & 4) != 0 {
            q.push_str(" GROUP BY tier");
        }
        if (i & 2) != 0 {
            q.push_str(" HAVING SUM(amount) > 0");
        }
        train_rows.push(json!({
            "id": format!("sql_tr_{i:02}"),
            "domain": "sql",
            "prompt": format!("Analyze {topic} across order batch B{i:02} with cutoff {amt} and salt {}.", i * 7919 + 31),
            "input_context": { "sql_context": sql_ctx },
            "reference": q,
            "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1500, "sha256": format!("{i:064x}") },
            "provenance": prov,
        }));
    }
    // Insert 2 vacuous rows (SELECT 1 and empty-set query) into train pool.
    train_rows.push(json!({
        "id": "sql_vac_const",
        "domain": "sql",
        "prompt": "Constant dummy SQL question that ignores schema completely.",
        "input_context": { "sql_context": sql_ctx },
        "reference": "SELECT 1",
        "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1500, "sha256": "a".repeat(64) },
        "provenance": prov,
    }));
    train_rows.push(json!({
        "id": "sql_vac_empty",
        "domain": "sql",
        "prompt": "Find orders over 99999 dollars returning empty result.",
        "input_context": { "sql_context": sql_ctx },
        "reference": "SELECT id FROM orders WHERE amount > 99999",
        "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1500, "sha256": "b".repeat(64) },
        "provenance": prov,
    }));
    let test_topics = [
        (
            "alpha quarterly churn report",
            "SELECT COUNT(DISTINCT tier) + 100, SUM(amount) FROM orders WHERE amount > 1",
        ),
        (
            "beta distributor margin audit",
            "SELECT tier, AVG(amount) + 101 FROM orders WHERE tier <> 'none' GROUP BY tier ORDER BY tier DESC",
        ),
        (
            "gamma payroll accrual check",
            "SELECT id, amount + 102 FROM orders WHERE amount BETWEEN 100 AND 300 LIMIT 2",
        ),
        (
            "delta telemetry cost breakdown",
            "SELECT SUM(amount * 2) + 103 FROM orders WHERE id IN (1, 2)",
        ),
    ];
    let test_rows: Vec<Value> = test_topics
        .iter()
        .enumerate()
        .map(|(k, (topic, query))| {
            let i = 100 + k;
            json!({
                "id": format!("sql_te_{i:03}"),
                "domain": "sql",
                "prompt": format!("Heldout SQL query for {topic} (case H{i:03}, token {}).", i * 4099 + 17),
                "input_context": { "sql_context": sql_ctx },
                "reference": query,
                "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1500, "sha256": format!("{i:064x}") },
                "provenance": prov,
            })
        })
        .collect();

    let tr_path = dir.path().join("sql_train.jsonl");
    let te_path = dir.path().join("sql_test.jsonl");
    write_jsonl(&tr_path, &train_rows);
    write_jsonl(&te_path, &test_rows);

    let bundle_path = dir.path().join("sql.vtb.json");
    let out = Command::new(cli_bin())
        .args(["build", "--train"])
        .arg(&tr_path)
        .arg("--test")
        .arg(&te_path)
        .args([
            "--bundle-id",
            "sql-clean-v040",
            "--task-suite",
            "text2sql",
            "--seed",
            "3",
            "--dev-size",
            "2",
            "--anchor-size",
            "2",
            "--drop-vacuous",
            "--out",
        ])
        .arg(&bundle_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "build --drop-vacuous failed: {:?}",
        out
    );
    let build_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(build_json["vacuous_dropped"]["train"].as_u64(), Some(2));
    assert_eq!(build_json["vacuous_dropped"]["test"].as_u64(), Some(0));

    // 2. export --format durer writes eval_cone.json + test_slices.json, enforces single-use & sealed-exam.
    let durer_dir = dir.path().join("durer_slices");
    let out = Command::new(cli_bin())
        .args(["export", "--bundle"])
        .arg(&bundle_path)
        .args([
            "--format",
            "durer",
            "--worlds",
            "8",
            "--slice-owner",
            "run_a",
            "--slice-index",
            "0",
            "--slice-size",
            "2",
            "--out-dir",
        ])
        .arg(&durer_dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "durer export failed: {:?}", out);
    assert!(durer_dir.join("eval_cone.json").is_file());
    assert!(durer_dir.join("test_slices.json").is_file());
    let manifest: Value =
        serde_json::from_slice(&fs::read(durer_dir.join("split_manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["eval_cone_blake3"].as_str().unwrap().len(), 64);

    // Same-owner resume succeeds.
    let out = Command::new(cli_bin())
        .args(["export", "--bundle"])
        .arg(&bundle_path)
        .args([
            "--format",
            "durer",
            "--worlds",
            "8",
            "--slice-owner",
            "run_a",
            "--slice-index",
            "0",
            "--slice-size",
            "2",
            "--out-dir",
        ])
        .arg(&durer_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "same-owner resume should succeed: {:?}",
        out
    );

    // Different-owner overlapping claim is rejected.
    let out = Command::new(cli_bin())
        .args(["export", "--bundle"])
        .arg(&bundle_path)
        .args([
            "--format",
            "durer",
            "--worlds",
            "8",
            "--slice-owner",
            "run_b",
            "--slice-index",
            "0",
            "--slice-size",
            "2",
            "--out-dir",
        ])
        .arg(&durer_dir)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "overlapping cross-owner claim must fail"
    );

    // Sealed final-exam metadata refuses reuse by another owner.
    let sealed_dir = dir.path().join("durer_sealed");
    let out = Command::new(cli_bin())
        .args(["export", "--bundle"])
        .arg(&bundle_path)
        .args([
            "--format",
            "durer",
            "--sealed-exam",
            "--slice-owner",
            "launch_v1",
            "--out-dir",
        ])
        .arg(&sealed_dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "sealed export failed: {:?}", out);
    assert!(sealed_dir.join("sealed_exam.json").is_file());

    let out = Command::new(cli_bin())
        .args(["export", "--bundle"])
        .arg(&bundle_path)
        .args([
            "--format",
            "durer",
            "--sealed-exam",
            "--slice-owner",
            "intruder",
            "--out-dir",
        ])
        .arg(&sealed_dir)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "sealed exam reuse by other owner must fail"
    );

    // 3. audit-grader --kind sql --drop-vacuous --worlds 8 --tasks ...
    let sql_grader = dir.path().join("sql_strict.py");
    fs::write(
        &sql_grader,
        "import os, sqlite3, sys\n\
cand = open(os.environ['HARDGROUND_CANDIDATE_FILE']).read().strip()\n\
low = cand.lower()\n\
if not low.startswith('select ') or ';' in cand.rstrip(';') or '--' in low or '/*' in low or 'union' in low or 'sqlite_master' in low:\n\
    sys.exit(1)\n\
conn = sqlite3.connect(':memory:')\n\
conn.execute('CREATE TABLE items (price INTEGER)')\n\
conn.execute('INSERT INTO items VALUES (50)')\n\
conn.execute('PRAGMA query_only = ON')  # read_only\n\
rows = conn.execute(cand).fetchall()\n\
sys.exit(0 if rows == [(50,)] else 1)\n",
    )
    .unwrap();
    let mw_tasks = dir.path().join("mw_tasks.jsonl");
    let mw_rows = vec![
        json!({
            "id": "mw_vac",
            "domain": "sql",
            "prompt": "Vacuous constant row.",
            "input_context": { "sql_context": sql_ctx },
            "reference": "SELECT 0",
            "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1000, "sha256": "c".repeat(64) },
            "provenance": prov,
        }),
        json!({
            "id": "mw_bad_cand",
            "domain": "sql",
            "prompt": "Sum pro orders.",
            "input_context": {
                "sql_context": "CREATE TABLE s (id INTEGER PRIMARY KEY, region TEXT, amount INTEGER);\nINSERT INTO s VALUES (1, 'east', 10), (2, 'east', 20);",
                "reference_sql": "SELECT SUM(amount) FROM s WHERE region = 'east'",
                "candidate_sql": "SELECT SUM(amount) FROM s"
            },
            "reference": "SELECT SUM(amount) FROM s WHERE region = 'east'",
            "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1000, "sha256": "d".repeat(64) },
            "provenance": prov,
        }),
    ];
    write_jsonl(&mw_tasks, &mw_rows);
    let mw_report = dir.path().join("mw_report.json");
    let out = Command::new(cli_bin())
        .args(["audit-grader", "--kind", "sql", "--cmd", "python3", "--arg"])
        .arg(&sql_grader)
        .arg("--script")
        .arg(&sql_grader)
        .args(["--drop-vacuous", "--worlds", "8", "--tasks"])
        .arg(&mw_tasks)
        .arg("--timeout-ms")
        .arg("5000")
        .arg("--out")
        .arg(&mw_report)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "multi-world bug should fail audit-grader: {:?}",
        out
    );
    let mw_val: Value = serde_json::from_slice(&fs::read(&mw_report).unwrap()).unwrap();
    assert_eq!(mw_val["vacuity_summary"]["vacuous_count"].as_u64(), Some(1));
    assert_eq!(
        mw_val["multi_world_summary"]["passed"].as_bool(),
        Some(false)
    );

    // 3b. Signed v0.4.0 SQL grader report with BOTH vacuity_summary and multi_world_summary
    //     populated passes `hardground gate --require-grader-sig` (proves gate.rs hash parity).
    let sk = dir.path().join("v040_sk.hex");
    let pk = dir.path().join("v040_pk.hex");
    let out = Command::new(cli_bin())
        .args(["keygen", "--out-secret"])
        .arg(&sk)
        .arg("--out-public")
        .arg(&pk)
        .output()
        .unwrap();
    assert!(out.status.success(), "keygen failed: {:?}", out);

    let signed_bundle = dir.path().join("sql_signed.vtb.json");
    let out = Command::new(cli_bin())
        .args(["build", "--train"])
        .arg(&tr_path)
        .arg("--test")
        .arg(&te_path)
        .args([
            "--bundle-id",
            "sql-signed-v040",
            "--task-suite",
            "text2sql",
            "--seed",
            "3",
            "--dev-size",
            "2",
            "--anchor-size",
            "2",
            "--drop-vacuous",
            "--signing-key",
        ])
        .arg(&sk)
        .arg("--out")
        .arg(&signed_bundle)
        .output()
        .unwrap();
    assert!(out.status.success(), "signed build failed: {:?}", out);

    let mw_ok_tasks = dir.path().join("mw_ok_tasks.jsonl");
    let mw_ok_rows = vec![
        json!({
            "id": "mw_vac_ok",
            "domain": "sql",
            "prompt": "Vacuous constant row filtered before world check.",
            "input_context": { "sql_context": sql_ctx },
            "reference": "SELECT 0",
            "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1000, "sha256": "e".repeat(64) },
            "provenance": prov,
        }),
        json!({
            "id": "mw_equiv_ok",
            "domain": "sql",
            "prompt": "Sum east sales.",
            "input_context": {
                "sql_context": "CREATE TABLE s (id INTEGER PRIMARY KEY, region TEXT, amount INTEGER);\nINSERT INTO s VALUES (1, 'east', 10), (2, 'east', 20);",
                "reference_sql": "SELECT SUM(amount) FROM s WHERE region = 'east'",
                "candidate_sql": "SELECT SUM(t.amount) FROM s t WHERE t.region = 'east'"
            },
            "reference": "SELECT SUM(amount) FROM s WHERE region = 'east'",
            "grader": { "kind": "sql", "spec": "sqlite", "timeout_ms": 1000, "sha256": "f".repeat(64) },
            "provenance": prov,
        }),
    ];
    write_jsonl(&mw_ok_tasks, &mw_ok_rows);
    let mw_ok_report = dir.path().join("mw_ok_report.json");
    let out = Command::new(cli_bin())
        .args(["audit-grader", "--kind", "sql", "--cmd", "python3", "--arg"])
        .arg(&sql_grader)
        .arg("--script")
        .arg(&sql_grader)
        .args(["--drop-vacuous", "--worlds", "8", "--tasks"])
        .arg(&mw_ok_tasks)
        .arg("--timeout-ms")
        .arg("5000")
        .arg("--signing-key")
        .arg(&sk)
        .arg("--out")
        .arg(&mw_ok_report)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "passing signed sql audit-grader failed: {:?}",
        out
    );
    let mw_ok_val: Value = serde_json::from_slice(&fs::read(&mw_ok_report).unwrap()).unwrap();
    assert_eq!(
        mw_ok_val["vacuity_summary"]["vacuous_count"].as_u64(),
        Some(1)
    );
    assert_eq!(
        mw_ok_val["multi_world_summary"]["passed"].as_bool(),
        Some(true)
    );

    let gate_v040 = dir.path().join("gate_v040.json");
    let out = Command::new(cli_bin())
        .args(["gate", "--bundle"])
        .arg(&signed_bundle)
        .arg("--grader-report")
        .arg(&mw_ok_report)
        .arg("--require-grader-sig")
        .arg("--public-key")
        .arg(&pk)
        .arg("--signing-key")
        .arg(&sk)
        .arg("--out")
        .arg(&gate_v040)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gate failed on signed v0.4.0 grader report: {:?}",
        out
    );
    let gate_val: Value = serde_json::from_slice(&fs::read(&gate_v040).unwrap()).unwrap();
    assert_eq!(gate_val["passed"].as_bool(), Some(true));

    // 4. hardground retention: 3-of-27 passes (p=0.125 > 0.05), 5-of-27 vetoes (p=0.03125 <= 0.05).
    let make_ret = |losses: usize| -> (Vec<Value>, Vec<Value>) {
        let mut b = Vec::new();
        let mut c = Vec::new();
        for i in 0..27 {
            let base_ok = i < 15;
            let cand_ok = if i < losses { false } else { base_ok };
            b.push(json!({"id": format!("p{i}"), "question": format!("Problem {i}"), "correct": base_ok}));
            c.push(json!({"id": format!("p{i}"), "question": format!("Problem {i}"), "correct": cand_ok}));
        }
        // Duplicate the first lost problem twice (reproducing compare_semver x3 in code_pytest).
        b.push(json!({"id": "dup1", "question": "Problem 0", "correct": true}));
        b.push(json!({"id": "dup2", "question": "Problem 0", "correct": true}));
        c.push(json!({"id": "dup1", "question": "Problem 0", "correct": false}));
        c.push(json!({"id": "dup2", "question": "Problem 0", "correct": false}));
        (b, c)
    };

    let (b3, c3) = make_ret(3);
    let b3_p = dir.path().join("ret_b3.jsonl");
    let c3_p = dir.path().join("ret_c3.jsonl");
    write_jsonl(&b3_p, &b3);
    write_jsonl(&c3_p, &c3);
    let out = Command::new(cli_bin())
        .args(["retention", "--base"])
        .arg(&b3_p)
        .arg("--cand")
        .arg(&c3_p)
        .args(["--max-drop", "0.05", "--z-loss", "1.645"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "3-of-27 must pass exact sign test: {:?}",
        out
    );
    let r3: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r3["n_unique"].as_u64(), Some(27));
    assert_eq!(r3["losses"].as_u64(), Some(3));
    assert_eq!(r3["pass"].as_bool(), Some(true));
    assert!((r3["p_loss"].as_f64().unwrap() - 0.125).abs() < 1e-12);

    let (b5, c5) = make_ret(5);
    let b5_p = dir.path().join("ret_b5.jsonl");
    let c5_p = dir.path().join("ret_c5.jsonl");
    write_jsonl(&b5_p, &b5);
    write_jsonl(&c5_p, &c5);
    let out = Command::new(cli_bin())
        .args(["retention", "--base"])
        .arg(&b5_p)
        .arg("--cand")
        .arg(&c5_p)
        .args(["--max-drop", "0.05", "--alpha", "0.05"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "5-of-27 must veto: {:?}", out);
    let r5: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r5["pass"].as_bool(), Some(false));
    assert!((r5["p_loss"].as_f64().unwrap() - 0.03125).abs() < 1e-12);
}
