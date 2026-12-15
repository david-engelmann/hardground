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
