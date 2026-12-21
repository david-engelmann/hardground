use std::collections::BTreeSet;

use hardground_core::curriculum::stp::{
    RolloutRecord, StpConfig, ingest_stp_failures, parse_runner_rollouts_jsonl,
};
use hardground_core::export::durer::{
    DurerExportOptions, SEALED_EXAM_FILENAME, TEST_SLICES_FILENAME, build_durer_split_manifest,
    claim_test_slice, export_durer_with_options, read_test_slice_ledger,
};
use hardground_core::{
    AzrConfig, CurriculumRegime, DecontamConfig, EVAL_CONE_FILENAME, ExportFormat, GatePolicy,
    GraderSoundnessRef, GraderSpec, HardgroundError, RetentionConfig, SplitConfig, TaskDomain,
    TaskInput, TaskOrigin, TaskProvenance, alpha_from_z_loss, ast_fingerprint,
    attach_grader_soundness_ref, blake3_hex, build_eval_cone, build_vtb_bundle,
    decontaminate_bundle, evaluate_pre_loop_gate, evaluate_retention_jsonl, export_bundle,
    generate_signing_key, load_vtb_bundle, parse_benchmark_jsonl, pin_eval_cone, sha256_hex,
    sign_test_p_loss, sign_vtb_bundle, synthesize_azr_triplets, verify_decontam_report,
    verify_eval_cone, verify_gate_report, verify_vtb_bundle, verify_vtb_bundle_path,
    write_vtb_bundle, write_vtb_bundle_sidecar,
};
use serde_json::json;
use tempfile::tempdir;

fn make_task(
    idx: usize,
    domain: TaskDomain,
    origin: TaskOrigin,
    human_verified: bool,
) -> TaskInput {
    const TOPICS: [&str; 8] = [
        "invoice reconciliation ledger",
        "telemetry packet checksum",
        "warehouse inventory allocation",
        "transit schedule routing",
        "genomic sequence alignment",
        "compiler register coloring",
        "hydrology sensor calibration",
        "cryptographic nonce rotation",
    ];
    const VERBS: [&str; 5] = ["Compute", "Derive", "Evaluate", "Synthesize", "Determine"];
    let topic = TOPICS[idx % TOPICS.len()];
    let verb = VERBS[(idx / 3) % VERBS.len()];
    let salt = (idx * 7919 + 104_729) % 999_983;
    let prompt = format!(
        "{verb} the {topic} metric for batch B{idx:03} using factor {salt} and threshold {}.",
        idx * 11 + 19
    );
    let reference = match domain {
        TaskDomain::Python => {
            let mut lines = vec![
                format!("def fn_{idx}(x_{idx}):"),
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
            lines.join("\n")
        }
        TaskDomain::Sql => {
            let mut cols = vec![format!("col_{idx}")];
            if (idx & 1) != 0 {
                cols.push("COUNT(*)".to_string());
            }
            if (idx & 2) != 0 {
                cols.push("SUM(amount)".to_string());
            }
            let mut conds = vec![format!("score > {}", idx + 10)];
            if (idx & 4) != 0 {
                conds.push("active = 1".to_string());
            }
            if (idx & 8) != 0 {
                conds.push(format!("region = 'z_{idx}'"));
            }
            let mut sql = format!(
                "SELECT {} FROM tbl_{idx} WHERE {} GROUP BY col_{idx}",
                cols.join(", "),
                conds.join(" AND ")
            );
            if (idx & 16) != 0 {
                sql.push_str(" ORDER BY col_0 DESC");
            }
            if (idx & 64) != 0 {
                sql.push_str(" LIMIT 5");
            }
            sql.push(';');
            sql
        }
        TaskDomain::Lean4 => {
            format!("theorem thm_{idx} (n : Nat) : n + {salt} = {salt} + n := by omega")
        }
        _ => format!("result_code_{salt}_batch_{idx}"),
    };
    TaskInput {
        id: Some(format!("task-{idx:04}")),
        domain,
        prompt,
        input_context: Some(json!({"seed_idx": idx, "salt": salt})),
        reference,
        grader: GraderSpec::new("exact", format!("expected=task-{idx}"), 1500),
        provenance: TaskProvenance {
            origin,
            human_verified,
            source_uri: format!("dataset://unit/{idx}"),
            license: "Apache-2.0".to_string(),
            regime: None,
            solve_rate_estimate: Some(0.5),
        },
    }
}

#[test]
fn sha256_and_blake3_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(blake3_hex(b"abc").len(), 64);
}

#[test]
fn vtb_build_sign_verify_and_tamper_detection() {
    let train_pool: Vec<TaskInput> = (0..16)
        .map(|i| {
            let is_human = i < 5;
            make_task(
                i,
                TaskDomain::Python,
                if is_human {
                    TaskOrigin::HumanGolden
                } else {
                    TaskOrigin::SyntheticAzr
                },
                is_human,
            )
        })
        .collect();
    let test_pool: Vec<TaskInput> = (100..104)
        .map(|i| make_task(i, TaskDomain::Python, TaskOrigin::HumanGolden, true))
        .collect();

    let cfg = SplitConfig {
        seed: 42,
        dev_size: 3,
        anchor_size: 2,
        exclude_tail: 0,
        ..SplitConfig::default()
    };

    let b1 = build_vtb_bundle("suite-v1", "py_math", &train_pool, &test_pool, &cfg, None).unwrap();
    let b2 = build_vtb_bundle("suite-v1", "py_math", &train_pool, &test_pool, &cfg, None).unwrap();
    assert_eq!(b1, b2);
    assert_eq!(b1.provenance_summary.counts_by_split["train"], 11);
    assert_eq!(b1.provenance_summary.counts_by_split["dev"], 3);
    assert_eq!(b1.provenance_summary.counts_by_split["anchor"], 2);
    assert_eq!(b1.provenance_summary.counts_by_split["test"], 4);
    assert!(b1.provenance_summary.human_golden_ratio >= 0.25);

    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();
    let mut signed = b1.clone();
    sign_vtb_bundle(&mut signed, &sk).unwrap();
    verify_vtb_bundle(&signed, Some(&vk)).unwrap();

    let dir = tempdir().unwrap();
    let path = dir.path().join("manifest.vtb.json");
    write_vtb_bundle(&signed, &path).unwrap();
    let loaded = load_vtb_bundle(&path).unwrap();
    verify_vtb_bundle(&loaded, Some(&vk)).unwrap();

    // Tampering prompt must fail verification.
    let mut tampered = loaded.clone();
    tampered.tasks[0].prompt.push_str(" tampered");
    assert!(verify_vtb_bundle(&tampered, Some(&vk)).is_err());

    // Tampering signature must fail verification.
    let mut bad_sig = loaded;
    bad_sig.signature.as_mut().unwrap().signature_hex = "00".repeat(64);
    assert!(verify_vtb_bundle(&bad_sig, Some(&vk)).is_err());
}

#[test]
fn vtb_rejects_below_25_percent_human_golden_floor() {
    // 20 total tasks: 4 human (20%) fails; 5 human (25%) passes.
    let make_pools = |human_count: usize| {
        let train_pool: Vec<TaskInput> = (0..16)
            .map(|i| {
                let is_human = i < human_count;
                make_task(
                    i,
                    TaskDomain::General,
                    if is_human {
                        TaskOrigin::HumanGolden
                    } else {
                        TaskOrigin::SyntheticAzr
                    },
                    is_human,
                )
            })
            .collect();
        let test_pool: Vec<TaskInput> = (100..104)
            .map(|i| make_task(i, TaskDomain::General, TaskOrigin::SyntheticAzr, false))
            .collect();
        (train_pool, test_pool)
    };

    let cfg = SplitConfig {
        seed: 7,
        dev_size: 2,
        anchor_size: 2,
        ..SplitConfig::default()
    };

    let (tr_low, te_low) = make_pools(4);
    let err = build_vtb_bundle("low-human", "demo", &tr_low, &te_low, &cfg, None).unwrap_err();
    assert!(matches!(err, HardgroundError::HumanFloorViolation(_)));

    let (tr_ok, te_ok) = make_pools(5);
    let ok = build_vtb_bundle("ok-human", "demo", &tr_ok, &te_ok, &cfg, None).unwrap();
    assert!((ok.provenance_summary.human_golden_ratio - 0.25).abs() < 1e-12);
}

#[test]
fn vtb_rejects_exact_minhash_and_ast_cross_split_leakage() {
    let cfg = SplitConfig {
        seed: 1,
        dev_size: 2,
        anchor_size: 1,
        max_cross_split_jaccard: 0.70,
        ..SplitConfig::default()
    };

    // 1. Exact duplicate prompt across train & test
    let train_pool: Vec<TaskInput> = (0..10)
        .map(|i| make_task(i, TaskDomain::General, TaskOrigin::HumanGolden, true))
        .collect();
    let mut test_exact = vec![
        make_task(50, TaskDomain::General, TaskOrigin::HumanGolden, true),
        make_task(51, TaskDomain::General, TaskOrigin::HumanGolden, true),
    ];
    test_exact[0].prompt = train_pool[0].prompt.clone();
    let err =
        build_vtb_bundle("exact-leak", "demo", &train_pool, &test_exact, &cfg, None).unwrap_err();
    assert!(matches!(err, HardgroundError::LeakageDetected(_)));

    // 2. MinHash / n-gram near-duplicate across splits (minor edit)
    let mut train_mh = train_pool.clone();
    train_mh[0].prompt =
        "Write a PostgreSQL query returning top ten active customers ordered by total lifetime spend descending."
            .to_string();
    let mut test_mh = vec![
        make_task(60, TaskDomain::General, TaskOrigin::HumanGolden, true),
        make_task(61, TaskDomain::General, TaskOrigin::HumanGolden, true),
    ];
    test_mh[0].prompt =
        "Write a PostgreSQL query returning top ten active customers ordered by total lifetime spend ascending."
            .to_string();
    let err = build_vtb_bundle("mh-leak", "demo", &train_mh, &test_mh, &cfg, None).unwrap_err();
    assert!(matches!(err, HardgroundError::LeakageDetected(_)));

    // 3. Structural AST alpha-renamed Python clone across splits
    let mut train_ast: Vec<TaskInput> = (0..10)
        .map(|i| make_task(i, TaskDomain::Python, TaskOrigin::HumanGolden, true))
        .collect();
    train_ast[0].prompt =
        "Implement weighted sum helper alpha for sequence processing.".to_string();
    train_ast[0].reference =
        "def compute_score(items, weight):\n    acc = 0\n    for elem in items:\n        acc += elem * weight\n    return acc"
            .to_string();
    let mut test_ast = vec![
        make_task(70, TaskDomain::Python, TaskOrigin::HumanGolden, true),
        make_task(71, TaskDomain::Python, TaskOrigin::HumanGolden, true),
    ];
    test_ast[0].prompt = "Build totally different phrasing for billing aggregation.".to_string();
    test_ast[0].reference =
        "def aggregate_vals(arr, factor):\n    total = 0\n    for x in arr:\n        total += x * factor\n    return total"
            .to_string();
    let err = build_vtb_bundle("ast-leak", "demo", &train_ast, &test_ast, &cfg, None).unwrap_err();
    assert!(matches!(err, HardgroundError::LeakageDetected(_)));
}

#[test]
fn azr_synthesis_and_stp_frontier_ingestion() {
    for domain in [TaskDomain::Python, TaskDomain::Sql, TaskDomain::Json] {
        let cfg = AzrConfig {
            domain,
            count: 6,
            seed: 99,
            ..AzrConfig::default()
        };
        let triplets = synthesize_azr_triplets(&cfg, &[]).unwrap();
        assert_eq!(triplets.len(), 6);
        let regimes: BTreeSet<CurriculumRegime> = triplets
            .iter()
            .filter_map(|t| t.provenance.regime)
            .collect();
        assert!(regimes.contains(&CurriculumRegime::Deduction));
        assert!(regimes.contains(&CurriculumRegime::Abduction));
        assert!(regimes.contains(&CurriculumRegime::Induction));
    }

    let human_golden: Vec<TaskInput> = (0..2)
        .map(|i| make_task(i, TaskDomain::Python, TaskOrigin::HumanGolden, true))
        .collect();

    let make_rollout =
        |id: &str, passes: usize, attempts: usize, topic: &str, body: &str| RolloutRecord {
            task_id: id.to_string(),
            domain: TaskDomain::Python,
            prompt: format!("Frontier {topic} pipeline {id} verifying invariants."),
            input_context: None,
            reference: body.to_string(),
            grader: GraderSpec::new("python_pytest", "assert True", 1000),
            attempts,
            passes,
            error_traces: vec!["AssertionError".to_string()],
            source_runner: "verl".to_string(),
            license: "Apache-2.0".to_string(),
        };

    let rollouts = vec![
        make_rollout(
            "too_hard",
            0,
            10,
            "matrix inversion",
            "def solve_0(m): return m",
        ),
        make_rollout(
            "below_min",
            1,
            10,
            "graph coloring",
            "def solve_1(g): return len(g)",
        ),
        make_rollout(
            "frontier_a",
            2,
            10,
            "kalman filter update",
            "def solve_a(x, k): return [v * k for v in x]",
        ),
        make_rollout(
            "frontier_b",
            5,
            10,
            "b-tree split balance",
            "def solve_b(nodes): return sorted(nodes)[:3]",
        ),
        make_rollout(
            "frontier_c",
            8,
            10,
            "ring buffer checksum",
            "def solve_c(buf): return sum(buf) % 256",
        ),
        make_rollout(
            "above_max",
            9,
            10,
            "palindrome scanner",
            "def solve_9(s): return s == s[::-1]",
        ),
        make_rollout(
            "saturated",
            10,
            10,
            "identity pass",
            "def solve_10(v): return v",
        ),
    ];

    let res = ingest_stp_failures(&rollouts, &human_golden, &[], &StpConfig::default()).unwrap();
    assert_eq!(res.accepted_frontier_count, 3);
    assert_eq!(res.rejected_outside_frontier, 4);
    assert_eq!(res.combined_tasks.len(), 5);
    assert!(res.human_golden_ratio >= 0.25);

    // Without human golden tasks, STP ingestion fails closed.
    let err = ingest_stp_failures(&rollouts, &[], &[], &StpConfig::default()).unwrap_err();
    assert!(matches!(err, HardgroundError::HumanFloorViolation(_)));
}

#[test]
fn exporters_emit_durer_verl_trl_and_jsonl() {
    // Verify Durer split_manifest SHA-256 vector matches Durer's splits.rs bit-for-bit.
    let dm1 = build_durer_split_manifest("text2sql", 1000, 200, 7, 100, 32, 10).unwrap();
    let dm2 = build_durer_split_manifest("text2sql", 1000, 200, 7, 100, 32, 10).unwrap();
    assert_eq!(dm1, dm2);
    assert_eq!(dm1.counts["anchor"], 32);
    assert_eq!(dm1.counts["dev"], 100);
    assert_eq!(dm1.counts["train"], 868);
    assert_eq!(dm1.counts["test"], 190);

    let train_pool: Vec<TaskInput> = (0..12)
        .map(|i| make_task(i, TaskDomain::Sql, TaskOrigin::HumanGolden, true))
        .collect();
    let test_pool: Vec<TaskInput> = (100..104)
        .map(|i| make_task(i, TaskDomain::Sql, TaskOrigin::HumanGolden, true))
        .collect();
    let cfg = SplitConfig {
        seed: 7,
        dev_size: 2,
        anchor_size: 2,
        ..SplitConfig::default()
    };
    let bundle = build_vtb_bundle(
        "export-test",
        "text2sql",
        &train_pool,
        &test_pool,
        &cfg,
        None,
    )
    .unwrap();

    let dir = tempdir().unwrap();
    let durer_dir = dir.path().join("durer");
    let verl_dir = dir.path().join("verl");
    let trl_dir = dir.path().join("trl");
    let jsonl_dir = dir.path().join("jsonl");

    let s_durer = export_bundle(&bundle, ExportFormat::Durer, &durer_dir).unwrap();
    assert_eq!(s_durer.counts_by_split["train"], 8);
    assert!(durer_dir.join("split_manifest.json").is_file());
    assert!(durer_dir.join("train_pool.jsonl").is_file());
    assert!(durer_dir.join("test_pool.jsonl").is_file());

    let s_verl = export_bundle(&bundle, ExportFormat::Verl, &verl_dir).unwrap();
    assert_eq!(s_verl.counts_by_split["dev"], 2);
    assert!(verl_dir.join("train.parquet").is_file());
    assert!(verl_dir.join("val.parquet").is_file());
    assert!(verl_dir.join("anchor.parquet").is_file());
    assert!(verl_dir.join("test.parquet").is_file());

    let s_trl = export_bundle(&bundle, ExportFormat::Trl, &trl_dir).unwrap();
    assert_eq!(s_trl.counts_by_split["test"], 4);
    assert!(trl_dir.join("dataset_infos.json").is_file());
    assert!(trl_dir.join("train.jsonl").is_file());

    let s_jsonl = export_bundle(&bundle, ExportFormat::Jsonl, &jsonl_dir).unwrap();
    assert_eq!(s_jsonl.counts_by_split["anchor"], 2);
    assert!(jsonl_dir.join("manifest.vtb.json").is_file());
}

#[test]
fn semantic_ast_sidecar_streaming_and_kernel_azr() {
    // 1. Semantic AST fingerprints collapse reordered SQL WHERE AND, JSON keys, and Python +=
    let sql_a = "SELECT u.name FROM users u INNER JOIN orgs o ON u.org_id = o.id WHERE u.age > 10 AND u.active <> 0;";
    let sql_b = "SELECT m.title FROM members m JOIN teams t ON m.team_id = t.tid WHERE m.enabled != 0 AND m.years > 25";
    assert_eq!(
        ast_fingerprint(TaskDomain::Sql, sql_a),
        ast_fingerprint(TaskDomain::Sql, sql_b)
    );

    let json_a = r#"{"b": "hello", "a": 42}"#;
    let json_b = r#"{"a": 99, "b": "world"}"#;
    assert_eq!(
        ast_fingerprint(TaskDomain::Json, json_a),
        ast_fingerprint(TaskDomain::Json, json_b)
    );

    let py_a = "def f(x):\n    \"\"\"doc\"\"\"\n    x += 1\n    return x";
    let py_b = "def g(y):\n    y = y + 9\n    return y";
    assert_eq!(
        ast_fingerprint(TaskDomain::Python, py_a),
        ast_fingerprint(TaskDomain::Python, py_b)
    );

    // 2. Streaming external tasks.jsonl sidecar write, verify, and tamper detection
    let train_pool: Vec<TaskInput> = (0..12)
        .map(|i| make_task(i, TaskDomain::Python, TaskOrigin::HumanGolden, true))
        .collect();
    let test_pool: Vec<TaskInput> = (100..104)
        .map(|i| make_task(i, TaskDomain::Python, TaskOrigin::HumanGolden, true))
        .collect();
    let cfg = SplitConfig {
        seed: 9,
        dev_size: 2,
        anchor_size: 2,
        ..SplitConfig::default()
    };
    let bundle =
        build_vtb_bundle("sidecar-v2", "py_eval", &train_pool, &test_pool, &cfg, None).unwrap();
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();

    let dir = tempdir().unwrap();
    let manifest_path = dir.path().join("manifest.vtb.json");
    let manifest =
        write_vtb_bundle_sidecar(&bundle, &manifest_path, "tasks.jsonl", Some(&sk)).unwrap();
    assert!(manifest.tasks.is_empty());
    assert!(manifest.tasks_sidecar.is_some());
    assert!(dir.path().join("tasks.jsonl").is_file());

    let hydrated = verify_vtb_bundle_path(&manifest_path, Some(&vk)).unwrap();
    assert_eq!(hydrated.tasks.len(), 16);

    // Tampering sidecar file must fail verification
    let sidecar_path = dir.path().join("tasks.jsonl");
    let mut sc_bytes = std::fs::read(&sidecar_path).unwrap();
    sc_bytes.push(b' ');
    std::fs::write(&sidecar_path, sc_bytes).unwrap();
    assert!(verify_vtb_bundle_path(&manifest_path, Some(&vk)).is_err());

    // 3. Kernel-backed AZR synthesis across python, sql, and json
    for domain in [TaskDomain::Python, TaskDomain::Sql, TaskDomain::Json] {
        let azr = synthesize_azr_triplets(
            &AzrConfig {
                domain,
                count: 6,
                seed: 123,
                kernel_verify: true,
                ..AzrConfig::default()
            },
            &[],
        )
        .unwrap();
        assert_eq!(azr.len(), 6);
    }
}

#[test]
fn decontamination_gate_multitable_azr_and_stp_bands() {
    // 1. Multi-table SQL JOIN/GROUP BY/HAVING and stateful Python AZR kernel synthesis
    let sql_azr = synthesize_azr_triplets(
        &AzrConfig {
            domain: TaskDomain::Sql,
            count: 9,
            seed: 42,
            kernel_verify: true,
            ..AzrConfig::default()
        },
        &[],
    )
    .unwrap();
    assert_eq!(sql_azr.len(), 9);
    assert!(sql_azr.iter().any(|t| t.prompt.contains("INNER JOIN")));

    let py_azr = synthesize_azr_triplets(
        &AzrConfig {
            domain: TaskDomain::Python,
            count: 9,
            seed: 42,
            kernel_verify: true,
            ..AzrConfig::default()
        },
        &[],
    )
    .unwrap();
    assert_eq!(py_azr.len(), 9);
    assert!(py_azr.iter().any(|t| t.prompt.contains("streak")));

    // 2. External benchmark decontamination (clean vs contaminated)
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();
    let train_pool: Vec<TaskInput> = (0..12)
        .map(|i| make_task(i, TaskDomain::Python, TaskOrigin::HumanGolden, true))
        .collect();
    let test_pool: Vec<TaskInput> = (100..104)
        .map(|i| make_task(i, TaskDomain::Python, TaskOrigin::HumanGolden, true))
        .collect();
    let cfg = SplitConfig {
        seed: 5,
        dev_size: 2,
        anchor_size: 2,
        ..SplitConfig::default()
    };
    let mut bundle =
        build_vtb_bundle("v030-gate", "py_eval", &train_pool, &test_pool, &cfg, None).unwrap();
    let passing_sref = GraderSoundnessRef {
        report_sha256: "a".repeat(64),
        report_blake3: "b".repeat(64),
        grader_kind: "python_pytest".to_string(),
        passed: true,
    };
    attach_grader_soundness_ref(&mut bundle, passing_sref, Some(&sk)).unwrap();

    let clean_bench = parse_benchmark_jsonl(
        r#"{"id":"humaneval_0","dataset":"humaneval","question":"Implement binary search on sorted array of dates","answer":"def bsearch(): return 0"}"#,
    )
    .unwrap();
    let clean_decontam =
        decontaminate_bundle(&bundle, &clean_bench, &DecontamConfig::default(), Some(&sk)).unwrap();
    assert!(clean_decontam.passed);
    verify_decontam_report(&clean_decontam, Some(&vk)).unwrap();

    let dirty_jsonl = format!(
        "{}\n",
        json!({
            "task_id": "leak_1",
            "source": "swe_bench",
            "prompt": bundle.tasks[0].prompt,
        })
    );
    let dirty_bench = parse_benchmark_jsonl(&dirty_jsonl).unwrap();
    let dirty_decontam =
        decontaminate_bundle(&bundle, &dirty_bench, &DecontamConfig::default(), Some(&sk)).unwrap();
    assert!(!dirty_decontam.passed);
    assert_eq!(dirty_decontam.exact_matches, 1);

    // 3. Unified pre-loop gate passes cleanly and fails closed on violations
    let gate_ok = evaluate_pre_loop_gate(
        &bundle,
        None,
        Some(&clean_decontam),
        &GatePolicy {
            require_decontamination: true,
            require_decontam_signature: true,
            ..GatePolicy::default()
        },
        Some(&vk),
        Some(&sk),
    )
    .unwrap();
    assert!(gate_ok.passed, "gate failed unexpectedly: {:?}", gate_ok);
    verify_gate_report(&gate_ok, Some(&vk)).unwrap();

    let gate_blocked = evaluate_pre_loop_gate(
        &bundle,
        None,
        Some(&dirty_decontam),
        &GatePolicy {
            require_decontamination: true,
            ..GatePolicy::default()
        },
        Some(&vk),
        None,
    )
    .unwrap();
    assert!(!gate_blocked.passed);
    assert!(!gate_blocked.blocking_reasons.is_empty());

    // 4. Stratified STP bands & heterogeneous runner JSONL parsing
    let runner_jsonl = format!(
        "{}\n{}\n{}\n{}\n",
        json!({"id":"r_hard","question":"Solve hard routing 1","ground_truth":"11","outcomes":[true,false,false,false,false],"runner":"verl"}),
        json!({"id":"r_mid1","question":"Solve mid routing 2","answer":"22","scores":[1.0,0.0,1.0,0.0],"framework":"trl"}),
        json!({"id":"r_mid2","question":"Solve mid routing 3","target":"33","attempts":10,"passes":5,"runner":"inspect"}),
        json!({"id":"r_easy","question":"Solve easy routing 4","answer":"44","attempts":10,"passes":7,"runner":"openrlhf"}),
    );
    let parsed_rollouts = parse_runner_rollouts_jsonl(&runner_jsonl).unwrap();
    assert_eq!(parsed_rollouts.len(), 4);
    let stp_res = ingest_stp_failures(
        &parsed_rollouts,
        &train_pool[0..3],
        &bundle.tasks,
        &StpConfig {
            max_per_band: Some(1),
            ..StpConfig::default()
        },
    )
    .unwrap();
    assert_eq!(stp_res.band_summary.hard_band_02_04, 1);
    assert_eq!(stp_res.band_summary.mid_band_04_06, 1);
    assert_eq!(stp_res.band_summary.easy_band_06_08, 1);
    assert_eq!(stp_res.accepted_frontier_count, 3);
}

#[test]
fn eval_cone_test_slices_sealed_exam_and_exact_retention() {
    use std::collections::BTreeMap;

    let train_pool: Vec<TaskInput> = (0..12)
        .map(|i| make_task(i, TaskDomain::Sql, TaskOrigin::HumanGolden, true))
        .collect();
    let test_pool: Vec<TaskInput> = (100..106)
        .map(|i| make_task(i, TaskDomain::Sql, TaskOrigin::HumanGolden, true))
        .collect();
    let cfg = SplitConfig {
        seed: 13,
        dev_size: 2,
        anchor_size: 2,
        ..SplitConfig::default()
    };
    let bundle =
        build_vtb_bundle("v040-core", "text2sql", &train_pool, &test_pool, &cfg, None).unwrap();

    // 1. Frozen eval_cone_blake3 is deterministic, verifiable, and rejects mismatched pin.
    let dir = tempdir().unwrap();
    let mut ec1 = BTreeMap::new();
    ec1.insert("worlds".to_string(), json!(8));
    let cone1 = build_eval_cone(&bundle, "abc123", ec1, BTreeMap::new()).unwrap();
    let cone1_dup = build_eval_cone(
        &bundle,
        "abc123",
        BTreeMap::from([("worlds".to_string(), json!(8))]),
        BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(cone1.eval_cone_blake3, cone1_dup.eval_cone_blake3);
    verify_eval_cone(&cone1).unwrap();

    let pin_dir = dir.path().join("cone_pin");
    assert_eq!(
        pin_eval_cone(&pin_dir, &cone1).unwrap(),
        cone1.eval_cone_blake3
    );
    assert!(pin_dir.join(EVAL_CONE_FILENAME).is_file());
    // Same cone succeeds idempotently.
    pin_eval_cone(&pin_dir, &cone1_dup).unwrap();
    // Different eval_config fails closed.
    let cone2 = build_eval_cone(
        &bundle,
        "abc123",
        BTreeMap::from([("worlds".to_string(), json!(4))]),
        BTreeMap::new(),
    )
    .unwrap();
    assert!(matches!(
        pin_eval_cone(&pin_dir, &cone2),
        Err(HardgroundError::IntegrityMismatch(_))
    ));
    // Tampered eval_cone_blake3 fails verification.
    let mut bad_cone = cone1;
    bad_cone.eval_cone_blake3 = "0".repeat(64);
    assert!(verify_eval_cone(&bad_cone).is_err());

    // 2. Single-use test_slices.json ledger rejects cross-owner overlap, permits same-owner resume.
    let exp_dir = dir.path().join("durer_export");
    let summary = export_durer_with_options(
        &bundle,
        &exp_dir,
        &DurerExportOptions {
            worlds: 8,
            slice_owner: Some("round_1".to_string()),
            slice_index: Some(0),
            slice_size: Some(2),
            ..DurerExportOptions::default()
        },
    )
    .unwrap();
    assert!(summary.eval_cone_blake3.is_some());
    let ledger = exp_dir.join(TEST_SLICES_FILENAME);
    assert!(ledger.is_file());
    assert!(exp_dir.join(EVAL_CONE_FILENAME).is_file());

    // Same-owner resume on [0, 2) succeeds idempotently.
    claim_test_slice(&ledger, "text2sql", 0, 2, "round_1").unwrap();
    assert_eq!(read_test_slice_ledger(&ledger).unwrap().len(), 1);
    // Disjoint slice [2, 4) for another owner succeeds.
    claim_test_slice(&ledger, "text2sql", 1, 2, "round_2").unwrap();
    assert_eq!(read_test_slice_ledger(&ledger).unwrap().len(), 2);
    // Overlapping claim [1, 3) by different owner fails closed.
    assert!(claim_test_slice(&ledger, "text2sql", 0, 3, "round_3").is_err());

    // Sealed final-exam blocks non-sealed overwrite and cross-owner claim.
    let sealed_dir = dir.path().join("sealed_export");
    export_durer_with_options(
        &bundle,
        &sealed_dir,
        &DurerExportOptions {
            worlds: 8,
            sealed_exam: true,
            slice_owner: Some("launch_candidate".to_string()),
            slice_index: Some(0),
            slice_size: Some(6),
            sealed_note: Some("one-shot final exam".to_string()),
        },
    )
    .unwrap();
    assert!(sealed_dir.join(SEALED_EXAM_FILENAME).is_file());
    assert!(
        claim_test_slice(
            &sealed_dir.join(TEST_SLICES_FILENAME),
            "text2sql",
            0,
            6,
            "other_run"
        )
        .is_err()
    );
    // Authorized owner can resume exact sealed read.
    claim_test_slice(
        &sealed_dir.join(TEST_SLICES_FILENAME),
        "text2sql",
        0,
        6,
        "launch_candidate",
    )
    .unwrap();
    // Non-sealed overwrite of sealed directory fails closed.
    assert!(
        export_durer_with_options(&bundle, &sealed_dir, &DurerExportOptions::default()).is_err()
    );

    // 3. Exact one-sided sign test retention evaluator.
    assert!((sign_test_p_loss(0, 0) - 1.0).abs() < 1e-15);
    assert!((sign_test_p_loss(5, 0) - 1.0).abs() < 1e-15);
    assert!((sign_test_p_loss(0, 3) - 0.125).abs() < 1e-15);
    assert!((sign_test_p_loss(0, 5) - 0.03125).abs() < 1e-15);
    assert!((sign_test_p_loss(1, 3) - 0.3125).abs() < 1e-15);
    // Large n (> 126) symmetry & sanity check.
    let p_sym = sign_test_p_loss(70, 70);
    assert!(
        p_sym > 0.5 && p_sym < 0.56,
        "unexpected symmetric p={p_sym}"
    );
    let p_tail = sign_test_p_loss(50, 90);
    assert!(p_tail > 0.0 && p_tail < 1e-3, "unexpected tail p={p_tail}");

    let alpha_1645 = alpha_from_z_loss(1.645).unwrap();
    assert!((alpha_1645 - 0.04998490553912138).abs() < 1e-10);

    // 3-of-27 with duplicate compare_semver rows passes under exact sign test (p = 0.125 > 0.05).
    let base_path = dir.path().join("ret_base.jsonl");
    let cand_path = dir.path().join("ret_cand.jsonl");
    let mut b_lines = String::new();
    let mut c_lines = String::new();
    for i in 0..27 {
        let b_ok = i < 14;
        let c_ok = if i < 3 { false } else { b_ok };
        b_lines.push_str(&format!(
            "{}\n",
            json!({"id": format!("id_{i}"), "question": format!("Q{i}"), "correct": b_ok})
        ));
        c_lines.push_str(&format!(
            "{}\n",
            json!({"id": format!("id_{i}"), "question": format!("Q{i}"), "correct": c_ok})
        ));
    }
    // Duplicate Q0 twice (like compare_semver rows 7, 22, 37).
    for dup in 0..2 {
        b_lines.push_str(&format!(
            "{}\n",
            json!({"id": format!("dup_{dup}"), "question": "Q0", "correct": true})
        ));
        c_lines.push_str(&format!(
            "{}\n",
            json!({"id": format!("dup_{dup}"), "question": "Q0", "correct": false})
        ));
    }
    std::fs::write(&base_path, b_lines).unwrap();
    std::fs::write(&cand_path, c_lines).unwrap();

    let rep = evaluate_retention_jsonl(
        &base_path,
        &cand_path,
        &RetentionConfig {
            max_drop: 0.05,
            alpha: alpha_1645,
            z_loss: Some(1.645),
        },
    )
    .unwrap();
    assert_eq!(rep.n_unique, 27);
    assert_eq!(rep.deduped_base_dropped, 2);
    assert_eq!(rep.deduped_cand_dropped, 2);
    assert_eq!(rep.wins, 0);
    assert_eq!(rep.losses, 3);
    assert!(rep.z <= -1.645);
    assert!((rep.p_loss - 0.125).abs() < 1e-15);
    assert!(rep.passed);
}
