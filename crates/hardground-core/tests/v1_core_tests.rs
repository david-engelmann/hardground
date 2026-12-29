//! Unit and integration tests for v1.0.0 modules: quarantine, stats/e-values,
//! DSSE in-toto attestations, retention battery, and public dataset importers.

use std::collections::BTreeMap;
use std::fs;

use hardground_core::{
    AzrConfig, GatePolicy, GraderSpec, ImportPreset, PromotionConfig, RetentionConfig, SplitConfig,
    TaskDomain, TaskInput, TaskOrigin, TaskProvenance, base64_decode, base64_encode,
    build_eval_cone, build_reference_quarantine, build_vtb_bundle, create_dsse_attestation,
    evaluate_pre_loop_gate, evaluate_promotion_jsonl, evaluate_retention_battery,
    exact_mcnemar_pvalue, filter_quarantined_tasks, generate_signing_key, import_preset_jsonl,
    load_reference_quarantine, paired_e_value, paired_z_score, row_key, sequential_e_process,
    sign_vtb_bundle, stouffer_combined_z, synthesize_azr_triplets, verify_dsse_attestation,
    verify_reference_quarantine,
};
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
            source_uri: "hardground://test".to_string(),
            license: "Apache-2.0".to_string(),
            regime: None,
            solve_rate_estimate: None,
        },
    }
}

#[test]
fn quarantine_sign_verify_and_filter_roundtrip() {
    let dir = tempdir().unwrap();
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();

    let t1 = make_sql_task(
        "t1",
        "Sum north orders",
        "SELECT SUM(a) FROM orders_n;",
        true,
    );
    let t2 = make_sql_task("t2", "Bad reference row", "SELECT bogus FROM ghost;", false);
    let t3 = make_sql_task(
        "t3",
        "Count west clients",
        "SELECT COUNT(c) FROM clients_w;",
        true,
    );

    let k2 = row_key(&t2.prompt, &t2.reference);
    assert_eq!(k2.len(), 16);
    assert_ne!(k2, row_key(&t1.prompt, &t1.reference));

    let q = build_reference_quarantine("sql_suite", "dec17_audit", &[k2.clone(), k2], Some(&sk))
        .unwrap();
    assert_eq!(q.rejected_count, 1);
    verify_reference_quarantine(&q, Some(&vk)).unwrap();

    let path = dir.path().join("quarantine.json");
    fs::write(&path, serde_json::to_vec_pretty(&q).unwrap()).unwrap();
    let loaded = load_reference_quarantine(&path, Some(&vk)).unwrap();
    assert_eq!(loaded.quarantine_sha256, q.quarantine_sha256);

    let other_sk = generate_signing_key().unwrap();
    assert!(verify_reference_quarantine(&q, Some(&other_sk.verifying_key())).is_err());

    let (kept, dropped) = filter_quarantined_tasks(&[t1, t2, t3], &loaded);
    assert_eq!(dropped, 1);
    assert_eq!(kept.len(), 2);
}

#[test]
fn stats_mcnemar_evalue_and_promotion_gate() {
    assert!((paired_z_score(16, 4) - 12.0 / 20.0_f64.sqrt()).abs() < 1e-12);
    assert_eq!(paired_z_score(0, 0), 0.0);
    assert!((stouffer_combined_z(&[2.0, 2.0, 2.0, 2.0]) - 4.0).abs() < 1e-12);
    assert!((exact_mcnemar_pvalue(10, 0) - 2.0 / 1024.0).abs() < 1e-12);

    let e_null = paired_e_value(5, 5, 0.05).unwrap();
    assert!(!e_null.reject_null);
    let e_win = paired_e_value(20, 2, 0.01).unwrap();
    assert!(e_win.reject_null);
    assert!(e_win.e_value >= 100.0);

    let seq = sequential_e_process(&[(8, 1), (9, 1), (7, 1)], 0.05).unwrap();
    assert!(seq.reject_null);
    assert!(seq.max_e_value >= 20.0);

    // Exact H0 expectation check for n=0..=10
    for n in 0..=10usize {
        let mut exp = 0.0;
        for w in 0..=n {
            let mut c: u64 = 1;
            let k = w.min(n - w);
            for i in 1..=k {
                c = c * ((n - i + 1) as u64) / (i as u64);
            }
            let e = paired_e_value(w, n - w, 0.05).unwrap().e_value;
            exp += ((c as f64) / ((1u64 << n) as f64)) * e;
        }
        assert!((exp - 1.0).abs() < 1e-10, "E[E]={exp} for n={n}");
    }

    let dir = tempdir().unwrap();
    let base_path = dir.path().join("base.jsonl");
    let cand_path = dir.path().join("cand.jsonl");
    let mut base_lines = String::new();
    let mut cand_lines = String::new();
    for i in 0..40 {
        let b = i < 10;
        let c = i < 28; // 18 wins, 0 losses
        base_lines.push_str(&format!("{{\"id\":\"q{i}\",\"correct\":{b}}}\n"));
        cand_lines.push_str(&format!("{{\"id\":\"q{i}\",\"correct\":{c}}}\n"));
    }
    fs::write(&base_path, &base_lines).unwrap();
    fs::write(&cand_path, &cand_lines).unwrap();

    let battery = evaluate_retention_battery(
        &[("sql".to_string(), base_path.clone(), cand_path.clone())],
        &RetentionConfig::default(),
    )
    .unwrap();
    assert!(battery.passed);
    assert!(battery.vetoed_tasks.is_empty());

    let promo = evaluate_promotion_jsonl(
        &base_path,
        &cand_path,
        &PromotionConfig {
            min_n: 30,
            z_threshold: 2.0,
            require_evalue: true,
            evalue_alpha: 0.01,
            anchor_kl: Some(0.001),
            kl_budget: Some(0.003362),
            total_variation: Some(0.02),
            tv_cap: Some(0.05),
        },
        Some(&battery),
    )
    .unwrap();
    assert!(promo.promote);
    assert_eq!(promo.wins, 18);
    assert_eq!(promo.losses, 0);
}

#[test]
fn dsse_in_toto_attestation_roundtrip_and_tamper_rejection() {
    let encoded = base64_encode(b"hardground-dsse-v1");
    assert_eq!(base64_decode(&encoded).unwrap(), b"hardground-dsse-v1");
    assert!(base64_decode("abc").is_err());

    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();
    let train_queries = [
        "SELECT SUM(val_0) FROM ledger_0 WHERE code_0 = 'alpha_0';",
        "SELECT COUNT(val_1), val_1 FROM ledger_1 WHERE code_1 = 'alpha_1' GROUP BY val_1;",
        "SELECT val_2 + 1 FROM ledger_2 WHERE code_2 = 'alpha_2' ORDER BY val_2 DESC;",
        "SELECT AVG(val_3) FROM ledger_3 WHERE code_3 = 'alpha_3' AND val_3 > 10;",
        "SELECT MAX(val_4), MIN(val_4) FROM ledger_4 WHERE code_4 = 'alpha_4';",
        "SELECT val_5 FROM ledger_5 WHERE code_5 IN ('alpha_5', 'beta_5') LIMIT 5;",
    ];
    let train_pool: Vec<TaskInput> = (0..6)
        .map(|i| {
            make_sql_task(
                &format!("tr_{i}"),
                &format!("Compute metric_{i} on ledger_{i} where code equals alpha_{i}."),
                train_queries[i],
                true,
            )
        })
        .collect();
    let test_queries = [
        "SELECT COUNT(pk_0) FROM vault_0 WHERE region_0 = 'zeta_0' AND pk_0 > 0;",
        "SELECT pk_1, SUM(pk_1) FROM vault_1 WHERE region_1 = 'zeta_1' GROUP BY pk_1 ORDER BY pk_1;",
    ];
    let test_pool: Vec<TaskInput> = (0..2)
        .map(|i| {
            make_sql_task(
                &format!("te_{i}"),
                &format!("Inspect bucket_{i} on vault_{i} for region zeta_{i}."),
                test_queries[i],
                true,
            )
        })
        .collect();

    let cfg = SplitConfig {
        seed: 7,
        dev_size: 1,
        anchor_size: 1,
        exclude_tail: 0,
        max_cross_split_jaccard: 0.85,
        ..SplitConfig::default()
    };
    let mut bundle =
        build_vtb_bundle("b-v1", "suite_v1", &train_pool, &test_pool, &cfg, None).unwrap();
    sign_vtb_bundle(&mut bundle, &sk).unwrap();

    let gate = evaluate_pre_loop_gate(
        &bundle,
        None,
        None,
        &GatePolicy {
            require_bundle_signature: true,
            require_grader_soundness: false,
            ..GatePolicy::default()
        },
        Some(&vk),
        Some(&sk),
    )
    .unwrap();
    assert!(gate.passed);

    let cone = build_eval_cone(
        &bundle,
        &bundle.integrity.manifest_sha256,
        BTreeMap::new(),
        BTreeMap::new(),
    )
    .unwrap();
    let q =
        build_reference_quarantine("suite_v1", "audit", &["deadbeef01234567".into()], Some(&sk))
            .unwrap();

    let mut env = create_dsse_attestation(&bundle, &gate, Some(&cone), Some(&q), &sk).unwrap();
    let stmt = verify_dsse_attestation(&env, &vk).unwrap();
    assert_eq!(stmt.subject.len(), 4);
    assert_eq!(
        stmt.predicate["eval_cone_blake3"].as_str(),
        Some(cone.eval_cone_blake3.as_str())
    );

    let other_sk = generate_signing_key().unwrap();
    assert!(verify_dsse_attestation(&env, &other_sk.verifying_key()).is_err());

    env.payload = base64_encode(b"{\"tampered\":true}");
    assert!(verify_dsse_attestation(&env, &vk).is_err());

    let mut edited_gate = gate.clone();
    edited_gate.passed = false;
    assert!(create_dsse_attestation(&bundle, &edited_gate, None, None, &sk).is_err());

    let mut wrong_bundle = bundle.clone();
    wrong_bundle.bundle_id = "different-bundle".to_string();
    assert!(create_dsse_attestation(&wrong_bundle, &gate, None, None, &sk).is_err());
}

#[test]
fn importers_cover_all_five_presets() {
    let text2sql = r#"{"sql_prompt":"List users","sql_context":"CREATE TABLE u (id INT);","sql":"SELECT id FROM u;"}"#;
    let out = import_preset_jsonl(ImportPreset::Text2Sql, text2sql, "uri", "apache", true).unwrap();
    assert_eq!(out[0].domain, TaskDomain::Sql);

    let gsm8k = "{\"question\":\"2+2?\",\"answer\":\"#### 4\"}";
    let out = import_preset_jsonl(ImportPreset::Gsm8k, gsm8k, "uri", "mit", true).unwrap();
    assert_eq!(out[0].domain, TaskDomain::Math);

    let mbpp = r#"{"task_id":1,"text":"Add","code":"def add(a,b): return a+b","test_list":["assert add(1,2)==3"]}"#;
    let out = import_preset_jsonl(ImportPreset::Mbpp, mbpp, "uri", "cc-by", true).unwrap();
    assert_eq!(out[0].domain, TaskDomain::Python);

    let he = r#"{"task_id":"HE/0","prompt":"def f():","canonical_solution":" return 1","test":"assert f()==1"}"#;
    let out = import_preset_jsonl(ImportPreset::HumanEval, he, "uri", "mit", true).unwrap();
    assert_eq!(out[0].domain, TaskDomain::Python);

    let spider =
        r#"{"question":"Count singers","query":"SELECT COUNT(*) FROM singer;","db_id":"concert"}"#;
    let out = import_preset_jsonl(ImportPreset::Spider, spider, "uri", "cc-by", false).unwrap();
    assert_eq!(out[0].domain, TaskDomain::Sql);
}

#[test]
fn azr_sql_and_json_kernel_verify_run_in_process() {
    let sql = synthesize_azr_triplets(
        &AzrConfig {
            domain: TaskDomain::Sql,
            count: 6,
            seed: 42,
            kernel_verify: true,
            ..AzrConfig::default()
        },
        &[],
    )
    .unwrap();
    assert_eq!(sql.len(), 6);

    let js = synthesize_azr_triplets(
        &AzrConfig {
            domain: TaskDomain::Json,
            count: 6,
            seed: 42,
            kernel_verify: true,
            ..AzrConfig::default()
        },
        &[],
    )
    .unwrap();
    assert_eq!(js.len(), 6);
}

#[test]
fn frozen_v0_4_0_fixtures_verify_unmodified() {
    let fixture_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/v0_4_0");
    let vk =
        hardground_core::read_public_key_file(&fixture_dir.join("vtb_v0_4_0.pub.hex")).unwrap();
    let bundle =
        hardground_core::verify_vtb_bundle_path(&fixture_dir.join("vtb_v0_4_0.json"), Some(&vk))
            .unwrap();
    assert_eq!(bundle.bundle_id, "fixture-v0-4-0");

    let cone_raw = fs::read_to_string(fixture_dir.join("eval_cone_v0_4_0.json")).unwrap();
    let cone: hardground_core::EvalCone = serde_json::from_str(&cone_raw).unwrap();
    hardground_core::verify_eval_cone(&cone).unwrap();
    assert_eq!(cone.task, "compat_sql");

    let grader_raw = fs::read_to_string(fixture_dir.join("grader_v0_4_0.json")).unwrap();
    hardground_core::verify_grader_report_json(&grader_raw, Some(&vk), true).unwrap();
}
