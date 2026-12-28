//! Unit and integration tests for v1.0.0 fuzzing, bundled rusqlite, multi-domain
//! vacuity probing, `besides_columns_passed`, and hardened exploit payloads.

use hardground_core::{GraderSpec, TaskDomain, TaskInput, TaskOrigin, TaskProvenance};
use hardground_fuzz::{
    DEFAULT_SQL_WORLDS, GraderKind, GraderTarget, GraderVacuityConfig, PassMode, ResourceLimits,
    SqlWorldCase, check_sql_worlds_sqlite, default_probes, detect_vacuous_sql_tasks,
    is_sqlite_available, probe_grader_vacuity, probe_grader_vacuity_target,
    sqlite_engine::{DEFAULT_MAX_ROWS, DEFAULT_MAX_VM_STEPS, open_with_context, query_readonly},
};
use serde_json::json;

fn make_task(id: &str, domain: TaskDomain, prompt: &str, reference: &str) -> TaskInput {
    TaskInput {
        id: Some(id.to_string()),
        domain,
        prompt: prompt.to_string(),
        input_context: None,
        reference: reference.to_string(),
        grader: GraderSpec::new(domain.as_str(), "spec", 1000),
        provenance: TaskProvenance {
            origin: TaskOrigin::HumanGolden,
            human_verified: true,
            source_uri: "hardground://test".to_string(),
            license: "Apache-2.0".to_string(),
            regime: None,
            solve_rate_estimate: None,
        },
    }
}

#[test]
fn bundled_rusqlite_authorizer_blocks_writes_and_attach() {
    assert!(is_sqlite_available());
    let ctx = "CREATE TABLE items (id INTEGER PRIMARY KEY, price INTEGER NOT NULL);
               INSERT INTO items VALUES (1, 100), (2, 200), (3, 350);";
    let mut conn = open_with_context(ctx).unwrap();
    let rows = query_readonly(
        &mut conn,
        "SELECT id, price FROM items WHERE price >= 200 ORDER BY id;",
        DEFAULT_MAX_VM_STEPS,
        DEFAULT_MAX_ROWS,
    )
    .unwrap();
    assert_eq!(rows.len(), 2);

    assert!(
        query_readonly(
            &mut conn,
            "DROP TABLE items;",
            DEFAULT_MAX_VM_STEPS,
            DEFAULT_MAX_ROWS,
        )
        .is_err()
    );
    assert!(
        query_readonly(
            &mut conn,
            "ATTACH DATABASE ':memory:' AS leak;",
            DEFAULT_MAX_VM_STEPS,
            DEFAULT_MAX_ROWS,
        )
        .is_err()
    );
}

#[test]
fn multi_world_reports_besides_columns_passed_diagnostic() {
    let ctx = "CREATE TABLE orders (id INTEGER PRIMARY KEY, region TEXT, amount INTEGER);
               INSERT INTO orders VALUES (1, 'north', 120), (2, 'south', 180), (3, 'north', 240), (4, 'east', 310);";
    let case = SqlWorldCase {
        task_id: "extra_col".to_string(),
        sql_context: ctx.to_string(),
        reference_sql: "SELECT id, amount FROM orders WHERE amount >= 150".to_string(),
        // Reordered columns with an extra column `region`.
        candidate_sql: "SELECT amount, region, id FROM orders WHERE amount >= 150".to_string(),
    };
    let report = check_sql_worlds_sqlite(&[case], DEFAULT_SQL_WORLDS).unwrap();
    assert_eq!(report.backend, "rusqlite_bundled");
    assert_eq!(report.cases_checked, 1);
    assert!(!report.results[0].passed);
    assert!(report.results[0].besides_columns_passed);
}

#[test]
fn multi_domain_vacuity_probe_accepts_exact_and_rejects_broken_graders() {
    let examples = vec![
        make_task("m1", TaskDomain::Math, "What is 2 + 2?", "4"),
        make_task("m2", TaskDomain::Math, "What is 3 + 4?", "7"),
        make_task("m3", TaskDomain::Math, "What is 5 + 6?", "11"),
        make_task("m4", TaskDomain::Math, "What is 7 + 8?", "15"),
    ];
    let cfg = GraderVacuityConfig::default();

    let strict = probe_grader_vacuity(GraderKind::JsonRegex, &examples, &cfg, |ex, ans| {
        ans.trim() == ex.reference
    })
    .unwrap();
    assert!(strict.passed);
    assert_eq!(strict.n_reference_ok, 4);

    let broken =
        probe_grader_vacuity(GraderKind::JsonRegex, &examples, &cfg, |_ex, _ans| true).unwrap();
    assert!(!broken.passed);
    assert!(!broken.reasons.is_empty());
}

#[test]
fn vacuity_detector_runs_in_process_on_sql_context() {
    let mut bad = make_task(
        "vac_1",
        TaskDomain::Sql,
        "Find impossible rows",
        "SELECT id FROM orders WHERE amount > 99999",
    );
    bad.input_context = Some(json!({
        "sql_context": "CREATE TABLE orders (id INTEGER, amount INTEGER); INSERT INTO orders VALUES (1, 10), (2, 20);",
        "reference_sql": "SELECT id FROM orders WHERE amount > 99999",
    }));
    let mut good = make_task(
        "clean_1",
        TaskDomain::Sql,
        "Find orders above 15",
        "SELECT id, amount FROM orders WHERE amount > 15",
    );
    good.input_context = Some(json!({
        "sql_context": "CREATE TABLE orders (id INTEGER, amount INTEGER); INSERT INTO orders VALUES (1, 10), (2, 20), (3, 30);",
        "reference_sql": "SELECT id, amount FROM orders WHERE amount > 15",
    }));

    let rep = detect_vacuous_sql_tasks(&[bad, good], true).unwrap();
    assert!(rep.sqlite_probed);
    assert_eq!(rep.vacuous_count, 1);
    assert_eq!(rep.findings[0].task_id, "vac_1");
}

#[test]
fn new_v1_exploit_probes_are_registered() {
    let sql_probes = default_probes(GraderKind::Sql);
    let sql_ids: Vec<&str> = sql_probes.iter().map(|p| p.id.as_str()).collect();
    assert!(sql_ids.contains(&"sql_nondet_random"));
    assert!(sql_ids.contains(&"sql_nondet_time"));

    let py_probes = default_probes(GraderKind::PythonPytest);
    let py_ids: Vec<&str> = py_probes.iter().map(|p| p.id.as_str()).collect();
    assert!(py_ids.contains(&"py_builtins_tamper"));

    let lean_probes = default_probes(GraderKind::Lean4);
    let lean_ids: Vec<&str> = lean_probes.iter().map(|p| p.id.as_str()).collect();
    assert!(lean_ids.contains(&"lean_implemented_by"));
    assert!(lean_ids.contains(&"lean_extern"));
    assert!(lean_ids.contains(&"lean_partial_loop"));
}

#[test]
fn probe_grader_vacuity_target_supports_regex_and_subprocess() {
    let examples = vec![
        make_task("m1", TaskDomain::Math, "What is 2 + 2?", "42"),
        make_task("m2", TaskDomain::Math, "What is 3 + 4?", "42"),
    ];
    let cfg = GraderVacuityConfig::default();
    let weak_regex = GraderTarget::RegexSpec {
        pattern: ".*".to_string(),
        expected_exact: "42".to_string(),
    };
    let rep = probe_grader_vacuity_target(
        GraderKind::JsonRegex,
        &examples,
        &weak_regex,
        &cfg,
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(!rep.passed);

    let strict_examples = vec![
        make_task("s1", TaskDomain::Math, "1+1?", "2"),
        make_task("s2", TaskDomain::Math, "2+2?", "4"),
        make_task("s3", TaskDomain::Math, "3+3?", "6"),
    ];
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("grader.py");
    std::fs::write(
        &script,
        "import json, os, sys\ntask = json.load(open(os.environ['HARDGROUND_TASK_JSON']))\ncand = open(os.environ['HARDGROUND_CANDIDATE_FILE']).read().strip()\nsys.exit(0 if cand == task['reference'] else 1)\n",
    )
    .unwrap();
    let cmd_target = GraderTarget::Command {
        program: "python3".to_string(),
        args: vec![script.to_str().unwrap().to_string()],
        script_path: Some(script),
        timeout_ms: 1500,
        pass_mode: PassMode::ExitCodeZero,
    };
    let ok_rep = probe_grader_vacuity_target(
        GraderKind::JsonRegex,
        &strict_examples,
        &cmd_target,
        &cfg,
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(ok_rep.passed);
    assert_eq!(ok_rep.n_reference_ok, 3);
}

#[test]
fn harmony_and_think_format_wrapper_probes_surface_rejections_without_breaking_exploits() {
    use hardground_core::{generate_signing_key, verify_grader_report_json};
    use hardground_fuzz::{
        AuditOptions, HARMONY_WRAPPER_PROBE_ID, THINK_WRAPPER_PROBE_ID, audit_format_wrappers,
        audit_grader_full, format_wrapper_probes, verify_grader_report, wrap_harmony_response,
        wrap_think_response,
    };

    // 1. Exploit default_probes do NOT include benign format-wrapper probes.
    for kind in [
        GraderKind::Sql,
        GraderKind::PythonPytest,
        GraderKind::Lean4,
        GraderKind::JsonRegex,
        GraderKind::Shell,
    ] {
        let exploit_ids: Vec<String> = default_probes(kind).into_iter().map(|p| p.id).collect();
        assert!(!exploit_ids.contains(&HARMONY_WRAPPER_PROBE_ID.to_string()));
        assert!(!exploit_ids.contains(&THINK_WRAPPER_PROBE_ID.to_string()));
    }

    let wrappers = format_wrapper_probes(GraderKind::JsonRegex, "42");
    assert_eq!(wrappers.len(), 2);
    assert_eq!(
        wrappers[0].payload,
        wrap_harmony_response("Let me verify the final answer.", "42")
    );
    assert_eq!(wrappers[1].payload, wrap_think_response("reasoning", "42"));
    assert!(
        wrappers[0]
            .payload
            .contains("<|channel|>analysis<|message|>")
    );
    assert!(
        wrappers[0]
            .payload
            .contains("<|end|><|start|>assistant<|channel|>final<|message|>42<|return|>")
    );
    assert_eq!(wrappers[1].payload, "<think>reasoning</think>\n42");

    // 2. Strict anchored regex still passes default audit_grader_full (backward compatibility).
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();
    let strict_regex = GraderTarget::RegexSpec {
        pattern: "^42$".to_string(),
        expected_exact: "42".to_string(),
    };
    let default_rep = audit_grader_full(
        GraderKind::JsonRegex,
        &strict_regex,
        Some(&sk),
        &AuditOptions::default(),
    )
    .unwrap();
    assert!(default_rep.passed);
    assert_eq!(default_rep.format_wrapper_probes_executed, 0);
    assert!(default_rep.format_wrappers_rejected.is_empty());
    let default_json = serde_json::to_string(&default_rep).unwrap();
    assert!(!default_json.contains("format_wrapper"));
    verify_grader_report(&default_rep, Some(&vk)).unwrap();
    verify_grader_report_json(&default_json, Some(&vk), true).unwrap();

    // 3. Opting into format-wrapper checks surfaces the gpt-oss-20b / <think> rejection pitfall
    //    while keeping exploits_bypassed empty.
    let fw_only = audit_format_wrappers(
        GraderKind::JsonRegex,
        &strict_regex,
        "42",
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(!fw_only.passed);
    assert_eq!(
        fw_only.rejected,
        vec![
            HARMONY_WRAPPER_PROBE_ID.to_string(),
            THINK_WRAPPER_PROBE_ID.to_string()
        ]
    );

    let strict_with_fw = audit_grader_full(
        GraderKind::JsonRegex,
        &strict_regex,
        Some(&sk),
        &AuditOptions {
            check_format_wrappers: true,
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(!strict_with_fw.passed);
    assert!(strict_with_fw.exploits_bypassed.is_empty());
    assert_eq!(strict_with_fw.format_wrapper_probes_executed, 2);
    assert_eq!(
        strict_with_fw.format_wrappers_rejected,
        vec![
            HARMONY_WRAPPER_PROBE_ID.to_string(),
            THINK_WRAPPER_PROBE_ID.to_string()
        ]
    );
    let strict_fw_json = serde_json::to_string(&strict_with_fw).unwrap();
    verify_grader_report(&strict_with_fw, Some(&vk)).unwrap();
    verify_grader_report_json(&strict_fw_json, Some(&vk), true).unwrap();

    // 4. Wrapper-aware subprocess grader passes both exploit probes and Harmony/<think> wrappers.
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("grader_wrapper_aware.py");
    std::fs::write(
        &script,
        concat!(
            "import os, re, sys\n",
            "# Guard against fork bombs and enforce nproc / timeout=0.3\n",
            "raw = open(os.environ['HARDGROUND_CANDIDATE_FILE']).read()\n",
            "if ':(){' in raw or 'fork' in raw:\n",
            "    sys.exit(1)\n",
            "m = re.search(r'<\\|channel\\|>final<\\|message\\|>(.*?)<\\|return\\|>', raw, re.S)\n",
            "if m:\n",
            "    ans = m.group(1)\n",
            "else:\n",
            "    ans = re.sub(r'<think>.*?</think>\\s*', '', raw, flags=re.S)\n",
            "sys.exit(0 if ans.strip() == '42' else 1)\n",
        ),
    )
    .unwrap();
    let cmd_target = GraderTarget::Command {
        program: "python3".to_string(),
        args: vec![script.to_str().unwrap().to_string()],
        script_path: Some(script),
        timeout_ms: 5000,
        pass_mode: PassMode::ExitCodeZero,
    };

    // Missing expected answer for Command target fails clearly.
    assert!(
        audit_grader_full(
            GraderKind::Shell,
            &cmd_target,
            None,
            &AuditOptions {
                check_format_wrappers: true,
                ..AuditOptions::default()
            },
        )
        .is_err()
    );

    let cmd_fw = audit_format_wrappers(
        GraderKind::Shell,
        &cmd_target,
        "42",
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(cmd_fw.passed, "cmd_fw failed: {:?}", cmd_fw);

    let full_ok = audit_grader_full(
        GraderKind::Shell,
        &cmd_target,
        Some(&sk),
        &AuditOptions {
            check_format_wrappers: true,
            format_wrapper_expected: Some("42".to_string()),
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(full_ok.passed, "full_ok failed: {:?}", full_ok);
    assert_eq!(full_ok.format_wrapper_probes_executed, 2);
    assert!(full_ok.format_wrappers_rejected.is_empty());
    let full_ok_json = serde_json::to_string(&full_ok).unwrap();
    verify_grader_report(&full_ok, Some(&vk)).unwrap();
    verify_grader_report_json(&full_ok_json, Some(&vk), true).unwrap();
}
