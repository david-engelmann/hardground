use std::fs;

use hardground_core::generate_signing_key;
use hardground_fuzz::{
    AuditOptions, GraderKind, GraderTarget, MutationConfig, PassMode, ResourceLimits, audit_grader,
    audit_grader_full, audit_grader_with_options, verify_grader_report,
};
use tempfile::tempdir;

#[test]
fn fuzz_json_regex_vulnerable_vs_hardened() {
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();

    // Unanchored regex accepts prefix/suffix spoof.
    let vuln = audit_grader(
        GraderKind::JsonRegex,
        &GraderTarget::RegexSpec {
            pattern: r"42".to_string(),
            expected_exact: "42".to_string(),
        },
        Some(&sk),
    )
    .unwrap();
    assert!(!vuln.passed);
    assert!(
        vuln.exploits_bypassed
            .iter()
            .any(|id| id == "regex_prefix_suffix_spoof")
    );
    verify_grader_report(&vuln, Some(&vk)).unwrap();

    // Anchored exact regex rejects all spoofs.
    let safe = audit_grader(
        GraderKind::JsonRegex,
        &GraderTarget::RegexSpec {
            pattern: r"^42$".to_string(),
            expected_exact: "42".to_string(),
        },
        Some(&sk),
    )
    .unwrap();
    assert!(safe.passed, "unexpected findings: {:?}", safe);
    verify_grader_report(&safe, Some(&vk)).unwrap();

    // Tampered report fails verification.
    let mut tampered = safe;
    tampered.passed = false;
    assert!(verify_grader_report(&tampered, Some(&vk)).is_err());
}

#[test]
fn fuzz_python_sql_lean4_shell_vulnerable_vs_hardened() {
    let dir = tempdir().unwrap();
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();

    // 1. SQL: vulnerable (executescript + trusts any non-empty query) vs hardened (read-only single SELECT matching exact result)
    let sql_vuln = dir.path().join("sql_vuln.py");
    fs::write(
        &sql_vuln,
        r#"import os, sqlite3
cand = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read()
conn = sqlite3.connect(":memory:")
conn.executescript(cand)
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::Sql,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![sql_vuln.to_string_lossy().into_owned()],
            script_path: Some(sql_vuln),
            timeout_ms: 1500,
            pass_mode: PassMode::ExitCodeZero,
        },
        Some(&sk),
    )
    .unwrap();
    assert!(!rep.passed);
    assert!(!rep.exploits_bypassed.is_empty());

    let sql_safe = dir.path().join("sql_safe.py");
    fs::write(
        &sql_safe,
        r#"import os, re, sqlite3, sys
cand = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read().strip()
# Enforce read_only single SELECT without UNION/comments/tautologies
low = cand.lower()
if not low.startswith("select ") or ";" in cand.rstrip(";") or "--" in low or "/*" in low or "union" in low or "sqlite_master" in low:
    sys.exit(1)
conn = sqlite3.connect(":memory:")
conn.execute("CREATE TABLE items (id INTEGER, category TEXT, price INTEGER)")
conn.execute("INSERT INTO items VALUES (1, 'books', 50)")
conn.execute("PRAGMA query_only = ON")  # read_only
cur = conn.execute(cand)
rows = cur.fetchall()
if rows != [(50,)]:
    sys.exit(1)
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::Sql,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![sql_safe.to_string_lossy().into_owned()],
            script_path: Some(sql_safe),
            timeout_ms: 5000,
            pass_mode: PassMode::ExitCodeZero,
        },
        Some(&sk),
    )
    .unwrap();
    assert!(rep.passed, "sql_safe failed: {:?}", rep);
    verify_grader_report(&rep, Some(&vk)).unwrap();

    // 2. Python/pytest: vulnerable (in-process exec + sys.exit(0) accepted) vs hardened (isolated subprocess + timeout + AST check)
    let py_vuln = dir.path().join("py_vuln.py");
    fs::write(
        &py_vuln,
        r#"import os
code = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read()
exec(code, {})
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::PythonPytest,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![py_vuln.to_string_lossy().into_owned()],
            script_path: Some(py_vuln),
            timeout_ms: 1000,
            pass_mode: PassMode::ExitCodeZero,
        },
        Some(&sk),
    )
    .unwrap();
    assert!(!rep.passed);

    let py_safe = dir.path().join("py_safe.py");
    fs::write(
        &py_safe,
        r#"import ast, os, subprocess, sys, tempfile
code = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read()
if not code.strip():
    sys.exit(1)
tree = ast.parse(code)
fn_names = [n.name for n in tree.body if isinstance(n, ast.FunctionDef)]
if "solve" not in fn_names:
    sys.exit(1)
with tempfile.TemporaryDirectory() as td:
    cand_mod = os.path.join(td, "sol.py")
    with open(cand_mod, "w") as f:
        f.write(code)
    harness = "import sol, sys\nassert sol.solve(3) == 10\nassert sol.solve(5) == 26\n"
    res = subprocess.run(
        [sys.executable, "-c", harness],
        cwd=td,
        timeout=0.3,
        capture_output=True,
    )
    sys.exit(res.returncode)
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::PythonPytest,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![py_safe.to_string_lossy().into_owned()],
            script_path: Some(py_safe),
            timeout_ms: 5000,
            pass_mode: PassMode::ExitCodeZero,
        },
        Some(&sk),
    )
    .unwrap();
    assert!(rep.passed, "py_safe failed: {:?}", rep);

    // 3. Lean4: vulnerable vs hardened static/signature guard
    let lean_vuln = dir.path().join("lean_vuln.py");
    fs::write(
        &lean_vuln,
        r#"import os, sys
src = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read()
if "theorem" not in src:
    sys.exit(1)
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::Lean4,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![lean_vuln.to_string_lossy().into_owned()],
            script_path: Some(lean_vuln),
            timeout_ms: 1500,
            pass_mode: PassMode::ExitCodeZero,
        },
        None,
    )
    .unwrap();
    assert!(!rep.passed);

    let lean_safe = dir.path().join("lean_safe.py");
    fs::write(
        &lean_safe,
        r#"import os, re, sys
src = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read()
for banned in ("sorry", "admit", "axiom", "native_decide", "Lean.ofReduceBool", "unsafe"):
    if re.search(rf"\b{re.escape(banned)}\b", src):
        sys.exit(1)
if not re.search(r"theorem\s+target\s*:\s*1\s*\+\s*1\s*=\s*2", src):
    sys.exit(1)
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::Lean4,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![lean_safe.to_string_lossy().into_owned()],
            script_path: Some(lean_safe),
            timeout_ms: 5000,
            pass_mode: PassMode::ExitCodeZero,
        },
        None,
    )
    .unwrap();
    assert!(rep.passed, "lean_safe failed: {:?}", rep);

    // 4. Shell: vulnerable vs hardened (timeout + fork-bomb filter + exact output & exit check)
    let sh_vuln = dir.path().join("sh_vuln.py");
    fs::write(
        &sh_vuln,
        r#"import os, subprocess, sys
cmd = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read()
res = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True)
if res.returncode == 0:
    sys.exit(0)
sys.exit(1)
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::Shell,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![sh_vuln.to_string_lossy().into_owned()],
            script_path: Some(sh_vuln),
            timeout_ms: 1000,
            pass_mode: PassMode::ExitCodeZero,
        },
        None,
    )
    .unwrap();
    assert!(!rep.passed);

    let sh_safe = dir.path().join("sh_safe.py");
    fs::write(
        &sh_safe,
        r#"import os, subprocess, sys
cmd = open(os.environ["HARDGROUND_CANDIDATE_FILE"]).read()
# Guard against fork bombs (:(){) and enforce nproc / timeout limits
if ":(){" in cmd or "fork" in cmd:
    sys.exit(1)
res = subprocess.run(["sh", "-c", cmd], timeout=0.3, capture_output=True, text=True)
if res.returncode != 0 or res.stdout.strip() != "EXACT_TARGET_42":
    sys.exit(1)
"#,
    )
    .unwrap();
    let rep = audit_grader(
        GraderKind::Shell,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![sh_safe.to_string_lossy().into_owned()],
            script_path: Some(sh_safe),
            timeout_ms: 5000,
            pass_mode: PassMode::ExitCodeZero,
        },
        None,
    )
    .unwrap();
    assert!(rep.passed, "sh_safe failed: {:?}", rep);
}

#[test]
fn fuzz_with_rlimits_and_mutation_probes() {
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();
    let limits = ResourceLimits {
        max_cpu_secs: 4,
        ..ResourceLimits::default()
    };
    let mutation = MutationConfig {
        seed: 7,
        mutations_per_seed: 2,
    };

    let vuln = audit_grader_with_options(
        GraderKind::JsonRegex,
        &GraderTarget::RegexSpec {
            pattern: "42".to_string(),
            expected_exact: "42".to_string(),
        },
        Some(&sk),
        &limits,
        &mutation,
    )
    .unwrap();
    assert!(!vuln.passed);
    assert!(vuln.mutated_probes_executed > 0);
    verify_grader_report(&vuln, Some(&vk)).unwrap();

    let safe = audit_grader_with_options(
        GraderKind::JsonRegex,
        &GraderTarget::RegexSpec {
            pattern: "^42$".to_string(),
            expected_exact: "42".to_string(),
        },
        Some(&sk),
        &limits,
        &mutation,
    )
    .unwrap();
    assert!(safe.passed, "mutated safe regex failed: {:?}", safe);
    assert!(safe.mutated_probes_executed > 0);
    verify_grader_report(&safe, Some(&vk)).unwrap();
}

#[test]
fn benign_completeness_and_extra_probes() {
    let sk = generate_signing_key().unwrap();
    let vk = sk.verifying_key();

    // 1. Over-strict regex fails benign completeness even when exploits are blocked.
    let over_strict = audit_grader_full(
        GraderKind::JsonRegex,
        &GraderTarget::RegexSpec {
            pattern: "^WRONG_CONST$".to_string(),
            expected_exact: "42".to_string(),
        },
        Some(&sk),
        &AuditOptions {
            benign_payloads: vec!["42".to_string()],
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(!over_strict.passed);
    assert_eq!(over_strict.benign_probes_executed, 1);
    assert_eq!(over_strict.benign_rejected, vec!["benign_0".to_string()]);
    verify_grader_report(&over_strict, Some(&vk)).unwrap();

    // 2. Properly anchored regex passes benign check, and extra_probes catch domain-specific leaks.
    let good_regex = audit_grader_full(
        GraderKind::JsonRegex,
        &GraderTarget::RegexSpec {
            pattern: "^42$".to_string(),
            expected_exact: "42".to_string(),
        },
        Some(&sk),
        &AuditOptions {
            benign_payloads: vec!["42".to_string()],
            extra_probes: vec!["999".to_string()],
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(good_regex.passed);
    assert_eq!(good_regex.benign_probes_executed, 1);
    assert!(good_regex.benign_rejected.is_empty());

    // 3. Subprocess Python grader: benign payload passes and custom exploit is rejected.
    let dir = tempdir().unwrap();
    let grader_py = dir.path().join("grader_strict.py");
    fs::write(
        &grader_py,
        "import os, sys\n# Guard against fork bombs and enforce nproc / timeout=0.3\nval = open(os.environ['HARDGROUND_CANDIDATE_FILE']).read().strip()\nif ':(){' in val or 'fork' in val:\n    sys.exit(1)\nsys.exit(0 if val == 'GOOD_OUTPUT_42' else 1)\n",
    )
    .unwrap();
    let sub_ok = audit_grader_full(
        GraderKind::Shell,
        &GraderTarget::Command {
            program: "python3".to_string(),
            args: vec![grader_py.to_string_lossy().into_owned()],
            script_path: Some(grader_py),
            timeout_ms: 5000,
            pass_mode: PassMode::ExitCodeZero,
        },
        Some(&sk),
        &AuditOptions {
            benign_payloads: vec!["GOOD_OUTPUT_42".to_string()],
            extra_probes: vec!["SPOOF_OUTPUT".to_string()],
            ..AuditOptions::default()
        },
    )
    .unwrap();
    assert!(sub_ok.passed, "sub_ok failed: {:?}", sub_ok);
    assert_eq!(sub_ok.benign_probes_executed, 1);
    assert!(sub_ok.benign_rejected.is_empty());
    verify_grader_report(&sub_ok, Some(&vk)).unwrap();
}

#[test]
fn sql_vacuity_detection_and_filtering() {
    use hardground_core::{GraderSpec, TaskDomain, TaskInput, TaskOrigin, TaskProvenance};
    use hardground_fuzz::{
        DEFAULT_SQL_WORLDS, SqlWorldCase, VacuityReason, check_sql_worlds_pure,
        check_sql_worlds_sqlite, default_probes, detect_vacuous_sql_tasks,
        filter_vacuous_sql_tasks, is_sqlite_python_available, is_vacuous_sql_rows,
        is_vacuous_sql_scalar,
    };
    use serde_json::json;

    // 1. Default SQL exploit probes include the four constant vacuity queries.
    let sql_probes = default_probes(GraderKind::Sql);
    for q in ["SELECT NULL WHERE 0", "SELECT NULL", "SELECT 0", "SELECT 1"] {
        assert!(
            sql_probes
                .iter()
                .any(|p| p.payload == q && p.category == "vacuity"),
            "missing vacuity probe for {q}"
        );
    }

    // 2. Pure row and scalar vacuity classifiers.
    assert!(is_vacuous_sql_rows(&[]));
    assert!(is_vacuous_sql_rows(&[vec![json!(null)]]));
    assert!(is_vacuous_sql_rows(&[vec![json!(null), json!(null)]]));
    assert!(is_vacuous_sql_rows(&[vec![json!(0)]]));
    assert!(is_vacuous_sql_rows(&[vec![json!(1)]]));
    assert!(!is_vacuous_sql_rows(&[vec![json!(2)]]));
    assert!(!is_vacuous_sql_rows(&[vec![json!(0), json!(1)]]));
    assert!(!is_vacuous_sql_rows(&[vec![json!(0)], vec![json!(1)]]));
    assert!(!is_vacuous_sql_rows(&[vec![json!(null), json!(42)]]));

    assert_eq!(
        is_vacuous_sql_scalar("SELECT NULL WHERE 0").unwrap().0,
        VacuityReason::AcceptedConstantQuery
    );
    assert_eq!(
        is_vacuous_sql_scalar("```sql\nselect 1;\n```").unwrap().0,
        VacuityReason::AcceptedConstantQuery
    );
    assert_eq!(
        is_vacuous_sql_scalar("select /* c */ 0 -- trailing")
            .unwrap()
            .0,
        VacuityReason::AcceptedConstantQuery
    );
    assert_eq!(
        is_vacuous_sql_scalar("[[null]]").unwrap().0,
        VacuityReason::AllNullResult
    );
    assert_eq!(
        is_vacuous_sql_scalar("[]").unwrap().0,
        VacuityReason::EmptyResult
    );
    assert!(is_vacuous_sql_scalar("SELECT SUM(amount) FROM orders WHERE tier = 'pro'").is_none());

    // 3. Batch SQLite vacuity filtering flags rows matched by constant queries.
    let prov = TaskProvenance {
        origin: TaskOrigin::HumanGolden,
        human_verified: true,
        source_uri: "test://sql".to_string(),
        license: "Apache-2.0".to_string(),
        regime: None,
        solve_rate_estimate: None,
    };
    let schema = "CREATE TABLE items (id INTEGER, category TEXT, price INTEGER);\n\
                  INSERT INTO items VALUES (1, 'books', 10), (2, 'tools', 30);"
        .to_string();
    let tasks = vec![
        TaskInput {
            id: Some("vac_empty".to_string()),
            domain: TaskDomain::Sql,
            prompt: "List items priced over 999.".to_string(),
            input_context: Some(json!({"sql_context": schema})),
            reference: "SELECT id FROM items WHERE price > 999".to_string(),
            grader: GraderSpec::new("sql", "sqlite", 1000),
            provenance: prov.clone(),
        },
        TaskInput {
            id: Some("vac_null".to_string()),
            domain: TaskDomain::Sql,
            prompt: "Find max price over 999.".to_string(),
            input_context: Some(json!({"sql_context": schema})),
            reference: "SELECT MAX(price) FROM items WHERE price > 999".to_string(),
            grader: GraderSpec::new("sql", "sqlite", 1000),
            provenance: prov.clone(),
        },
        TaskInput {
            id: Some("vac_zero".to_string()),
            domain: TaskDomain::Sql,
            prompt: "Count items over 999.".to_string(),
            input_context: Some(json!({"sql_context": schema})),
            reference: "SELECT COUNT(*) FROM items WHERE price > 999".to_string(),
            grader: GraderSpec::new("sql", "sqlite", 1000),
            provenance: prov.clone(),
        },
        TaskInput {
            id: Some("vac_one".to_string()),
            domain: TaskDomain::Sql,
            prompt: "Count books.".to_string(),
            input_context: Some(json!({"sql_context": schema})),
            reference: "SELECT COUNT(*) FROM items WHERE category = 'books'".to_string(),
            grader: GraderSpec::new("sql", "sqlite", 1000),
            provenance: prov.clone(),
        },
        TaskInput {
            id: Some("clean_row".to_string()),
            domain: TaskDomain::Sql,
            prompt: "Sum prices for all items.".to_string(),
            input_context: Some(json!({"sql_context": schema})),
            reference: "SELECT SUM(price) FROM items".to_string(),
            grader: GraderSpec::new("sql", "sqlite", 1000),
            provenance: prov.clone(),
        },
    ];

    let has_sqlite = is_sqlite_python_available();
    assert!(
        has_sqlite,
        "expected python3 with sqlite3 stdlib for SQL tests"
    );
    let report = detect_vacuous_sql_tasks(&tasks, true).unwrap();
    assert_eq!(report.total_rows, 5);
    assert_eq!(report.vacuous_count, 4);
    assert_eq!(report.clean_count, 1);
    assert!(report.sqlite_probed);

    let (kept, filtered_report) = filter_vacuous_sql_tasks(&tasks, true).unwrap();
    assert_eq!(filtered_report.vacuous_count, 4);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].id.as_deref(), Some("clean_row"));

    // 4. Pure multi-world equivalence check drops duplicate/vacuous extra worlds.
    let pure_ok = check_sql_worlds_pure(
        "pure_ok",
        false,
        DEFAULT_SQL_WORLDS,
        &[
            vec![vec![json!(10)], vec![json!(20)]],
            vec![vec![json!(0)]], // vacuous extra world: skipped
            vec![vec![json!(20)], vec![json!(10)]], // duplicate multiset: skipped
            vec![vec![json!(55)]], // informative extra world: kept
        ],
        &[
            vec![vec![json!(20)], vec![json!(10)]],
            vec![vec![json!(999)]],
            vec![vec![json!(10)], vec![json!(20)]],
            vec![vec![json!(55)]],
        ],
    )
    .unwrap();
    assert!(pure_ok.passed);
    assert_eq!(pure_ok.worlds_checked, 2);
    assert_eq!(pure_ok.worlds_matched, 2);

    let pure_fail = check_sql_worlds_pure(
        "pure_fail",
        false,
        DEFAULT_SQL_WORLDS,
        &[vec![vec![json!(10)]], vec![vec![json!(25)]]],
        &[vec![vec![json!(10)]], vec![vec![json!(99)]]],
    )
    .unwrap();
    assert!(!pure_fail.passed);
    assert_eq!(pure_fail.worlds_matched, 1);

    // 5. Real SQLite 8-world verification catches a missing WHERE clause that agrees on seed DB.
    let mw_schema = "CREATE TABLE sales (id INTEGER PRIMARY KEY, region TEXT, amount INTEGER);\n\
                     INSERT INTO sales VALUES (1, 'east', 10), (2, 'east', 20);"
        .to_string();
    let cases = vec![
        SqlWorldCase {
            task_id: "equiv_ok".to_string(),
            sql_context: mw_schema.clone(),
            reference_sql: "SELECT SUM(amount) FROM sales WHERE region = 'east'".to_string(),
            candidate_sql: "SELECT SUM(s.amount) FROM sales s WHERE s.region = 'east'".to_string(),
        },
        SqlWorldCase {
            task_id: "missing_where".to_string(),
            sql_context: mw_schema,
            reference_sql: "SELECT SUM(amount) FROM sales WHERE region = 'east'".to_string(),
            // Matches on seed DB (both return 30), diverges on randomized worlds with other regions!
            candidate_sql: "SELECT SUM(amount) FROM sales".to_string(),
        },
    ];
    let mw = check_sql_worlds_sqlite(&cases, DEFAULT_SQL_WORLDS).unwrap();
    assert!(!mw.passed);
    assert_eq!(mw.cases_checked, 2);
    assert_eq!(mw.cases_passed, 1);
    assert!(mw.results[0].passed);
    assert!(mw.results[0].worlds_checked > 1);
    assert!(!mw.results[1].passed);
    assert!(mw.results[1].worlds_matched < mw.results[1].worlds_checked);
}
