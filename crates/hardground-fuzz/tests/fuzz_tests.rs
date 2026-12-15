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
