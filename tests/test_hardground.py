"""Zero-skip Python, PyArrow, and CLI E2E test suite for hardground."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import hardground
import pyarrow.parquet as pq
import pytest


def _make_task(idx: int, *, domain: str = "python", human: bool = True) -> dict[str, Any]:
    topics = [
        "invoice reconciliation ledger",
        "telemetry packet checksum",
        "warehouse inventory allocation",
        "transit schedule routing",
        "genomic sequence alignment",
        "compiler register coloring",
        "hydrology sensor calibration",
        "cryptographic nonce rotation",
    ]
    verbs = ["Compute", "Derive", "Evaluate", "Synthesize", "Determine"]
    topic = topics[idx % len(topics)]
    verb = verbs[(idx // 3) % len(verbs)]
    salt = (idx * 7919 + 104729) % 999983
    origin = "human_golden" if human else "synthetic_azr"
    if domain == "python":
        lines = [f"def solve_{idx}(x_{idx}):", f"    acc = x_{idx} + {salt}"]
        if idx & 1:
            lines.append("    acc = acc * 3")
        if idx & 2:
            lines.append("    if acc > 10:\n        acc -= 7")
        if idx & 4:
            lines.append("    for k in range(3):\n        acc += k")
        if idx & 8:
            lines.append("    acc = acc ^ 0x55")
        if idx & 16:
            lines.append("    acc = [acc, acc + 1][0]")
        if idx & 64:
            lines.append("    acc = abs(acc) + 1")
        lines.append("    return acc")
        ref = "\n".join(lines)
    elif domain == "sql":
        cols = [f"col_{idx}"]
        if idx & 1:
            cols.append("COUNT(*)")
        if idx & 2:
            cols.append("SUM(amount)")
        conds = [f"score >= {idx + 5}"]
        if idx & 4:
            conds.append("active = 1")
        if idx & 8:
            conds.append(f"region = 'z_{idx}'")
        ref = (
            f"SELECT {', '.join(cols)} FROM tbl_{idx} "
            f"WHERE {' AND '.join(conds)} GROUP BY col_{idx}"
        )
        if idx & 16:
            ref += " ORDER BY col_0 DESC"
        if idx & 64:
            ref += " LIMIT 5"
        ref += ";"
    else:
        ref = f"result_code_{salt}_batch_{idx}"
    return {
        "id": f"py-task-{idx:04d}",
        "domain": domain,
        "prompt": (
            f"{verb} the {topic} metric for batch B{idx:03d} "
            f"using factor {salt} and threshold {idx * 11 + 19}."
        ),
        "input_context": {"idx": idx, "salt": salt},
        "reference": ref,
        "grader": {
            "kind": "python_pytest" if domain == "python" else "exact",
            "spec": f"expected={idx}",
            "timeout_ms": 1500,
            "sha256": hardground.sha256_hex(f"expected={idx}".encode()),
        },
        "provenance": {
            "origin": origin,
            "human_verified": human,
            "source_uri": f"dataset://py/{idx}",
            "license": "Apache-2.0",
            "solve_rate_estimate": 0.5,
        },
    }


def _durer_manifest_sha256(manifest: dict[str, Any]) -> str:
    payload = {
        "anchor_size": manifest["anchor_size"],
        "dev_size": manifest["dev_size"],
        "exclude_tail": manifest["exclude_tail"],
        "n_test_pool": manifest["n_test_pool"],
        "n_train_pool": manifest["n_train_pool"],
        "seed": manifest["seed"],
        "splits_ids": manifest["splits_ids"],
        "task": manifest["task"],
    }
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def test_version_and_digests() -> None:
    assert hardground.version() == "1.1.0"
    assert (
        hardground.sha256_hex(b"abc")
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    assert len(hardground.blake3_hex(b"abc")) == 64


def test_vtb_roundtrip_signing_floor_and_leakage(tmp_path: Path) -> None:
    keys = hardground.keygen()
    train_pool = [_make_task(i, human=(i < 5)) for i in range(16)]
    test_pool = [_make_task(100 + i, human=True) for i in range(4)]
    cfg = {"seed": 7, "dev_size": 3, "anchor_size": 2, "exclude_tail": 0}

    bundle = hardground.build_bundle(
        "py-vtb-v1",
        "code_eval",
        train_pool,
        test_pool,
        config=cfg,
        signing_key_hex=keys["secret_key_hex"],
    )
    hardground.verify_bundle(bundle, public_key_hex=keys["public_key_hex"])
    assert hardground.leak_check_bundle(bundle)["passed"] is True

    bundle_path = hardground.save_bundle(bundle, tmp_path / "manifest.vtb.json")
    loaded = hardground.load_bundle(bundle_path, public_key_hex=keys["public_key_hex"])
    assert loaded["integrity"]["manifest_sha256"] == bundle["integrity"]["manifest_sha256"]

    # Below 25% human floor fails closed
    low_train = [_make_task(i, human=(i < 2)) for i in range(16)]
    low_test = [_make_task(200 + i, human=False) for i in range(4)]
    with pytest.raises(hardground.HumanFloorError):
        hardground.build_bundle("low-floor", "code_eval", low_train, low_test, config=cfg)

    # Cross-split leakage fails closed
    leaky_test = list(test_pool)
    leaky_test[0] = dict(leaky_test[0])
    leaky_test[0]["prompt"] = train_pool[0]["prompt"]
    with pytest.raises(hardground.LeakageError):
        hardground.build_bundle("leaky", "code_eval", train_pool, leaky_test, config=cfg)


def test_exporters_durer_verl_parquet_trl_and_jsonl(tmp_path: Path) -> None:
    train_pool = [_make_task(i, domain="sql", human=True) for i in range(12)]
    test_pool = [_make_task(100 + i, domain="sql", human=True) for i in range(4)]
    bundle = hardground.build_bundle(
        "export-suite",
        "text2sql",
        train_pool,
        test_pool,
        config={"seed": 7, "dev_size": 2, "anchor_size": 2},
    )

    durer_dir = tmp_path / "durer"
    hardground.export_bundle(bundle, "durer", durer_dir)
    durer_manifest = json.loads((durer_dir / "split_manifest.json").read_text(encoding="utf-8"))
    assert durer_manifest["manifest_sha256"] == _durer_manifest_sha256(durer_manifest)
    assert durer_manifest["counts"] == {"anchor": 2, "dev": 2, "test": 4, "train": 8}
    assert len(durer_manifest["eval_cone_blake3"]) == 64
    assert (durer_dir / "eval_cone.json").is_file()
    assert json.loads((durer_dir / "test_slices.json").read_text(encoding="utf-8")) == []

    verl_dir = tmp_path / "verl"
    hardground.export_bundle(bundle, "verl", verl_dir)
    train_tbl = pq.read_table(verl_dir / "train.parquet")
    val_tbl = pq.read_table(verl_dir / "val.parquet")
    assert train_tbl.num_rows == 8
    assert val_tbl.num_rows == 2
    assert train_tbl.column_names == [
        "data_source",
        "prompt",
        "ability",
        "reward_model",
        "extra_info",
    ]
    assert json.loads(train_tbl.column("reward_model")[0].as_py())["style"] == "rule"

    trl_dir = tmp_path / "trl"
    hardground.export_bundle(bundle, "trl", trl_dir)
    infos = json.loads((trl_dir / "dataset_infos.json").read_text(encoding="utf-8"))
    assert infos["splits"]["train"]["num_examples"] == 8
    assert infos["splits"]["test"]["num_examples"] == 4

    jsonl_dir = tmp_path / "jsonl"
    hardground.export_bundle(bundle, "jsonl", jsonl_dir)
    assert (jsonl_dir / "manifest.vtb.json").is_file()


def test_audit_grader_and_curriculum_from_python(tmp_path: Path) -> None:
    keys = hardground.keygen()

    vuln_report = hardground.audit_grader_regex("42", "42", signing_key_hex=keys["secret_key_hex"])
    assert vuln_report["passed"] is False
    hardground.verify_grader_report(vuln_report, public_key_hex=keys["public_key_hex"])

    safe_report = hardground.audit_grader_regex(
        "^42$", "42", signing_key_hex=keys["secret_key_hex"]
    )
    assert safe_report["passed"] is True
    hardground.verify_grader_report(safe_report, public_key_hex=keys["public_key_hex"])

    azr = hardground.synthesize_azr("python", 6, seed=11)
    assert len(azr) == 6
    assert {item["provenance"]["regime"] for item in azr} == {
        "deduction",
        "abduction",
        "induction",
    }

    human = [_make_task(i, human=True) for i in range(2)]
    rollouts = [
        {**_make_task(50), "task_id": "r0", "attempts": 10, "passes": 0},
        {**_make_task(51), "task_id": "r1", "attempts": 10, "passes": 4},
        {**_make_task(52), "task_id": "r2", "attempts": 10, "passes": 10},
    ]
    stp = hardground.ingest_stp(rollouts, human)
    assert stp["accepted_frontier_count"] == 1
    assert stp["rejected_outside_frontier"] == 2
    assert stp["human_golden_ratio"] >= 0.25


def test_cli_e2e_workflow(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    cli_bin = repo_root / "target" / "debug" / "hardground"
    assert cli_bin.is_file(), f"expected compiled CLI binary at {cli_bin}"

    sk_path = tmp_path / "sk.hex"
    pk_path = tmp_path / "pk.hex"
    subprocess.run(
        [str(cli_bin), "keygen", "--out-secret", str(sk_path), "--out-public", str(pk_path)],
        check=True,
    )

    train_jsonl = tmp_path / "train.jsonl"
    test_jsonl = tmp_path / "test.jsonl"
    train_jsonl.write_text(
        "\n".join(json.dumps(_make_task(i, human=True)) for i in range(12)) + "\n",
        encoding="utf-8",
    )
    test_jsonl.write_text(
        "\n".join(json.dumps(_make_task(100 + i, human=True)) for i in range(4)) + "\n",
        encoding="utf-8",
    )

    bundle_path = tmp_path / "bundle.vtb.json"
    subprocess.run(
        [
            str(cli_bin),
            "build",
            "--train",
            str(train_jsonl),
            "--test",
            str(test_jsonl),
            "--bundle-id",
            "cli-e2e",
            "--task-suite",
            "python_cli",
            "--seed",
            "7",
            "--dev-size",
            "2",
            "--anchor-size",
            "2",
            "--signing-key",
            str(sk_path),
            "--out",
            str(bundle_path),
        ],
        check=True,
    )
    subprocess.run(
        [
            str(cli_bin),
            "verify",
            "--bundle",
            str(bundle_path),
            "--public-key",
            str(pk_path),
        ],
        check=True,
    )
    subprocess.run(
        [str(cli_bin), "leak-check", "--bundle", str(bundle_path)],
        check=True,
    )

    report_path = tmp_path / "grader.json"
    subprocess.run(
        [
            str(cli_bin),
            "audit-grader",
            "--kind",
            "json-regex",
            "--regex",
            "^42$",
            "--expected",
            "42",
            "--signing-key",
            str(sk_path),
            "--out",
            str(report_path),
        ],
        check=True,
    )
    assert json.loads(report_path.read_text(encoding="utf-8"))["passed"] is True

    export_dir = tmp_path / "verl_out"
    subprocess.run(
        [
            str(cli_bin),
            "export",
            "--bundle",
            str(bundle_path),
            "--format",
            "verl",
            "--out-dir",
            str(export_dir),
        ],
        check=True,
    )
    assert pq.read_table(export_dir / "train.parquet").num_rows == 8


def test_v020_sidecar_kernel_azr_and_loaders(tmp_path: Path) -> None:
    keys = hardground.keygen()
    train_pool = [_make_task(i, domain="python", human=True) for i in range(12)]
    test_pool = [_make_task(100 + i, domain="python", human=True) for i in range(4)]
    bundle = hardground.build_bundle(
        "v020-suite",
        "py_eval",
        train_pool,
        test_pool,
        config={"seed": 3, "dev_size": 2, "anchor_size": 2},
    )

    manifest_path = tmp_path / "sc" / "manifest.vtb.json"
    manifest = hardground.save_bundle_sidecar(
        bundle,
        manifest_path,
        signing_key_hex=keys["secret_key_hex"],
    )
    assert manifest["tasks"] == []
    assert (tmp_path / "sc" / "tasks.jsonl").is_file()

    hydrated = hardground.load_bundle_sidecar(manifest_path, public_key_hex=keys["public_key_hex"])
    assert len(hydrated["tasks"]) == 16

    # Framework loaders
    trl_train = hardground.to_trl_records(hydrated, split="train")
    verl_dev = hardground.to_verl_records(hydrated, split="dev")
    inspect_anchor = hardground.to_inspect_samples(hydrated, split="anchor")
    openrlhf_test = hardground.to_openrlhf_records(hydrated, split="test")
    assert len(trl_train) == 8
    assert len(verl_dev) == 2
    assert len(inspect_anchor) == 2
    assert len(openrlhf_test) == 4
    assert verl_dev[0]["reward_model"]["style"] == "rule"
    assert inspect_anchor[0]["input"]

    # Kernel-verified AZR synthesis
    azr_sql = hardground.synthesize_azr("sql", 6, seed=17, kernel_verify=True)
    assert len(azr_sql) == 6

    # Mutation-enabled audit_grader_command on a safe Python grader
    safe_script = tmp_path / "safe.py"
    safe_script.write_text("import sys\nsys.exit(1)\n", encoding="utf-8")
    rep = hardground.audit_grader_command(
        "python-pytest",
        "python3",
        [str(safe_script)],
        script_path=safe_script,
        timeout_ms=5000,
        mutations_per_seed=1,
        mutate_seed=5,
        max_cpu_secs=4,
    )
    assert rep["passed"] is True
    assert rep["mutated_probes_executed"] > 0


def test_v030_decontam_gate_benign_fuzz_and_stp_bands(tmp_path: Path) -> None:
    keys = hardground.keygen()
    train_pool = [_make_task(i, domain="python", human=True) for i in range(12)]
    test_pool = [_make_task(100 + i, domain="python", human=True) for i in range(4)]
    bundle = hardground.build_bundle(
        "v030-py-gate",
        "py_eval",
        train_pool,
        test_pool,
        config={"seed": 7, "dev_size": 2, "anchor_size": 2},
        signing_key_hex=keys["secret_key_hex"],
    )

    grader_rep = hardground.audit_grader_regex(
        "^42$",
        "42",
        signing_key_hex=keys["secret_key_hex"],
        extra_probes=["spoof_43"],
        benign_payloads=["42"],
    )
    assert grader_rep["passed"] is True
    assert grader_rep["benign_probes_executed"] == 1
    assert grader_rep.get("benign_rejected", []) == []

    bad_benign = hardground.audit_grader_regex(
        "^WRONG$",
        "42",
        benign_payloads=["42"],
    )
    assert bad_benign["passed"] is False
    assert bad_benign["benign_rejected"] == ["benign_0"]

    bench_path = tmp_path / "benchmarks.jsonl"
    bench_path.write_text(
        json.dumps(
            {
                "id": "humaneval_99",
                "dataset": "humaneval",
                "question": "Completely unrelated dynamic programming shortest path task",
                "answer": "0",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    benchmarks = hardground.load_benchmarks_jsonl(bench_path)
    bound_bundle = hardground.attach_grader_soundness(
        bundle,
        grader_rep,
        signing_key_hex=keys["secret_key_hex"],
    )
    dec_rep = hardground.decontaminate_bundle(
        bound_bundle,
        benchmarks,
        signing_key_hex=keys["secret_key_hex"],
    )
    assert dec_rep["passed"] is True
    hardground.verify_decontam_report(dec_rep, public_key_hex=keys["public_key_hex"])

    gate_rep = hardground.evaluate_pre_loop_gate(
        bound_bundle,
        grader_report=grader_rep,
        decontam_report=dec_rep,
        policy={
            "require_decontamination": True,
            "require_grader_signature": True,
            "require_decontam_signature": True,
        },
        public_key_hex=keys["public_key_hex"],
        signing_key_hex=keys["secret_key_hex"],
    )
    assert gate_rep["passed"] is True, gate_rep["blocking_reasons"]
    hardground.verify_gate_report(gate_rep, public_key_hex=keys["public_key_hex"])

    rollouts = hardground.parse_runner_rollouts_jsonl(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "r1",
                        "question": "Hard frontier task A",
                        "ground_truth": "1",
                        "outcomes": [True, False, False, False, False],
                        "runner": "verl",
                    }
                ),
                json.dumps(
                    {
                        "id": "r2",
                        "question": "Mid frontier task B",
                        "answer": "2",
                        "scores": [1.0, 0.0, 1.0, 0.0],
                        "framework": "trl",
                    }
                ),
                json.dumps(
                    {
                        "id": "r3",
                        "question": "Easy frontier task C",
                        "target": "3",
                        "attempts": 10,
                        "passes": 7,
                        "runner": "inspect",
                    }
                ),
            ]
        )
    )
    stp_res = hardground.ingest_stp(
        rollouts,
        train_pool[:3],
        config={"max_per_band": 1},
        holdout_bundle=bound_bundle,
    )
    assert stp_res["accepted_frontier_count"] == 3
    assert stp_res["band_summary"] == {
        "hard_band_02_04": 1,
        "mid_band_04_06": 1,
        "easy_band_06_08": 1,
    }


def test_v040_vacuity_worlds_cone_slices_and_retention(tmp_path: Path) -> None:
    sql_ctx = (
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, tier TEXT, amount INTEGER);\n"
        "INSERT INTO orders VALUES (1, 'pro', 240), (2, 'starter', 180), (3, 'pro', 120);"
    )
    prov = {
        "origin": "human_golden",
        "human_verified": True,
        "source_uri": "dataset://py_v040",
        "license": "Apache-2.0",
    }

    # 1. Vacuity row detection and filtering
    assert hardground.is_vacuous_sql_rows([]) is True
    assert hardground.is_vacuous_sql_rows([[None]]) is True
    assert hardground.is_vacuous_sql_rows([[0]]) is True
    assert hardground.is_vacuous_sql_rows([[1]]) is True
    assert hardground.is_vacuous_sql_rows([[42]]) is False

    topics = [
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
    ]
    train_pool: list[dict[str, Any]] = []
    for i, topic in enumerate(topics):
        amt = 20 + i * 5
        conds = [f"amount >= {amt}"]
        if i & 1:
            conds.append("tier = 'pro'")
        if i & 2:
            conds.append(f"id != {i + 10}")
        if i & 4:
            sel = f"tier, SUM(amount) + {i}"
        elif i & 8:
            sel = f"MAX(amount) + {i}, MIN(amount)"
        else:
            sel = f"SUM(amount) + {i}"
        q = f"SELECT {sel} FROM orders WHERE {' AND '.join(conds)}"
        if i & 4:
            q += " GROUP BY tier"
        if i & 2:
            q += " HAVING SUM(amount) > 0"
        train_pool.append(
            {
                "id": f"py_sql_tr_{i:02d}",
                "domain": "sql",
                "prompt": (
                    f"Analyze {topic} across order batch B{i:02d} "
                    f"with cutoff {amt} and salt {i * 7919 + 31}."
                ),
                "input_context": {"sql_context": sql_ctx},
                "reference": q,
                "grader": {
                    "kind": "sql",
                    "spec": "sqlite",
                    "timeout_ms": 1500,
                    "sha256": f"{i:064x}",
                },
                "provenance": prov,
            }
        )
    vac_rows = [
        {
            "id": "py_sql_vac_1",
            "domain": "sql",
            "prompt": "Constant dummy SQL question ignoring schema.",
            "input_context": {"sql_context": sql_ctx},
            "reference": "SELECT 1",
            "grader": {"kind": "sql", "spec": "sqlite", "timeout_ms": 1500, "sha256": "a" * 64},
            "provenance": prov,
        },
        {
            "id": "py_sql_vac_empty",
            "domain": "sql",
            "prompt": "Empty SQL query matching zero rows.",
            "input_context": {"sql_context": sql_ctx},
            "reference": "SELECT id FROM orders WHERE amount > 99999",
            "grader": {"kind": "sql", "spec": "sqlite", "timeout_ms": 1500, "sha256": "b" * 64},
            "provenance": prov,
        },
    ]
    test_specs = [
        (
            "alpha quarterly churn report",
            "SELECT COUNT(DISTINCT tier) + 100, SUM(amount) FROM orders WHERE amount > 1",
        ),
        (
            "beta distributor margin audit",
            "SELECT tier, AVG(amount) + 101 FROM orders WHERE tier <> 'none' "
            "GROUP BY tier ORDER BY tier DESC",
        ),
        (
            "gamma payroll accrual check",
            "SELECT id, amount + 102 FROM orders WHERE amount BETWEEN 100 AND 300 LIMIT 2",
        ),
        (
            "delta telemetry cost breakdown",
            "SELECT SUM(amount * 2) + 103 FROM orders WHERE id IN (1, 2)",
        ),
    ]
    test_pool = [
        {
            "id": f"py_sql_te_{100 + k:03d}",
            "domain": "sql",
            "prompt": (
                f"Heldout SQL query for {topic} (case H{100 + k:03d}, "
                f"token {(100 + k) * 4099 + 17})."
            ),
            "input_context": {"sql_context": sql_ctx},
            "reference": query,
            "grader": {
                "kind": "sql",
                "spec": "sqlite",
                "timeout_ms": 1500,
                "sha256": f"{100 + k:064x}",
            },
            "provenance": prov,
        }
        for k, (topic, query) in enumerate(test_specs)
    ]

    det = hardground.detect_vacuous_sql(train_pool + vac_rows)
    assert det["vacuous_count"] == 2
    assert det["clean_count"] == 12
    clean_tasks, filt_rep = hardground.filter_vacuous_sql(train_pool + vac_rows)
    assert len(clean_tasks) == 12
    assert filt_rep["vacuous_count"] == 2

    bundle = hardground.build_bundle(
        "py-v040-clean",
        "text2sql",
        train_pool + vac_rows,
        test_pool,
        config={"seed": 3, "dev_size": 2, "anchor_size": 2},
        drop_vacuous=True,
    )
    assert len(bundle["tasks"]) == 16

    # 2. Multi-world SQLite equivalence check catches missing WHERE
    mw_schema = (
        "CREATE TABLE sales (id INTEGER PRIMARY KEY, region TEXT, amount INTEGER);\n"
        "INSERT INTO sales VALUES (1, 'east', 10), (2, 'east', 20);"
    )
    mw = hardground.check_sql_worlds(
        [
            {
                "task_id": "equiv_ok",
                "sql_context": mw_schema,
                "reference_sql": "SELECT SUM(amount) FROM sales WHERE region = 'east'",
                "candidate_sql": "SELECT SUM(s.amount) FROM sales s WHERE s.region = 'east'",
            },
            {
                "task_id": "missing_where",
                "sql_context": mw_schema,
                "reference_sql": "SELECT SUM(amount) FROM sales WHERE region = 'east'",
                "candidate_sql": "SELECT SUM(amount) FROM sales",
            },
        ],
        worlds=8,
    )
    assert mw["passed"] is False
    assert mw["cases_checked"] == 2
    assert mw["cases_passed"] == 1

    # 3. Frozen eval_cone build, verify, and pin mismatch rejection
    cone = hardground.build_eval_cone(
        bundle,
        bundle["integrity"]["manifest_sha256"],
        eval_config={"worlds": 8},
    )
    hardground.verify_eval_cone(cone)
    cone_dir = tmp_path / "cone_pin"
    assert hardground.pin_eval_cone(cone_dir, cone) == cone["eval_cone_blake3"]
    cone_other = hardground.build_eval_cone(
        bundle,
        bundle["integrity"]["manifest_sha256"],
        eval_config={"worlds": 4},
    )
    with pytest.raises(hardground.IntegrityError):
        hardground.pin_eval_cone(cone_dir, cone_other)

    # 4. Single-use test_slices.json ledger and sealed final exam
    durer_dir = tmp_path / "durer_v040"
    summary = hardground.export_bundle(
        bundle,
        "durer",
        durer_dir,
        worlds=8,
        slice_owner="run_a",
        slice_index=0,
        slice_size=2,
    )
    assert len(summary["eval_cone_blake3"]) == 64
    ledger = durer_dir / "test_slices.json"
    hardground.claim_test_slice(ledger, "text2sql", 0, 2, "run_a")
    hardground.claim_test_slice(ledger, "text2sql", 1, 2, "run_b")
    assert len(hardground.read_test_slice_ledger(ledger)) == 2
    with pytest.raises(ValueError):
        hardground.claim_test_slice(ledger, "text2sql", 0, 3, "run_c")

    sealed_dir = tmp_path / "durer_sealed"
    hardground.export_bundle(
        bundle,
        "durer",
        sealed_dir,
        sealed_exam=True,
        slice_owner="launch_v040",
        sealed_note="one-shot final exam",
    )
    assert (sealed_dir / "sealed_exam.json").is_file()
    with pytest.raises(ValueError):
        hardground.claim_test_slice(sealed_dir / "test_slices.json", "text2sql", 0, 4, "other_run")

    # 5. Exact one-sided sign-test retention (3-of-27 passes, 5-of-27 vetoes)
    assert abs(hardground.sign_test_p_loss(0, 3) - 0.125) < 1e-12
    assert abs(hardground.sign_test_p_loss(0, 5) - 0.03125) < 1e-12
    assert abs(hardground.alpha_from_z_loss(1.645) - 0.04998490553912138) < 1e-10

    def _write_ret(losses: int) -> tuple[Path, Path]:
        base_rows = []
        cand_rows = []
        for i in range(27):
            b_ok = i < 15
            c_ok = False if i < losses else b_ok
            base_rows.append({"id": f"p{i}", "question": f"Q{i}", "correct": b_ok})
            cand_rows.append({"id": f"p{i}", "question": f"Q{i}", "correct": c_ok})
        for dup in range(2):
            base_rows.append({"id": f"dup{dup}", "question": "Q0", "correct": True})
            cand_rows.append({"id": f"dup{dup}", "question": "Q0", "correct": False})
        bp = tmp_path / f"ret_b_{losses}.jsonl"
        cp = tmp_path / f"ret_c_{losses}.jsonl"
        bp.write_text("\n".join(json.dumps(r) for r in base_rows) + "\n", encoding="utf-8")
        cp.write_text("\n".join(json.dumps(r) for r in cand_rows) + "\n", encoding="utf-8")
        return bp, cp

    b3, c3 = _write_ret(3)
    r3 = hardground.evaluate_retention(b3, c3, max_drop=0.05, z_loss=1.645)
    assert r3["n_unique"] == 27
    assert r3["deduped_base_dropped"] == 2
    assert r3["losses"] == 3
    assert r3["pass"] is True

    b5, c5 = _write_ret(5)
    r5 = hardground.evaluate_retention(b5, c5, max_drop=0.05, alpha=0.05)
    assert r5["pass"] is False

    rp = hardground.evaluate_retention_pairs(
        {f"q{i}": i < 15 for i in range(27)},
        {f"q{i}": False if i < 5 else i < 15 for i in range(27)},
        max_drop=0.05,
        alpha=0.05,
    )
    assert rp["pass"] is False


def _validate_against_schema(doc: dict[str, Any], schema_path: Path) -> None:
    import re

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    for key in schema.get("required", []):
        assert key in doc, f"missing required key '{key}' for {schema_path.name}"
    for key, spec in schema.get("properties", {}).items():
        if key not in doc:
            continue
        val = doc[key]
        if "const" in spec:
            assert val == spec["const"], f"{key}: {val!r} != {spec['const']!r}"
        expected_type = spec.get("type")
        if expected_type is not None:
            types = expected_type if isinstance(expected_type, list) else [expected_type]
            ok = False
            for t in types:
                if (
                    (t == "object" and isinstance(val, dict))
                    or (t == "array" and isinstance(val, list))
                    or (t == "string" and isinstance(val, str))
                    or (t == "boolean" and isinstance(val, bool))
                    or (t == "integer" and isinstance(val, int) and not isinstance(val, bool))
                    or (
                        t == "number"
                        and isinstance(val, (int, float))
                        and not isinstance(val, bool)
                    )
                    or (t == "null" and val is None)
                ):
                    ok = True
                    break
            assert ok, f"{key}: unexpected type {type(val).__name__} (expected {types})"
        if isinstance(val, str) and "pattern" in spec:
            assert re.search(spec["pattern"], val) is not None, f"{key}: pattern mismatch"
        if isinstance(val, str) and "minLength" in spec:
            assert len(val) >= spec["minLength"]
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            if "minimum" in spec:
                assert val >= spec["minimum"], f"{key}: {val} < {spec['minimum']}"
            if "exclusiveMinimum" in spec:
                assert val > spec["exclusiveMinimum"], f"{key}: {val} <= {spec['exclusiveMinimum']}"
            if "maximum" in spec:
                assert val <= spec["maximum"], f"{key}: {val} > {spec['maximum']}"
        if isinstance(val, list) and "minItems" in spec:
            assert len(val) >= spec["minItems"]


def test_v1_0_0_apis_cli_schemas_fixtures_and_examples(tmp_path: Path) -> None:
    import math
    import sys

    repo_root = Path(__file__).resolve().parent.parent
    schemas_dir = repo_root / "schemas"
    keys = hardground.keygen()

    # 1. Preset importers (all 5 presets)
    presets = {
        "text2sql": (
            '{"sql_prompt":"List users","sql_context":"CREATE TABLE u (id INT);",'
            '"sql":"SELECT id FROM u;"}\n'
        ),
        "gsm8k": '{"question":"2+2?","answer":"#### 4"}\n',
        "mbpp": (
            '{"task_id":1,"text":"Add","code":"def add(a,b): return a+b",'
            '"test_list":["assert add(1,2)==3"]}\n'
        ),
        "humaneval": (
            '{"task_id":"HE/0","prompt":"def f():","canonical_solution":" return 1",'
            '"test":"assert f()==1"}\n'
        ),
        "spider": '{"question":"Count","query":"SELECT COUNT(*) FROM s;","db_id":"db"}\n',
    }
    for preset_name, content in presets.items():
        src = tmp_path / f"raw_{preset_name}.jsonl"
        src.write_text(content, encoding="utf-8")
        rows = hardground.import_preset(preset_name, src, "hf://test", license="MIT")
        assert len(rows) == 1

    # 2. Quarantine + build_bundle(quarantine=...)
    train_queries = [
        "SELECT id, metric_0 FROM tbl_0 WHERE metric_0 BETWEEN 100 AND 300",
        "SELECT id, metric_1, metric_1 + 1 FROM tbl_1 WHERE metric_1 >= 120",
        "SELECT id, metric_2 FROM tbl_2 WHERE metric_2 > 100 ORDER BY metric_2 DESC",
        "SELECT id, SUM(metric_3) FROM tbl_3 WHERE metric_3 >= 100 GROUP BY id",
        "SELECT id, metric_4 FROM tbl_4 WHERE metric_4 IN (120, 180, 240)",
        "SELECT id, COUNT(metric_5), metric_5 FROM tbl_5 WHERE metric_5 != 0 GROUP BY id LIMIT 3",
    ]
    test_queries = [
        "SELECT id, score_0 FROM vault_0 WHERE score_0 > 100 AND score_0 < 500 ORDER BY id ASC",
        "SELECT id, score_1 * 2 FROM vault_1 WHERE score_1 >= 110 LIMIT 5",
    ]
    spec_sha = hashlib.sha256(b"sqlite_readonly").hexdigest()

    def _sql_task(tid: str, prompt: str, ref: str, ctx: str, *, human: bool) -> dict[str, Any]:
        return {
            "id": tid,
            "domain": "sql",
            "prompt": prompt,
            "input_context": {"sql_context": ctx, "reference_sql": ref},
            "reference": ref,
            "grader": {
                "kind": "sql",
                "spec": "sqlite_readonly",
                "timeout_ms": 1500,
                "sha256": spec_sha,
            },
            "provenance": {
                "origin": "human_golden" if human else "synthetic_azr",
                "human_verified": human,
                "source_uri": "hardground://test/v1",
                "license": "Apache-2.0",
            },
        }

    train_pool = [
        _sql_task(
            f"tr_{i}",
            f"V1 train query alpha_{i} over tbl_{i} computing metric_{i}.",
            q,
            f"CREATE TABLE tbl_{i} (id INTEGER PRIMARY KEY, metric_{i} INTEGER);"
            f"INSERT INTO tbl_{i} VALUES (1, 120), (2, 180), (3, 240);",
            human=True,
        )
        for i, q in enumerate(train_queries)
    ]
    bad_ref = _sql_task(
        "bad_ref",
        "Bad reference row that must be excluded.",
        "SELECT id, metric_0 FROM tbl_0 WHERE metric_0 >= 120",
        "CREATE TABLE tbl_0 (id INTEGER, metric_0 INTEGER); INSERT INTO tbl_0 VALUES (1, 120);",
        human=False,
    )
    test_pool = [
        _sql_task(
            f"te_{i}",
            f"V1 test holdout omega_{i} over vault_{i} inspecting score_{i}.",
            q,
            f"CREATE TABLE vault_{i} (id INTEGER PRIMARY KEY, score_{i} INTEGER);"
            f"INSERT INTO vault_{i} VALUES (1, 110), (2, 190), (3, 260);",
            human=True,
        )
        for i, q in enumerate(test_queries)
    ]

    q_key = hardground.row_key(str(bad_ref["prompt"]), str(bad_ref["reference"]))
    quarantine = hardground.build_reference_quarantine(
        "v1_sql", "ref_audit", [q_key], signing_key_hex=keys["secret_key_hex"]
    )
    hardground.verify_reference_quarantine(quarantine, public_key_hex=keys["public_key_hex"])
    _validate_against_schema(quarantine, schemas_dir / "quarantine.v1.schema.json")
    kept, dropped = hardground.filter_quarantined_tasks(train_pool + [bad_ref], quarantine)
    assert dropped == 1 and len(kept) == 6

    bundle = hardground.build_bundle(
        "py-v1-bundle",
        "v1_sql",
        train_pool + [bad_ref],
        test_pool,
        config={"seed": 0, "dev_size": 1, "anchor_size": 1, "max_cross_split_jaccard": 0.85},
        signing_key_hex=keys["secret_key_hex"],
        quarantine=quarantine,
        quarantine_public_key_hex=keys["public_key_hex"],
    )
    assert bundle["provenance_summary"]["total_tasks"] == 8
    _validate_against_schema(bundle, schemas_dir / "vtb.v1.schema.json")

    # 3. besides_columns_passed diagnostic in check_sql_worlds
    mw = hardground.check_sql_worlds(
        [
            {
                "task_id": "extra_col",
                "sql_context": (
                    "CREATE TABLE orders (id INTEGER PRIMARY KEY, region TEXT, amount INTEGER);"
                    "INSERT INTO orders VALUES (1, 'n', 120), (2, 's', 180), (3, 'e', 240);"
                ),
                "reference_sql": "SELECT id, amount FROM orders WHERE amount >= 150",
                "candidate_sql": "SELECT amount, region, id FROM orders WHERE amount >= 150",
            }
        ],
        worlds=8,
    )
    assert mw["results"][0]["passed"] is False
    assert mw["results"][0]["besides_columns_passed"] is True

    # 4. Stats, exact martingale e-value, retention battery, and promotion gate
    assert abs(hardground.paired_z_score(16, 4) - 12.0 / math.sqrt(20.0)) < 1e-12
    assert abs(hardground.exact_mcnemar_pvalue(10, 0) - 2.0 / 1024.0) < 1e-12
    assert abs(hardground.stouffer_combined_z([2.0, 2.0, 2.0, 2.0]) - 4.0) < 1e-12
    for n in range(11):
        exp = sum(
            (math.comb(n, w) / (2**n)) * hardground.paired_e_value(w, n - w)["e_value"]
            for w in range(n + 1)
        )
        assert abs(exp - 1.0) < 1e-10
    seq = hardground.sequential_e_process([(8, 1), (9, 1), (7, 1)], alpha=0.05)
    assert seq["reject_null"] is True

    base_eval = tmp_path / "base_eval.jsonl"
    cand_eval = tmp_path / "cand_eval.jsonl"
    base_eval.write_text(
        "\n".join(json.dumps({"id": f"q{i}", "correct": i < 12}) for i in range(40)) + "\n",
        encoding="utf-8",
    )
    cand_eval.write_text(
        "\n".join(json.dumps({"id": f"q{i}", "correct": i < 30}) for i in range(40)) + "\n",
        encoding="utf-8",
    )
    battery = hardground.evaluate_retention_battery([("sql", base_eval, cand_eval)])
    assert battery["pass"] is True
    _validate_against_schema(battery["tasks"]["sql"], schemas_dir / "retention.v1.schema.json")
    promo = hardground.evaluate_promotion(
        base_eval, cand_eval, require_evalue=True, retention_battery=battery
    )
    assert promo["promote"] is True

    # 5. Pre-loop gate + EvalCone + DSSE in-toto attestation + schema validation
    gate = hardground.evaluate_pre_loop_gate(
        bundle,
        policy={"require_bundle_signature": True, "require_grader_soundness": False},
        public_key_hex=keys["public_key_hex"],
        signing_key_hex=keys["secret_key_hex"],
    )
    _validate_against_schema(gate, schemas_dir / "pre_loop_gate.v1.schema.json")
    cone = hardground.build_eval_cone(bundle, bundle["integrity"]["manifest_sha256"])
    _validate_against_schema(cone, schemas_dir / "eval_cone.v1.schema.json")
    envelope = hardground.create_dsse_attestation(
        bundle, gate, keys["secret_key_hex"], eval_cone=cone, quarantine=quarantine
    )
    _validate_against_schema(envelope, schemas_dir / "dsse.v1.schema.json")
    stmt = hardground.verify_dsse_attestation(envelope, keys["public_key_hex"])
    assert len(stmt["subject"]) == 4

    # 6. Frozen v0.4.0 backwards-compatibility fixtures
    fix_dir = repo_root / "tests/fixtures/v0_4_0"
    fix_pub = (fix_dir / "vtb_v0_4_0.pub.hex").read_text(encoding="utf-8").strip()
    fix_bundle = hardground.load_bundle(fix_dir / "vtb_v0_4_0.json", public_key_hex=fix_pub)
    assert fix_bundle["bundle_id"] == "fixture-v0-4-0"
    fix_cone = json.loads((fix_dir / "eval_cone_v0_4_0.json").read_text(encoding="utf-8"))
    hardground.verify_eval_cone(fix_cone)
    fix_grader = json.loads((fix_dir / "grader_v0_4_0.json").read_text(encoding="utf-8"))
    hardground.verify_grader_report(fix_grader, public_key_hex=fix_pub)

    # 7. hardground-py CLI subcommands
    from hardground import cli as py_cli

    assert py_cli.main(["--version"]) == 0
    tr_file = tmp_path / "cli_tr.jsonl"
    te_file = tmp_path / "cli_te.jsonl"
    b_file = tmp_path / "cli_b.json"
    tr_file.write_text("\n".join(json.dumps(r) for r in train_pool) + "\n", encoding="utf-8")
    te_file.write_text("\n".join(json.dumps(r) for r in test_pool) + "\n", encoding="utf-8")
    assert (
        py_cli.main(
            [
                "build",
                "--train",
                str(tr_file),
                "--test",
                str(te_file),
                "--bundle-id",
                "py-cli",
                "--task-suite",
                "v1_sql",
                "--dev-size",
                "1",
                "--anchor-size",
                "1",
                "--max-jaccard",
                "0.85",
                "--out",
                str(b_file),
            ]
        )
        == 0
    )
    assert py_cli.main(["verify", "--bundle", str(b_file)]) == 0
    assert py_cli.main(["inspect", "--bundle", str(b_file)]) == 0
    durer_out = tmp_path / "py_cli_durer"
    assert (
        py_cli.main(
            ["export", "--bundle", str(b_file), "--format", "durer", "--out-dir", str(durer_out)]
        )
        == 0
    )
    assert (
        py_cli.main(
            [
                "claim-slice",
                "--ledger",
                str(durer_out / "test_slices.json"),
                "--task",
                "v1_sql",
                "--slice-index",
                "0",
                "--slice-size",
                "1",
                "--owner",
                "cli_owner",
            ]
        )
        == 0
    )
    assert py_cli.main(["check-vacuity", "--tasks", str(te_file)]) == 0
    assert py_cli.main(["check-worlds", "--tasks", str(te_file), "--worlds", "4"]) == 0
    assert py_cli.main(["retention", "--base", str(base_eval), "--cand", str(cand_eval)]) == 0
    assert (
        py_cli.main(
            ["promote", "--base", str(base_eval), "--cand", str(cand_eval), "--require-evalue"]
        )
        == 0
    )
    assert (
        py_cli.main(
            [
                "gate",
                "--bundle",
                str(b_file),
                "--allow-unsigned-bundle",
                "--allow-missing-grader",
            ]
        )
        == 0
    )
    imp_out = tmp_path / "cli_imp.jsonl"
    assert (
        py_cli.main(
            [
                "import",
                "--preset",
                "gsm8k",
                "--in",
                str(tmp_path / "raw_gsm8k.jsonl"),
                "--source-uri",
                "hf://gsm8k",
                "--out",
                str(imp_out),
            ]
        )
        == 0
    )

    # 8. Standalone examples execution
    ex_py = subprocess.run(
        [sys.executable, str(repo_root / "examples/quickstart_text2sql.py")],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(ex_py.stdout)["gate_passed"] is True

    cli_bin = repo_root / "target/debug/hardground"
    ex_sh = subprocess.run(
        ["bash", str(repo_root / "examples/quickstart_cli.sh")],
        env={"HARDGROUND_BIN": str(cli_bin), "PATH": "/usr/bin:/bin:/usr/local/bin"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(ex_sh.stdout)["status"] == "ok"


def test_v1_1_0_csv_parquet_diff_report_probe_and_action(tmp_path: Path) -> None:
    import pyarrow as pa
    from hardground import cli as py_cli

    repo_root = Path(__file__).resolve().parent.parent
    schemas_dir = repo_root / "schemas"

    # 1. CSV and Parquet preset import + read_tasks_parquet
    csv_path = tmp_path / "gsm.csv"
    csv_path.write_text('question,answer\n"1+1?","#### 2"\n"2+2?","#### 4"\n', encoding="utf-8")
    csv_rows = hardground.import_preset("gsm8k", csv_path, "csv://gsm8k", human_verified=True)
    assert len(csv_rows) == 2 and csv_rows[0]["reference"] == "2"

    pq_path = tmp_path / "mbpp.parquet"
    table = pa.table(
        {
            "task_id": pa.array([10], type=pa.int64()),
            "text": pa.array(["Double x"]),
            "code": pa.array(["def dbl(x): return x * 2"]),
            "test_list": pa.array([["assert dbl(2) == 4"]]),
        }
    )
    pq.write_table(table, pq_path)
    pq_rows = hardground.import_preset("mbpp", pq_path, "pq://mbpp", human_verified=True)
    assert len(pq_rows) == 1 and pq_rows[0]["id"] == "mbpp:10"

    tasks_pq = tmp_path / "tasks.parquet"
    tasks_table = pa.table(
        {
            "id": pa.array(["tpq_1", "tpq_2"]),
            "domain": pa.array(["math", "math"]),
            "prompt": pa.array(["1+1?", "2+2?"]),
            "input_context": pa.array(["", ""]),
            "reference": pa.array(["2", "4"]),
            "grader": pa.array(
                [json.dumps(r["grader"]) for r in csv_rows],
            ),
            "provenance": pa.array(
                [json.dumps(r["provenance"]) for r in csv_rows],
            ),
        }
    )
    pq.write_table(tasks_table, tasks_pq)
    loaded_tasks = hardground.read_tasks_parquet(tasks_pq)
    assert len(loaded_tasks) == 2 and loaded_tasks[1]["reference"] == "4"

    # 2. Multi-domain Python callable probe_grader_vacuity + regex variant
    probe_tasks = [
        {**csv_rows[0], "id": "p1", "prompt": "1+1?", "reference": "2"},
        {**csv_rows[1], "id": "p2", "prompt": "2+2?", "reference": "4"},
        {**csv_rows[0], "id": "p3", "prompt": "3+3?", "reference": "6"},
    ]
    ok_probe = hardground.probe_grader_vacuity(
        "json-regex", probe_tasks, lambda t, c: c.strip() == str(t["reference"])
    )
    assert ok_probe["passed"] is True
    _validate_against_schema(ok_probe, schemas_dir / "grader_vacuity_probe.v1.schema.json")

    bad_probe = hardground.probe_grader_vacuity_regex(".*", probe_tasks)
    assert bad_probe["passed"] is False

    # 3. diff_bundles & diff_eval_cones + schema validation
    fix_dir = repo_root / "tests/fixtures/v0_4_0"
    fix_bundle = hardground.load_bundle(fix_dir / "vtb_v0_4_0.json")
    bdiff = hardground.diff_bundles(fix_bundle, fix_bundle)
    assert bdiff["identical"] is True
    _validate_against_schema(bdiff, schemas_dir / "bundle_diff.v1.schema.json")

    fix_cone = json.loads((fix_dir / "eval_cone_v0_4_0.json").read_text(encoding="utf-8"))
    alt_cone = json.loads(json.dumps(fix_cone))
    alt_cone["eval_config"]["worlds"] = 4
    cdiff = hardground.diff_eval_cones(fix_cone, alt_cone)
    assert cdiff["identical"] is False
    _validate_against_schema(cdiff, schemas_dir / "eval_cone_diff.v1.schema.json")

    # 4. render_report (Markdown & self-contained HTML5)
    md = hardground.render_report(
        fmt="md",
        title="Py Report <ok>",
        bundle=fix_bundle,
        bundle_diff=bdiff,
        cone_diff=cdiff,
        grader_vacuity_probe=ok_probe,
    )
    assert md.isascii() and "# Py Report <ok>" in md and "[DRIFT]" in md
    html = hardground.render_report(fmt="html", title="Py Report <ok>", bundle=fix_bundle)
    assert html.isascii() and "&lt;ok&gt;" in html and "<script" not in html

    # 5. hardground-py CLI v1.1.0 subcommands (probe-vacuity, diff, report)
    assert (
        py_cli.main(
            ["probe-vacuity", "--kind", "json-regex", "--tasks", str(tasks_pq), "--regex", ".*"]
        )
        == 2
    )
    alt_cone_p = tmp_path / "alt_cone.json"
    alt_cone_p.write_text(json.dumps(alt_cone), encoding="utf-8")
    assert (
        py_cli.main(
            [
                "diff",
                "--left",
                str(fix_dir / "eval_cone_v0_4_0.json"),
                "--right",
                str(alt_cone_p),
                "--fail-on-drift",
            ]
        )
        == 2
    )
    out_md = tmp_path / "py_report.md"
    assert (
        py_cli.main(
            [
                "report",
                "--format",
                "md",
                "--bundle",
                str(fix_dir / "vtb_v0_4_0.json"),
                "--out",
                str(out_md),
            ]
        )
        == 0
    )
    assert out_md.is_file()

    # 6. Validate action.yml exists, is ASCII-only, and declares composite runs
    action_text = (repo_root / "action.yml").read_text(encoding="utf-8")
    assert action_text.isascii()
    assert 'using: "composite"' in action_text
    assert "GITHUB_STEP_SUMMARY" in action_text
    assert "sha256sum" in action_text
