"""Standalone end-to-end Text-to-SQL example using `hardground`.

Builds a signed, leak-free VTB v1 bundle with vacuity filtering and reference
quarantine, checks 8-world SQLite equivalence, evaluates the pre-loop safety
gate, and emits an Ed25519-signed DSSE `in-toto` attestation envelope.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from hardground import (
    build_bundle,
    build_eval_cone,
    build_reference_quarantine,
    check_sql_worlds,
    create_dsse_attestation,
    evaluate_pre_loop_gate,
    filter_vacuous_sql,
    keygen,
    row_key,
    verify_dsse_attestation,
)


def _sql_task(tid: str, prompt: str, ref_sql: str, ctx: str, *, human: bool) -> dict[str, object]:
    return {
        "id": tid,
        "domain": "sql",
        "prompt": prompt,
        "input_context": {"sql_context": ctx, "reference_sql": ref_sql},
        "reference": ref_sql,
        "grader": {
            "kind": "sql",
            "spec": "sqlite_readonly",
            "timeout_ms": 1500,
            "sha256": hashlib.sha256(b"sqlite_readonly").hexdigest(),
        },
        "provenance": {
            "origin": "human_golden" if human else "synthetic_azr",
            "human_verified": human,
            "source_uri": "hardground://example/text2sql",
            "license": "Apache-2.0",
        },
    }


def main() -> None:
    keys = keygen()
    train_queries = [
        "SELECT id, metric_0 FROM tbl_0 WHERE metric_0 BETWEEN 100 AND 300",
        "SELECT id, metric_1, metric_1 + 1 FROM tbl_1 WHERE metric_1 >= 120",
        "SELECT id, metric_2 FROM tbl_2 WHERE metric_2 > 100 ORDER BY metric_2 DESC",
        "SELECT id, SUM(metric_3) FROM tbl_3 WHERE metric_3 >= 100 GROUP BY id",
        "SELECT id, metric_4 FROM tbl_4 WHERE metric_4 IN (120, 180, 240)",
        "SELECT id, COUNT(metric_5), metric_5 FROM tbl_5 WHERE metric_5 != 0 GROUP BY id LIMIT 3",
    ]
    train_pool = [
        _sql_task(
            f"tr_{i}",
            f"List metric_{i} values above 100 in table tbl_{i} for cohort alpha_{i}.",
            train_queries[i],
            (
                f"CREATE TABLE tbl_{i} (id INTEGER PRIMARY KEY, metric_{i} INTEGER);"
                f"INSERT INTO tbl_{i} VALUES (1, 120), (2, 180), (3, 240);"
            ),
            human=True,
        )
        for i in range(6)
    ]
    # Add one vacuous row (empty result) and one bad-reference row.
    train_pool.append(
        _sql_task(
            "vac_empty",
            "Find unreachable rows with negative infinity.",
            "SELECT id, metric_0 FROM tbl_0 WHERE metric_0 > 999999",
            "CREATE TABLE tbl_0 (id INTEGER, metric_0 INTEGER); INSERT INTO tbl_0 VALUES (1, 10);",
            human=False,
        )
    )
    bad_ref = _sql_task(
        "bad_ref",
        "Return distinct cities for VIP orders.",
        "SELECT id, metric_1 FROM tbl_1 WHERE metric_1 >= 120",
        (
            "CREATE TABLE tbl_1 (id INTEGER, metric_1 INTEGER); "
            "INSERT INTO tbl_1 VALUES (1, 120), (2, 240);"
        ),
        human=False,
    )
    train_pool.append(bad_ref)

    test_queries = [
        "SELECT id, score_0 FROM vault_0 WHERE score_0 > 100 AND score_0 < 500 ORDER BY id ASC",
        "SELECT id, score_1 * 2 FROM vault_1 WHERE score_1 >= 110 LIMIT 5",
    ]
    test_pool = [
        _sql_task(
            f"te_{i}",
            f"Holdout omega_{i}: fetch score_{i} rows strictly above 100 in vault_{i}.",
            test_queries[i],
            (
                f"CREATE TABLE vault_{i} (id INTEGER PRIMARY KEY, score_{i} INTEGER);"
                f"INSERT INTO vault_{i} VALUES (1, 110), (2, 190), (3, 260);"
            ),
            human=True,
        )
        for i in range(2)
    ]

    clean_train, vac_report = filter_vacuous_sql(train_pool, use_sqlite=True)
    quarantine = build_reference_quarantine(
        "example_sql",
        "bad_ref_audit",
        [row_key(str(bad_ref["prompt"]), str(bad_ref["reference"]))],
        signing_key_hex=keys["secret_key_hex"],
    )
    bundle = build_bundle(
        "example-v1",
        "example_sql",
        clean_train,
        test_pool,
        config={"seed": 0, "dev_size": 1, "anchor_size": 1, "max_cross_split_jaccard": 0.85},
        signing_key_hex=keys["secret_key_hex"],
        quarantine=quarantine,
        quarantine_public_key_hex=keys["public_key_hex"],
    )
    worlds_report = check_sql_worlds(
        [
            {
                "task_id": "te_0",
                "sql_context": str(test_pool[0]["input_context"]["sql_context"]),  # type: ignore[index]
                "reference_sql": str(test_pool[0]["reference"]),
                "candidate_sql": str(test_pool[0]["reference"]),
            }
        ],
        worlds=8,
    )
    gate = evaluate_pre_loop_gate(
        bundle,
        policy={"require_bundle_signature": True, "require_grader_soundness": False},
        public_key_hex=keys["public_key_hex"],
        signing_key_hex=keys["secret_key_hex"],
    )
    cone = build_eval_cone(bundle, bundle["integrity"]["manifest_sha256"])
    envelope = create_dsse_attestation(
        bundle,
        gate,
        keys["secret_key_hex"],
        eval_cone=cone,
        quarantine=quarantine,
    )
    statement = verify_dsse_attestation(envelope, keys["public_key_hex"])

    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "summary.json"
        out.write_text(
            json.dumps(
                {
                    "vacuous_dropped": vac_report["vacuous_count"],
                    "total_tasks": bundle["provenance_summary"]["total_tasks"],
                    "worlds_passed": worlds_report["passed"],
                    "gate_passed": gate["passed"],
                    "dsse_subjects": len(statement["subject"]),
                }
            ),
            encoding="utf-8",
        )
        summary = json.loads(out.read_text(encoding="utf-8"))

    assert summary["vacuous_dropped"] == 1
    assert summary["total_tasks"] == 8
    assert summary["worlds_passed"] is True
    assert summary["gate_passed"] is True
    assert summary["dsse_subjects"] == 4
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
