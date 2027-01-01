"""Leak detection, reference quarantine signing, pre-loop gate, and DSSE example.

Demonstrates:
1. Building and verifying a signed ReferenceQuarantine manifest (`hardground.quarantine.v1`).
2. Filtering quarantined rows before splitting, and rejecting exact and near-duplicate
   cross-split leakage (`LeakageError`).
3. Decontaminating a clean bundle against external benchmark items via MinHash LSH.
4. Evaluating the fail-closed Pre-Loop Gate and verifying the offline Ed25519 DSSE
   `in-toto` Statement v1 attestation envelope.
"""

from __future__ import annotations

import hashlib
import json

from hardground import (
    LeakageError,
    build_bundle,
    build_eval_cone,
    build_reference_quarantine,
    create_dsse_attestation,
    decontaminate_bundle,
    evaluate_pre_loop_gate,
    filter_quarantined_tasks,
    keygen,
    row_key,
    verify_dsse_attestation,
    verify_reference_quarantine,
)


def _sql_task(
    tid: str, prompt: str, ref_sql: str, schema: str, *, human: bool
) -> dict[str, object]:
    return {
        "id": tid,
        "domain": "sql",
        "prompt": prompt,
        "input_context": {"sql_context": schema, "reference_sql": ref_sql},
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
            "source_uri": "hardground://example/quarantine-leak",
            "license": "Apache-2.0",
        },
    }


def main() -> None:
    keys = keygen()
    sk = keys["secret_key_hex"]
    pk = keys["public_key_hex"]

    # 1. Construct a small training pool containing distinct tasks plus one bad reference.
    train_pool = [
        _sql_task(
            "tr_orders",
            "Compute total revenue per region for settled orders in year 2026.",
            (
                "SELECT region, SUM(amount_cents) FROM settled_orders "
                "WHERE year = 2026 GROUP BY region"
            ),
            (
                "CREATE TABLE settled_orders "
                "(id INTEGER, region TEXT, amount_cents INTEGER, year INTEGER);"
                "INSERT INTO settled_orders VALUES (1, 'us', 4200, 2026), (2, 'eu', 3100, 2026);"
            ),
            human=True,
        ),
        _sql_task(
            "tr_sensors",
            "List sensor identifiers whose peak temperature exceeded 85 Celsius.",
            (
                "SELECT sensor_id, MAX(temp_c) FROM telemetry_readings "
                "GROUP BY sensor_id HAVING MAX(temp_c) > 85"
            ),
            "CREATE TABLE telemetry_readings (sensor_id TEXT, temp_c REAL);"
            "INSERT INTO telemetry_readings VALUES ('s1', 91.5), ('s2', 64.0);",
            human=True,
        ),
        _sql_task(
            "tr_invoices",
            "Count overdue invoices grouped by customer tier above three days late.",
            "SELECT tier, COUNT(inv_id) FROM invoices WHERE days_late > 3 GROUP BY tier",
            "CREATE TABLE invoices (inv_id INTEGER, tier TEXT, days_late INTEGER);"
            "INSERT INTO invoices VALUES (10, 'pro', 5), (11, 'std', 1);",
            human=True,
        ),
        _sql_task(
            "tr_inventory",
            "Find warehouse bins where available units dropped below reorder threshold.",
            "SELECT bin_code, qty FROM warehouse_bins WHERE qty < reorder_at ORDER BY qty ASC",
            "CREATE TABLE warehouse_bins (bin_code TEXT, qty INTEGER, reorder_at INTEGER);"
            "INSERT INTO warehouse_bins VALUES ('A-12', 4, 10), ('B-03', 25, 10);",
            human=True,
        ),
        _sql_task(
            "tr_bad_ref",
            "Return distinct shipping carriers used for express parcels.",
            "SELECT id, weight_g FROM warehouse_bins WHERE qty > 0",
            "CREATE TABLE warehouse_bins (id INTEGER, weight_g INTEGER, qty INTEGER);"
            "INSERT INTO warehouse_bins VALUES (1, 500, 2);",
            human=False,
        ),
    ]

    # Distinct holdout test tasks.
    clean_test = [
        _sql_task(
            "te_patients",
            "Report average diastolic pressure per clinic cohort for active visits.",
            (
                "SELECT cohort, AVG(diastolic_mmhg) FROM clinic_visits "
                "WHERE active = 1 GROUP BY cohort"
            ),
            "CREATE TABLE clinic_visits (cohort TEXT, diastolic_mmhg INTEGER, active INTEGER);"
            "INSERT INTO clinic_visits VALUES ('cA', 78, 1), ('cB', 82, 1);",
            human=True,
        ),
        _sql_task(
            "te_flights",
            "Identify departure gates averaging over twenty minutes of delay.",
            "SELECT gate, AVG(delay_min) FROM flight_ops GROUP BY gate HAVING AVG(delay_min) > 20",
            "CREATE TABLE flight_ops (gate TEXT, delay_min INTEGER);"
            "INSERT INTO flight_ops VALUES ('G4', 32), ('G9', 8);",
            human=True,
        ),
    ]

    # 2. Sign and verify a reorder-invariant reference quarantine manifest.
    bad_task = train_pool[-1]
    bad_key = row_key(str(bad_task["prompt"]), str(bad_task["reference"]))
    quarantine = build_reference_quarantine(
        "sql_quarantine_demo",
        "manual_audit_bad_reference",
        [bad_key],
        signing_key_hex=sk,
    )
    verify_reference_quarantine(quarantine, public_key_hex=pk)
    retained_train, dropped = filter_quarantined_tasks(train_pool, quarantine)
    assert dropped == 1
    assert len(retained_train) == 4

    # 3. Verify exact cross-split collision fails closed with LeakageError.
    exact_leak_blocked = False
    try:
        build_bundle(
            "exact-leak-demo",
            "sql_quarantine_demo",
            retained_train,
            [retained_train[0]],
            config={"seed": 42, "dev_size": 1, "anchor_size": 1, "max_cross_split_jaccard": 0.85},
            signing_key_hex=sk,
        )
    except LeakageError:
        exact_leak_blocked = True
    assert exact_leak_blocked is True

    # 4. Verify near-duplicate cross-split phrasing also fails closed with LeakageError.
    near_dup_test = [
        _sql_task(
            "te_near_dup",
            "Compute total revenue per region for settled orders in year 2026 please.",
            (
                "SELECT region, SUM(amount_cents) FROM settled_orders "
                "WHERE year = 2026 GROUP BY region"
            ),
            (
                "CREATE TABLE settled_orders "
                "(id INTEGER, region TEXT, amount_cents INTEGER, year INTEGER);"
                "INSERT INTO settled_orders VALUES (1, 'us', 4200, 2026);"
            ),
            human=True,
        )
    ]
    near_leak_blocked = False
    try:
        build_bundle(
            "near-leak-demo",
            "sql_quarantine_demo",
            retained_train,
            near_dup_test,
            config={"seed": 42, "dev_size": 1, "anchor_size": 1, "max_cross_split_jaccard": 0.80},
            signing_key_hex=sk,
        )
    except LeakageError:
        near_leak_blocked = True
    assert near_leak_blocked is True

    # 5. Build the clean signed VTB v1 bundle with quarantine attached.
    bundle = build_bundle(
        "clean-quarantine-v1",
        "sql_quarantine_demo",
        retained_train,
        clean_test,
        config={"seed": 42, "dev_size": 1, "anchor_size": 1, "max_cross_split_jaccard": 0.85},
        signing_key_hex=sk,
        quarantine=quarantine,
        quarantine_public_key_hex=pk,
    )

    # 6. Decontaminate against unrelated external benchmark items.
    external_benchmarks = [
        {
            "id": "ext_gsm_0",
            "source": "gsm8k",
            "prompt": "Maya packs 14 crates of pears with 18 pears per crate and ships 6 crates.",
        },
        {
            "id": "ext_lean_0",
            "source": "minif2f",
            "prompt": "theorem add_comm_nat (a b : Nat) : a + b = b + a := Nat.add_comm a b",
        },
    ]
    decontam = decontaminate_bundle(
        bundle,
        external_benchmarks,
        config={"max_ngram_jaccard": 0.85},
        signing_key_hex=sk,
    )
    assert decontam["passed"] is True

    # 7. Evaluate the fail-closed pre-loop gate (requiring bundle + decontam signatures).
    gate = evaluate_pre_loop_gate(
        bundle,
        decontam_report=decontam,
        policy={
            "require_bundle_signature": True,
            "require_grader_soundness": False,
            "require_decontamination": True,
            "require_decontam_signature": True,
        },
        public_key_hex=pk,
        signing_key_hex=sk,
    )
    assert gate["passed"] is True

    # 8. Emit and verify the offline Ed25519 DSSE in-toto Statement v1 envelope.
    cone = build_eval_cone(bundle, bundle["integrity"]["manifest_sha256"])
    envelope = create_dsse_attestation(
        bundle,
        gate,
        sk,
        eval_cone=cone,
        quarantine=quarantine,
    )
    statement = verify_dsse_attestation(envelope, pk)

    summary = {
        "quarantined_key": bad_key,
        "quarantined_dropped": dropped,
        "exact_leak_blocked": exact_leak_blocked,
        "near_leak_blocked": near_leak_blocked,
        "decontam_passed": decontam["passed"],
        "gate_passed": gate["passed"],
        "dsse_subjects": len(statement["subject"]),
        "bundle_tasks": bundle["provenance_summary"]["total_tasks"],
    }
    assert summary["dsse_subjects"] == 4
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
