"""Standalone pre-loop verifiable task, anti-hack fuzzer, and frontier curriculum factory."""

from __future__ import annotations

from hardground import _native
from hardground.bundle import (
    build_bundle,
    keygen,
    leak_check_bundle,
    load_bundle,
    load_bundle_sidecar,
    save_bundle,
    save_bundle_sidecar,
    verify_bundle,
)
from hardground.curriculum import ingest_stp, parse_runner_rollouts_jsonl, synthesize_azr
from hardground.exporters import claim_test_slice, export_bundle, read_test_slice_ledger
from hardground.fuzz import (
    audit_grader_command,
    audit_grader_regex,
    check_sql_worlds,
    detect_vacuous_sql,
    filter_vacuous_sql,
    is_vacuous_sql_rows,
    probe_grader_vacuity,
    probe_grader_vacuity_command,
    probe_grader_vacuity_regex,
    verify_grader_report,
)
from hardground.gate import (
    alpha_from_z_loss,
    attach_grader_soundness,
    build_eval_cone,
    build_reference_quarantine,
    create_dsse_attestation,
    decontaminate_bundle,
    diff_bundles,
    diff_eval_cones,
    evaluate_pre_loop_gate,
    evaluate_promotion,
    evaluate_retention,
    evaluate_retention_battery,
    evaluate_retention_pairs,
    exact_mcnemar_pvalue,
    filter_quarantined_tasks,
    import_preset,
    load_benchmarks_jsonl,
    paired_e_value,
    paired_z_score,
    pin_eval_cone,
    read_tasks_parquet,
    render_report,
    row_key,
    sequential_e_process,
    sign_test_p_loss,
    stouffer_combined_z,
    verify_decontam_report,
    verify_dsse_attestation,
    verify_eval_cone,
    verify_gate_report,
    verify_reference_quarantine,
)
from hardground.loaders import (
    to_hf_dataset,
    to_inspect_samples,
    to_openrlhf_records,
    to_trl_records,
    to_verl_records,
)

HumanFloorError = _native.HumanFloorError
IntegrityError = _native.IntegrityError
LeakageError = _native.LeakageError


def version() -> str:
    """Return the compiled `hardground` extension version."""
    return str(_native.version())


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of `data`."""
    return str(_native.sha256_hex(data))


def blake3_hex(data: bytes) -> str:
    """Return lowercase hex BLAKE3 digest of `data`."""
    return str(_native.blake3_hex(data))


__all__ = [
    "HumanFloorError",
    "IntegrityError",
    "LeakageError",
    "alpha_from_z_loss",
    "attach_grader_soundness",
    "audit_grader_command",
    "audit_grader_regex",
    "blake3_hex",
    "build_bundle",
    "build_eval_cone",
    "build_reference_quarantine",
    "check_sql_worlds",
    "claim_test_slice",
    "create_dsse_attestation",
    "decontaminate_bundle",
    "detect_vacuous_sql",
    "diff_bundles",
    "diff_eval_cones",
    "evaluate_pre_loop_gate",
    "evaluate_promotion",
    "evaluate_retention",
    "evaluate_retention_battery",
    "evaluate_retention_pairs",
    "exact_mcnemar_pvalue",
    "export_bundle",
    "filter_quarantined_tasks",
    "filter_vacuous_sql",
    "import_preset",
    "ingest_stp",
    "is_vacuous_sql_rows",
    "keygen",
    "leak_check_bundle",
    "load_benchmarks_jsonl",
    "load_bundle",
    "load_bundle_sidecar",
    "paired_e_value",
    "paired_z_score",
    "parse_runner_rollouts_jsonl",
    "pin_eval_cone",
    "probe_grader_vacuity",
    "probe_grader_vacuity_command",
    "probe_grader_vacuity_regex",
    "read_tasks_parquet",
    "read_test_slice_ledger",
    "render_report",
    "row_key",
    "save_bundle",
    "save_bundle_sidecar",
    "sequential_e_process",
    "sha256_hex",
    "sign_test_p_loss",
    "stouffer_combined_z",
    "synthesize_azr",
    "to_hf_dataset",
    "to_inspect_samples",
    "to_openrlhf_records",
    "to_trl_records",
    "to_verl_records",
    "verify_bundle",
    "verify_decontam_report",
    "verify_dsse_attestation",
    "verify_eval_cone",
    "verify_gate_report",
    "verify_grader_report",
    "verify_reference_quarantine",
    "version",
]
