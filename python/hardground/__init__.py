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
from hardground.exporters import export_bundle
from hardground.fuzz import audit_grader_command, audit_grader_regex, verify_grader_report
from hardground.gate import (
    attach_grader_soundness,
    decontaminate_bundle,
    evaluate_pre_loop_gate,
    load_benchmarks_jsonl,
    verify_decontam_report,
    verify_gate_report,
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
    "attach_grader_soundness",
    "audit_grader_command",
    "audit_grader_regex",
    "blake3_hex",
    "build_bundle",
    "decontaminate_bundle",
    "evaluate_pre_loop_gate",
    "export_bundle",
    "ingest_stp",
    "keygen",
    "leak_check_bundle",
    "load_benchmarks_jsonl",
    "load_bundle",
    "load_bundle_sidecar",
    "parse_runner_rollouts_jsonl",
    "save_bundle",
    "save_bundle_sidecar",
    "sha256_hex",
    "synthesize_azr",
    "to_hf_dataset",
    "to_inspect_samples",
    "to_openrlhf_records",
    "to_trl_records",
    "to_verl_records",
    "verify_bundle",
    "verify_decontam_report",
    "verify_gate_report",
    "verify_grader_report",
    "version",
]
