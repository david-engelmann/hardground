"""External benchmark decontamination and unified pre-loop safety gate."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from hardground import _native


def load_benchmarks_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Parse external evaluation benchmark items from JSONL."""
    raw_text = Path(path).read_text(encoding="utf-8")
    raw = _native.parse_benchmark_jsonl(raw_text)
    return list(json.loads(raw))


def decontaminate_bundle(
    bundle: dict[str, Any],
    benchmarks: Sequence[dict[str, Any]],
    *,
    config: dict[str, Any] | None = None,
    signing_key_hex: str | None = None,
) -> dict[str, Any]:
    """Audit a VTB v1 bundle against external evaluation benchmarks."""
    cfg_raw = json.dumps(config) if config is not None else None
    raw = _native.decontaminate_bundle_json(
        json.dumps(bundle),
        json.dumps(list(benchmarks)),
        cfg_raw,
        signing_key_hex,
    )
    return dict(json.loads(raw))


def verify_decontam_report(report: dict[str, Any], *, public_key_hex: str | None = None) -> None:
    """Verify digests and optional Ed25519 signature of a DecontaminationReport."""
    _native.verify_decontam_report_json(json.dumps(report), public_key_hex)


def attach_grader_soundness(
    bundle: dict[str, Any],
    grader_report: dict[str, Any],
    *,
    signing_key_hex: str | None = None,
) -> dict[str, Any]:
    """Attach a GraderSoundnessRef to a VTB bundle, recompute digests, and re-sign if keyed."""
    raw = _native.attach_grader_soundness_json(
        json.dumps(bundle),
        json.dumps(grader_report),
        signing_key_hex,
    )
    return dict(json.loads(raw))


def evaluate_pre_loop_gate(
    bundle: dict[str, Any],
    *,
    grader_report: dict[str, Any] | None = None,
    decontam_report: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    public_key_hex: str | None = None,
    signing_key_hex: str | None = None,
) -> dict[str, Any]:
    """Evaluate all pre-training readiness checks and emit a PreLoopGateReport."""
    raw = _native.evaluate_pre_loop_gate_json(
        json.dumps(bundle),
        json.dumps(grader_report) if grader_report is not None else None,
        json.dumps(decontam_report) if decontam_report is not None else None,
        json.dumps(policy) if policy is not None else None,
        public_key_hex,
        signing_key_hex,
    )
    return dict(json.loads(raw))


def verify_gate_report(report: dict[str, Any], *, public_key_hex: str | None = None) -> None:
    """Verify digests and optional Ed25519 signature of a PreLoopGateReport."""
    _native.verify_gate_report_json(json.dumps(report), public_key_hex)
