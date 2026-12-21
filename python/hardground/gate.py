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


def build_eval_cone(
    bundle: dict[str, Any],
    manifest_sha256: str,
    *,
    eval_config: dict[str, Any] | None = None,
    extra_grader_sources: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build a frozen `hardground.eval_cone.v1` document and compute `eval_cone_blake3`."""
    raw = _native.build_eval_cone_json(
        json.dumps(bundle),
        manifest_sha256,
        json.dumps(eval_config) if eval_config is not None else None,
        json.dumps(extra_grader_sources) if extra_grader_sources is not None else None,
    )
    return dict(json.loads(raw))


def verify_eval_cone(cone: dict[str, Any]) -> None:
    """Verify schema and `eval_cone_blake3` digest of an `EvalCone` document."""
    _native.verify_eval_cone_json(json.dumps(cone))


def pin_eval_cone(out_dir: str | Path, cone: dict[str, Any]) -> str:
    """Write `out_dir/eval_cone.json` or fail closed if an existing cone digest differs."""
    return str(_native.pin_eval_cone_json(str(out_dir), json.dumps(cone)))


def sign_test_p_loss(wins: int, losses: int) -> float:
    """Exact one-sided binomial sign-test p-value for candidate losses vs wins."""
    return float(_native.sign_test_p_loss(wins, losses))


def alpha_from_z_loss(z_loss: float) -> float:
    """Convert a one-sided z-score threshold into its normal tail probability `alpha`."""
    return float(_native.alpha_from_z_loss(z_loss))


def evaluate_retention(
    base_eval_jsonl: str | Path,
    cand_eval_jsonl: str | Path,
    *,
    max_drop: float = 0.05,
    alpha: float | None = None,
    z_loss: float | None = None,
) -> dict[str, Any]:
    """Evaluate paired retention JSONL files with question dedup and exact sign test."""
    raw = _native.evaluate_retention_jsonl_json(
        str(base_eval_jsonl),
        str(cand_eval_jsonl),
        max_drop,
        alpha,
        z_loss,
    )
    return dict(json.loads(raw))


def evaluate_retention_pairs(
    base_outcomes: dict[str, bool],
    cand_outcomes: dict[str, bool],
    *,
    max_drop: float = 0.05,
    alpha: float | None = None,
    z_loss: float | None = None,
) -> dict[str, Any]:
    """Evaluate paired retention outcome mappings using the exact one-sided sign test."""
    raw = _native.evaluate_retention_pairs_json(
        json.dumps(base_outcomes),
        json.dumps(cand_outcomes),
        max_drop,
        alpha,
        z_loss,
    )
    return dict(json.loads(raw))
