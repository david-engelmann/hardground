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


def evaluate_retention_battery(
    pairs: Sequence[tuple[str, str | Path, str | Path]],
    *,
    max_drop: float = 0.05,
    alpha: float | None = None,
    z_loss: float | None = None,
) -> dict[str, Any]:
    """Evaluate paired retention across multiple `(task, base_jsonl, cand_jsonl)` entries."""
    raw = _native.evaluate_retention_battery_json(
        [(t, str(b), str(c)) for t, b, c in pairs],
        max_drop,
        alpha,
        z_loss,
    )
    return dict(json.loads(raw))


def row_key(prompt: str, reference: str) -> str:
    """Compute the reorder-invariant content key `sha256('{prompt}\\0{reference}')[:16]`."""
    return str(_native.row_key(prompt, reference))


def build_reference_quarantine(
    task_suite: str,
    reason: str,
    rejected_keys: Sequence[str],
    *,
    signing_key_hex: str | None = None,
) -> dict[str, Any]:
    """Build and optionally Ed25519-sign a `ReferenceQuarantine` manifest."""
    raw = _native.build_reference_quarantine_json(
        task_suite,
        reason,
        list(rejected_keys),
        signing_key_hex,
    )
    return dict(json.loads(raw))


def verify_reference_quarantine(
    quarantine: dict[str, Any], *, public_key_hex: str | None = None
) -> None:
    """Verify digests, counts, and optional Ed25519 signature of a quarantine manifest."""
    _native.verify_reference_quarantine_json(json.dumps(quarantine), public_key_hex)


def filter_quarantined_tasks(
    tasks: Sequence[dict[str, Any]], quarantine: dict[str, Any]
) -> tuple[list[dict[str, Any]], int]:
    """Exclude tasks matching `quarantine.rejected_keys`, returning `(kept, dropped_count)`."""
    raw = _native.filter_quarantined_tasks_json(json.dumps(list(tasks)), json.dumps(quarantine))
    data = json.loads(raw)
    return list(data["tasks"]), int(data["dropped"])


def paired_z_score(wins: int, losses: int) -> float:
    """Compute paired discordant z-score `(wins - losses) / sqrt(wins + losses)`."""
    return float(_native.paired_z_score(wins, losses))


def exact_mcnemar_pvalue(wins: int, losses: int) -> float:
    """Compute exact two-sided McNemar p-value over discordant `(wins, losses)`."""
    return float(_native.exact_mcnemar_pvalue(wins, losses))


def stouffer_combined_z(zs: Sequence[float]) -> float:
    """Combine independent z-scores with Stouffer's unweighted formula."""
    return float(_native.stouffer_combined_z(list(zs)))


def paired_e_value(
    discordant_gain: int, discordant_loss: int, *, alpha: float = 0.01
) -> dict[str, Any]:
    """Compute exact one-sided mixture-betting martingale e-value."""
    raw = _native.paired_e_value_json(discordant_gain, discordant_loss, alpha)
    return dict(json.loads(raw))


def sequential_e_process(
    rounds: Sequence[tuple[int, int]], *, alpha: float = 0.01
) -> dict[str, Any]:
    """Accumulate sequential martingale e-values across ordered `(wins, losses)` rounds."""
    raw = _native.sequential_e_process_json(list(rounds), alpha)
    return dict(json.loads(raw))


def evaluate_promotion(
    base_eval_jsonl: str | Path,
    cand_eval_jsonl: str | Path,
    *,
    min_n: int = 30,
    z_threshold: float = 2.0,
    require_evalue: bool = False,
    evalue_alpha: float = 0.01,
    anchor_kl: float | None = None,
    kl_budget: float | None = 0.003362,
    total_variation: float | None = None,
    tv_cap: float | None = None,
    retention_battery: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate paired promotion gate (z-score, McNemar, e-value, KL/TV, retention)."""
    raw = _native.evaluate_promotion_jsonl_json(
        str(base_eval_jsonl),
        str(cand_eval_jsonl),
        min_n,
        z_threshold,
        require_evalue,
        evalue_alpha,
        anchor_kl,
        kl_budget,
        total_variation,
        tv_cap,
        json.dumps(retention_battery) if retention_battery is not None else None,
    )
    return dict(json.loads(raw))


def create_dsse_attestation(
    bundle: dict[str, Any],
    gate_report: dict[str, Any],
    signing_key_hex: str,
    *,
    eval_cone: dict[str, Any] | None = None,
    quarantine: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create an Ed25519-signed DSSE `in-toto` attestation envelope."""
    raw = _native.create_dsse_attestation_json(
        json.dumps(bundle),
        json.dumps(gate_report),
        signing_key_hex,
        json.dumps(eval_cone) if eval_cone is not None else None,
        json.dumps(quarantine) if quarantine is not None else None,
    )
    return dict(json.loads(raw))


def verify_dsse_attestation(envelope: dict[str, Any], public_key_hex: str) -> dict[str, Any]:
    """Verify a DSSE `in-toto` envelope and return the decoded Statement v1 payload."""
    raw = _native.verify_dsse_attestation_json(json.dumps(envelope), public_key_hex)
    return dict(json.loads(raw))


def import_preset(
    preset: str,
    path: str | Path,
    source_uri: str,
    *,
    license: str = "unknown",
    human_verified: bool = False,
    input_format: str = "auto",
) -> list[dict[str, Any]]:
    """Convert a public dataset JSONL, CSV, or Parquet preset into `TaskInput` dicts."""
    p = Path(path)
    fmt = input_format.strip().lower()
    if fmt == "auto":
        ext = p.suffix.lower()
        if ext == ".csv":
            fmt = "csv"
        elif ext in (".parquet", ".pq"):
            fmt = "parquet"
        else:
            fmt = "jsonl"
    if fmt == "csv":
        raw_text = p.read_text(encoding="utf-8")
        raw = _native.import_preset_csv(preset, raw_text, source_uri, license, human_verified)
    elif fmt == "parquet":
        raw = _native.import_preset_parquet(preset, str(p), source_uri, license, human_verified)
    elif fmt in ("jsonl", "ndjson"):
        raw_text = p.read_text(encoding="utf-8")
        raw = _native.import_preset_jsonl(preset, raw_text, source_uri, license, human_verified)
    else:
        raise ValueError(
            f"unsupported input_format '{input_format}', expected auto|jsonl|csv|parquet"
        )
    return list(json.loads(raw))


def read_tasks_parquet(path: str | Path) -> list[dict[str, Any]]:
    """Read `TaskInput` records directly from a Parquet file."""
    return list(json.loads(_native.read_tasks_parquet_json(str(path))))


def diff_bundles(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Compute a deterministic structural diff between two VTB v1 bundles."""
    return dict(json.loads(_native.diff_bundles_json(json.dumps(left), json.dumps(right))))


def diff_eval_cones(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Compute a deterministic field-level diff between two frozen `EvalCone` manifests."""
    return dict(json.loads(_native.diff_eval_cones_json(json.dumps(left), json.dumps(right))))


def render_report(
    *,
    fmt: str = "md",
    title: str | None = None,
    bundle: dict[str, Any] | None = None,
    gate: dict[str, Any] | None = None,
    grader_soundness: dict[str, Any] | None = None,
    decontam: dict[str, Any] | None = None,
    eval_cone: dict[str, Any] | None = None,
    quarantine: dict[str, Any] | None = None,
    retention: dict[str, Any] | None = None,
    retention_battery: dict[str, Any] | None = None,
    promotion: dict[str, Any] | None = None,
    vacuity: dict[str, Any] | None = None,
    multi_world: dict[str, Any] | None = None,
    grader_vacuity_probe: dict[str, Any] | None = None,
    attestation: dict[str, Any] | None = None,
    bundle_diff: dict[str, Any] | None = None,
    cone_diff: dict[str, Any] | None = None,
) -> str:
    """Render an ASCII Markdown or self-contained zero-JS HTML5 audit report."""
    payload: dict[str, Any] = {}
    if title is not None:
        payload["title"] = title
    for key, val in [
        ("bundle", bundle),
        ("gate", gate),
        ("grader_soundness", grader_soundness),
        ("decontam", decontam),
        ("eval_cone", eval_cone),
        ("quarantine", quarantine),
        ("retention", retention),
        ("retention_battery", retention_battery),
        ("promotion", promotion),
        ("vacuity", vacuity),
        ("multi_world", multi_world),
        ("grader_vacuity_probe", grader_vacuity_probe),
        ("attestation", attestation),
        ("bundle_diff", bundle_diff),
        ("cone_diff", cone_diff),
    ]:
        if val is not None:
            payload[key] = val
    return str(_native.render_audit_report_json(json.dumps(payload), fmt))
