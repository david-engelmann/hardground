"""AZR triplet synthesis and STP frontier failure ingestion helpers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from hardground import _native


def synthesize_azr(
    domain: str,
    count: int,
    *,
    seed: int = 0,
    holdout_bundle: dict[str, Any] | None = None,
    kernel_verify: bool = False,
) -> list[dict[str, Any]]:
    """Synthesize execution-grounded AZR triplets across Deduction, Abduction, and Induction."""
    holdout_raw = json.dumps(holdout_bundle) if holdout_bundle is not None else None
    raw = _native.synth_azr_json(domain, count, seed, holdout_raw, kernel_verify)
    return list(json.loads(raw))


def parse_runner_rollouts_jsonl(jsonl: str) -> list[dict[str, Any]]:
    """Parse canonical or TRL/verl/OpenRLHF/Inspect/Durer rollout JSONL logs."""
    raw = _native.parse_runner_rollouts_jsonl(jsonl)
    return list(json.loads(raw))


def ingest_stp(
    rollouts: Sequence[dict[str, Any]],
    human_golden: Sequence[dict[str, Any]],
    *,
    config: dict[str, Any] | None = None,
    holdout_bundle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Ingest rollout logs targeting `[0.2, 0.8]` solve rate while upholding >= 25% human floor."""
    cfg_raw = json.dumps(config) if config is not None else None
    holdout_raw = json.dumps(holdout_bundle) if holdout_bundle is not None else None
    raw = _native.ingest_stp_json(
        json.dumps(list(rollouts)),
        json.dumps(list(human_golden)),
        cfg_raw,
        holdout_raw,
    )
    return dict(json.loads(raw))
