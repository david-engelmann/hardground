"""Open exporters for Durer, verl Parquet, TRL, and JSONL."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from hardground import _native


def export_bundle(
    bundle: dict[str, Any],
    fmt: str,
    out_dir: str | Path,
    *,
    worlds: int = 8,
    sealed_exam: bool = False,
    slice_owner: str | None = None,
    slice_index: int | None = None,
    slice_size: int | None = None,
    sealed_note: str | None = None,
) -> dict[str, Any]:
    """Export a verified VTB v1 bundle to `durer`, `verl`, `trl`, or `jsonl`."""
    raw = _native.export_bundle(
        json.dumps(bundle),
        fmt,
        str(out_dir),
        worlds,
        sealed_exam,
        slice_owner,
        slice_index,
        slice_size,
        sealed_note,
    )
    return dict(json.loads(raw))


def claim_test_slice(
    ledger_path: str | Path,
    task: str,
    slice_index: int,
    slice_size: int,
    owner: str,
) -> dict[str, Any]:
    """Claim a single-use test slice in `test_slices.json` matching Durer's schema."""
    raw = _native.claim_test_slice_json(str(ledger_path), task, slice_index, slice_size, owner)
    return dict(json.loads(raw))


def read_test_slice_ledger(ledger_path: str | Path) -> list[dict[str, Any]]:
    """Read and validate claims from a `test_slices.json` ledger (empty list if absent)."""
    raw = _native.read_test_slice_ledger_json(str(ledger_path))
    return list(json.loads(raw))
