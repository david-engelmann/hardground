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
) -> dict[str, Any]:
    """Export a verified VTB v1 bundle to `durer`, `verl`, `trl`, or `jsonl`."""
    raw = _native.export_bundle(json.dumps(bundle), fmt, str(out_dir))
    return dict(json.loads(raw))
