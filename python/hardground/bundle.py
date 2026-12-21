"""VTB v1 bundle construction, verification, signing, and leakage checks."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from hardground import _native


def keygen() -> dict[str, str]:
    """Generate a fresh Ed25519 keypair (`secret_key_hex`, `public_key_hex`, `key_id`)."""
    return dict(json.loads(_native.keygen_json()))


def build_bundle(
    bundle_id: str,
    task_suite: str,
    train_pool: Sequence[dict[str, Any]],
    test_pool: Sequence[dict[str, Any]],
    *,
    config: dict[str, Any] | None = None,
    signing_key_hex: str | None = None,
    drop_vacuous: bool = False,
    quarantine: dict[str, Any] | None = None,
    quarantine_public_key_hex: str | None = None,
) -> dict[str, Any]:
    """Build and optionally Ed25519-sign a deterministic, leak-free VTB v1 bundle."""
    cfg_json = json.dumps(config) if config is not None else None
    q_json = json.dumps(quarantine) if quarantine is not None else None
    raw = _native.build_bundle_json(
        bundle_id,
        task_suite,
        json.dumps(list(train_pool)),
        json.dumps(list(test_pool)),
        cfg_json,
        signing_key_hex,
        drop_vacuous,
        q_json,
        quarantine_public_key_hex,
    )
    return dict(json.loads(raw))


def verify_bundle(bundle: dict[str, Any], *, public_key_hex: str | None = None) -> None:
    """Verify VTB v1 digests, Merkle root, >= 25% human floor, leakage, and signature."""
    _native.verify_bundle_json(json.dumps(bundle), public_key_hex)


def leak_check_bundle(
    bundle: dict[str, Any], *, max_jaccard: float | None = None
) -> dict[str, Any]:
    """Run exact, AST, and n-gram / MinHash cross-split leakage checks on `bundle`."""
    return dict(json.loads(_native.leak_check_bundle_json(json.dumps(bundle), max_jaccard)))


def save_bundle(bundle: dict[str, Any], path: str | Path) -> Path:
    """Write a VTB v1 bundle to `path` as canonical formatted JSON."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out


def save_bundle_sidecar(
    bundle: dict[str, Any],
    manifest_path: str | Path,
    *,
    sidecar_filename: str = "tasks.jsonl",
    signing_key_hex: str | None = None,
) -> dict[str, Any]:
    """Stream tasks to an external JSONL sidecar and write a compact signed manifest."""
    raw = _native.write_bundle_sidecar(
        json.dumps(bundle),
        str(manifest_path),
        sidecar_filename,
        signing_key_hex,
    )
    return dict(json.loads(raw))


def load_bundle(path: str | Path, *, public_key_hex: str | None = None) -> dict[str, Any]:
    """Load and verify a VTB v1 bundle (inline or sidecar) from `path`."""
    raw = _native.verify_bundle_path(str(path), public_key_hex)
    return dict(json.loads(raw))


def load_bundle_sidecar(
    manifest_path: str | Path, *, public_key_hex: str | None = None
) -> dict[str, Any]:
    """Load, verify, and hydrate a sidecar VTB v1 bundle from `manifest_path`."""
    return load_bundle(manifest_path, public_key_hex=public_key_hex)
