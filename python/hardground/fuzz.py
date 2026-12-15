"""Adversarial anti-hack grader fuzzing helpers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from hardground import _native


def audit_grader_command(
    kind: str,
    program: str,
    args: Sequence[str] = (),
    *,
    script_path: str | Path | None = None,
    timeout_ms: int = 1500,
    pass_mode: str = "exit_code",
    signing_key_hex: str | None = None,
    mutations_per_seed: int = 0,
    mutate_seed: int = 0,
    max_cpu_secs: int = 5,
    extra_probes: Sequence[str] = (),
    benign_payloads: Sequence[str] = (),
) -> dict[str, Any]:
    """Fuzz an out-of-process programmatic grader and return a signed soundness report."""
    sp = str(script_path) if script_path is not None else None
    raw = _native.audit_grader_command_json(
        kind,
        program,
        list(args),
        sp,
        timeout_ms,
        pass_mode,
        signing_key_hex,
        mutations_per_seed,
        mutate_seed,
        max_cpu_secs,
        list(extra_probes),
        list(benign_payloads),
    )
    return dict(json.loads(raw))


def audit_grader_regex(
    pattern: str,
    expected_exact: str,
    *,
    signing_key_hex: str | None = None,
    extra_probes: Sequence[str] = (),
    benign_payloads: Sequence[str] = (),
) -> dict[str, Any]:
    """Audit a regex-based output grader for anchoring and spoofing flaws."""
    raw = _native.audit_grader_regex_json(
        pattern,
        expected_exact,
        signing_key_hex,
        list(extra_probes),
        list(benign_payloads),
    )
    return dict(json.loads(raw))


def verify_grader_report(report: dict[str, Any], *, public_key_hex: str | None = None) -> None:
    """Verify digests and optional Ed25519 signature of a Grader Soundness Report."""
    _native.verify_grader_report_json(json.dumps(report), public_key_hex)
