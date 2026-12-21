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
    sql_worlds: int | None = None,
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
        sql_worlds,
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


def is_vacuous_sql_rows(rows: Sequence[Sequence[Any]]) -> bool:
    """Return whether a SQL result table is empty, all-NULL, or a lone 1x1 0/1."""
    return bool(_native.is_vacuous_sql_rows_json(json.dumps([list(r) for r in rows])))


def detect_vacuous_sql(
    tasks: Sequence[dict[str, Any]], *, use_sqlite: bool = True
) -> dict[str, Any]:
    """Detect vacuous SQL rows accepted by constant question-ignoring queries."""
    raw = _native.detect_vacuous_sql_json(json.dumps(list(tasks)), use_sqlite)
    return dict(json.loads(raw))


def filter_vacuous_sql(
    tasks: Sequence[dict[str, Any]], *, use_sqlite: bool = True
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Filter vacuous SQL rows and return `(clean_tasks, vacuity_report)`."""
    raw = _native.filter_vacuous_sql_json(json.dumps(list(tasks)), use_sqlite)
    data = json.loads(raw)
    return list(data["tasks"]), dict(data["report"])


def check_sql_worlds(cases: Sequence[dict[str, Any]], *, worlds: int = 8) -> dict[str, Any]:
    """Check SQL query equivalence across the original DB plus up to `worlds` random worlds."""
    raw = _native.check_sql_worlds_json(json.dumps(list(cases)), worlds)
    return dict(json.loads(raw))
