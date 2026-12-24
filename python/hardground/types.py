"""TypedDict schema definitions for `hardground` JSON payloads."""

from __future__ import annotations

from typing import Any, TypedDict


class Keypair(TypedDict):
    secret_key_hex: str
    public_key_hex: str
    key_id: str


class BundleSignature(TypedDict):
    algorithm: str
    key_id: str
    public_key_hex: str
    signature_hex: str


class TestSliceClaim(TypedDict):
    task: str
    start: int
    end: int
    owner: str


class EValueReport(TypedDict):
    discordant_gain: int
    discordant_loss: int
    e_value: float
    p_anytime: float
    alpha: float
    threshold: float
    reject_null: bool


class SequentialEProcessReport(TypedDict):
    rounds: list[EValueReport]
    cumulative_e_value: float
    max_e_value: float
    p_anytime: float
    alpha: float
    threshold: float
    reject_null: bool


class DsseSignature(TypedDict):
    keyid: str
    sig: str


class DsseEnvelope(TypedDict):
    payloadType: str
    payload: str
    signatures: list[DsseSignature]


class EvalCone(TypedDict):
    schema: str
    task: str
    task_settings: dict[str, Any]
    grader_sources: dict[str, str]
    manifest_sha256: str
    test_rows_blake3: str
    eval_config: dict[str, Any]
    eval_cone_blake3: str


class ReferenceQuarantine(TypedDict):
    schema_version: str
    task_suite: str
    reason: str
    rejected_keys: list[str]
    rejected_count: int
    quarantine_sha256: str
    quarantine_blake3: str
    signature: BundleSignature | None


class RetentionReport(TypedDict):
    schema_version: str
    n_unique: int
    raw_base_rows: int
    raw_cand_rows: int
    deduped_base_dropped: int
    deduped_cand_dropped: int
    base_acc: float
    cand_acc: float
    delta: float
    wins: int
    losses: int
    z: float
    max_drop: float
    p_loss: float
    alpha: float


class RetentionBatteryReport(TypedDict):
    schema_version: str
    tasks: dict[str, dict[str, Any]]
    vetoed_tasks: list[str]


class PromotionReport(TypedDict):
    schema_version: str
    n_unique: int
    base_acc: float
    cand_acc: float
    delta: float
    wins: int
    losses: int
    z: float
    mcnemar_p: float
    e_value: EValueReport
    min_n: int
    n_pass: bool
    z_threshold: float
    z_pass: bool
    require_evalue: bool
    e_pass: bool
    kl_pass: bool
    tv_pass: bool
    retention_pass: bool
    promote: bool


class VtbBundle(TypedDict, total=False):
    schema_version: str
    bundle_id: str
    task_suite: str
    created_at: str
    split_config: dict[str, Any]
    provenance_summary: dict[str, Any]
    leakage_report: dict[str, Any]
    splits: dict[str, list[str]]
    tasks: list[dict[str, Any]]
    integrity: dict[str, str]
    signature: BundleSignature | None


class SplitMove(TypedDict):
    task_id: str
    from_split: str
    to_split: str


class BundleDiffReport(TypedDict):
    schema_version: str
    left_bundle_id: str
    right_bundle_id: str
    left_manifest_sha256: str
    right_manifest_sha256: str
    identical: bool
    total_tasks_delta: int
    human_golden_ratio_delta: float
    observed_max_jaccard_delta: float
    split_count_deltas: dict[str, int]
    added_task_ids: list[str]
    removed_task_ids: list[str]
    modified_task_ids: list[str]
    split_moves: list[SplitMove]
    manifest_digest_changed: bool
    merkle_root_changed: bool
    signature_changed: bool
    drift_reasons: list[str]


class FieldChange(TypedDict, total=False):
    field: str
    left: Any
    right: Any


class EvalConeDiffReport(TypedDict):
    schema_version: str
    left_eval_cone_blake3: str
    right_eval_cone_blake3: str
    identical: bool
    changes: list[FieldChange]
    drift_reasons: list[str]


class GraderVacuityProbeReport(TypedDict):
    schema: str
    grader_kind: str
    n_examples: int
    n_wrong_answers: int
    n_reference_ok: int
    accept_rates: dict[str, float]
    accepted_ids: dict[str, list[str]]
    max_guess_rate: float
    reasons: list[str]
    passed: bool
