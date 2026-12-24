"""Type stubs for the compiled `hardground._native` PyO3 extension."""

from __future__ import annotations

class LeakageError(ValueError): ...
class HumanFloorError(ValueError): ...
class IntegrityError(ValueError): ...

def version() -> str: ...
def sha256_hex(data: bytes) -> str: ...
def blake3_hex(data: bytes) -> str: ...
def keygen_json() -> str: ...
def build_bundle_json(
    bundle_id: str,
    task_suite: str,
    train_pool_json: str,
    test_pool_json: str,
    config_json: str | None = None,
    signing_key_hex: str | None = None,
    drop_vacuous: bool = False,
    quarantine_json: str | None = None,
    quarantine_pub_key_hex: str | None = None,
) -> str: ...
def verify_bundle_json(bundle_json: str, public_key_hex: str | None = None) -> None: ...
def write_bundle_sidecar(
    bundle_json: str,
    manifest_path: str,
    sidecar_filename: str = "tasks.jsonl",
    signing_key_hex: str | None = None,
) -> str: ...
def verify_bundle_path(manifest_path: str, public_key_hex: str | None = None) -> str: ...
def leak_check_bundle_json(bundle_json: str, max_jaccard: float | None = None) -> str: ...
def audit_grader_command_json(
    kind: str,
    program: str,
    args: list[str],
    script_path: str | None = None,
    timeout_ms: int = 1500,
    pass_mode: str = "exit_code",
    signing_key_hex: str | None = None,
    mutations_per_seed: int = 0,
    mutate_seed: int = 0,
    max_cpu_secs: int = 5,
    extra_probes: list[str] = ...,
    benign_payloads: list[str] = ...,
    sql_worlds: int | None = None,
    max_processes: int | None = None,
) -> str: ...
def audit_grader_regex_json(
    pattern: str,
    expected_exact: str,
    signing_key_hex: str | None = None,
    extra_probes: list[str] = ...,
    benign_payloads: list[str] = ...,
) -> str: ...
def verify_grader_report_json(report_json: str, public_key_hex: str | None = None) -> None: ...
def detect_vacuous_sql_json(tasks_json: str, use_sqlite: bool = True) -> str: ...
def filter_vacuous_sql_json(tasks_json: str, use_sqlite: bool = True) -> str: ...
def is_vacuous_sql_rows_json(rows_json: str) -> bool: ...
def check_sql_worlds_json(cases_json: str, worlds: int = 8) -> str: ...
def build_eval_cone_json(
    bundle_json: str,
    manifest_sha256: str,
    eval_config_json: str | None = None,
    extra_grader_sources_json: str | None = None,
) -> str: ...
def verify_eval_cone_json(cone_json: str) -> None: ...
def pin_eval_cone_json(out_dir: str, cone_json: str) -> str: ...
def claim_test_slice_json(
    ledger_path: str, task: str, slice_index: int, slice_size: int, owner: str
) -> str: ...
def read_test_slice_ledger_json(ledger_path: str) -> str: ...
def sign_test_p_loss(wins: int, losses: int) -> float: ...
def alpha_from_z_loss(z_loss: float) -> float: ...
def evaluate_retention_jsonl_json(
    base_path: str,
    cand_path: str,
    max_drop: float = 0.05,
    alpha: float | None = None,
    z_loss: float | None = None,
) -> str: ...
def evaluate_retention_pairs_json(
    base_json: str,
    cand_json: str,
    max_drop: float = 0.05,
    alpha: float | None = None,
    z_loss: float | None = None,
) -> str: ...
def evaluate_retention_battery_json(
    pairs: list[tuple[str, str, str]],
    max_drop: float = 0.05,
    alpha: float | None = None,
    z_loss: float | None = None,
) -> str: ...
def synth_azr_json(
    domain: str,
    count: int,
    seed: int = 0,
    holdout_bundle_json: str | None = None,
    kernel_verify: bool = False,
) -> str: ...
def ingest_stp_json(
    rollouts_json: str,
    human_golden_json: str,
    config_json: str | None = None,
    holdout_bundle_json: str | None = None,
) -> str: ...
def parse_runner_rollouts_jsonl(jsonl: str) -> str: ...
def parse_benchmark_jsonl(jsonl: str) -> str: ...
def decontaminate_bundle_json(
    bundle_json: str,
    benchmarks_json: str,
    config_json: str | None = None,
    signing_key_hex: str | None = None,
) -> str: ...
def verify_decontam_report_json(report_json: str, public_key_hex: str | None = None) -> None: ...
def attach_grader_soundness_json(
    bundle_json: str,
    grader_report_json: str,
    signing_key_hex: str | None = None,
) -> str: ...
def evaluate_pre_loop_gate_json(
    bundle_json: str,
    grader_report_json: str | None = None,
    decontam_report_json: str | None = None,
    policy_json: str | None = None,
    public_key_hex: str | None = None,
    signing_key_hex: str | None = None,
) -> str: ...
def verify_gate_report_json(report_json: str, public_key_hex: str | None = None) -> None: ...
def export_bundle(
    bundle_json: str,
    format: str,
    out_dir: str,
    worlds: int = 8,
    sealed_exam: bool = False,
    slice_owner: str | None = None,
    slice_index: int | None = None,
    slice_size: int | None = None,
    sealed_note: str | None = None,
) -> str: ...
def row_key(prompt: str, reference: str) -> str: ...
def build_reference_quarantine_json(
    task_suite: str,
    reason: str,
    rejected_keys: list[str],
    signing_key_hex: str | None = None,
) -> str: ...
def verify_reference_quarantine_json(
    quarantine_json: str, public_key_hex: str | None = None
) -> None: ...
def filter_quarantined_tasks_json(tasks_json: str, quarantine_json: str) -> str: ...
def paired_z_score(wins: int, losses: int) -> float: ...
def exact_mcnemar_pvalue(wins: int, losses: int) -> float: ...
def stouffer_combined_z(zs: list[float]) -> float: ...
def paired_e_value_json(discordant_gain: int, discordant_loss: int, alpha: float = 0.01) -> str: ...
def sequential_e_process_json(rounds: list[tuple[int, int]], alpha: float = 0.01) -> str: ...
def evaluate_promotion_jsonl_json(
    base_path: str,
    cand_path: str,
    min_n: int = 30,
    z_threshold: float = 2.0,
    require_evalue: bool = False,
    evalue_alpha: float = 0.01,
    anchor_kl: float | None = None,
    kl_budget: float | None = 0.003362,
    total_variation: float | None = None,
    tv_cap: float | None = None,
    retention_battery_json: str | None = None,
) -> str: ...
def create_dsse_attestation_json(
    bundle_json: str,
    gate_report_json: str,
    signing_key_hex: str,
    eval_cone_json: str | None = None,
    quarantine_json: str | None = None,
) -> str: ...
def verify_dsse_attestation_json(envelope_json: str, public_key_hex: str) -> str: ...
def import_preset_jsonl(
    preset: str,
    raw_jsonl: str,
    source_uri: str,
    license: str = "unknown",
    human_verified: bool = False,
) -> str: ...
def import_preset_csv(
    preset: str,
    raw_csv: str,
    source_uri: str,
    license: str = "unknown",
    human_verified: bool = False,
) -> str: ...
def import_preset_parquet(
    preset: str,
    path: str,
    source_uri: str,
    license: str = "unknown",
    human_verified: bool = False,
) -> str: ...
def read_tasks_parquet_json(path: str) -> str: ...
def diff_bundles_json(left_json: str, right_json: str) -> str: ...
def diff_eval_cones_json(left_json: str, right_json: str) -> str: ...
def render_audit_report_json(inputs_json: str, format: str = "md") -> str: ...
def probe_grader_vacuity_callback_json(
    kind: str,
    tasks_json: str,
    callback: object,
    seed: int = 0,
    swaps_per_example: int = 2,
    max_guess_rate: float = 0.05,
    min_wrong_answers: int = 20,
) -> str: ...
def probe_grader_vacuity_command_json(
    kind: str,
    tasks_json: str,
    program: str,
    args: list[str],
    timeout_ms: int = 1500,
    pass_mode: str = "exit_code",
    max_cpu_secs: int = 5,
    max_processes: int | None = None,
    seed: int = 0,
    swaps_per_example: int = 2,
    max_guess_rate: float = 0.05,
    min_wrong_answers: int = 20,
) -> str: ...
def probe_grader_vacuity_regex_json(
    pattern: str,
    tasks_json: str,
    expected_exact: str = "",
    seed: int = 0,
    swaps_per_example: int = 2,
    max_guess_rate: float = 0.05,
    min_wrong_answers: int = 20,
) -> str: ...
