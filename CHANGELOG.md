# Changelog

## 0.4.0

- Added deterministic SQL vacuity-row detection and filtering in `hardground-fuzz` (`vacuity`: `VACUOUS_SQL_QUERIES`, `is_vacuous_sql_rows`, `is_vacuous_sql_scalar`, `detect_vacuous_sql_tasks`, `filter_vacuous_sql_tasks`), added constant vacuity probes (`SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, `SELECT 1`) to `default_probes(GraderKind::Sql)`, and added `--drop-vacuous` to `hardground build` and `hardground audit-grader`.
- Added frozen evaluation cone pinning (`eval_cone`: `EVAL_CONE_SCHEMA`, `build_eval_cone`, `verify_eval_cone`, `pin_eval_cone`, `eval_cone_blake3`) and multi-world SQLite verification (`sql_worlds`: `DEFAULT_SQL_WORLDS = 8`, `check_sql_worlds_sqlite`, `check_sql_worlds_pure`, `audit-grader --worlds K --tasks <jsonl>`).
- Added single-use test-slice ledger management (`test_slices.json`, compatible with Durer's `claim_test_slice`) and sealed final-exam protection (`--sealed-exam`, `sealed_exam.json`, `SealedExamMetadata`) to `hardground export --format durer` while preserving bit-exact `manifest_sha256` parity.
- Added exact one-sided binomial sign-test paired retention evaluator (`retention`: `sign_test_p_loss`, `alpha_from_z_loss`, `evaluate_retention_pairs`, `evaluate_retention_jsonl`, CLI `hardground retention`) with question deduplication, avoiding the normal approximation's 3-of-27 false veto.
- Enabled `serde_json/float_roundtrip` in `hardground-core` so VTB v1 `manifest_sha256` verification round-trips floating-point fields bit-exactly (fixing a 1-ULP mismatch observed on values such as `0.47580645161290325`).
- Added Python/PyO3 parity bindings for all `v0.4.0` APIs (`is_vacuous_sql_rows`, `detect_vacuous_sql`, `filter_vacuous_sql`, `check_sql_worlds`, `build_eval_cone`, `verify_eval_cone`, `pin_eval_cone`, `claim_test_slice`, `read_test_slice_ledger`, `sign_test_p_loss`, `alpha_from_z_loss`, `evaluate_retention`, `evaluate_retention_pairs`), added `drop_vacuous` / `sql_worlds` / `sealed_exam` / slice parameters to `build_bundle`, `audit_grader_command`, and `export_bundle`, and wired `AuditOptions.sql_worlds` to `HARDGROUND_SQL_WORLDS`.

## 0.3.0

- Added external benchmark decontamination (`decontam`: `parse_benchmark_jsonl`, `decontaminate_tasks`, `decontaminate_bundle`, `verify_decontam_report`, CLI `decontaminate`) detecting normalized prompt, semantic AST, and n-gram Jaccard contamination against external evaluation sets.
- Added unified fail-closed pre-loop readiness gate (`gate`: `attach_grader_soundness_ref`, `evaluate_pre_loop_gate`, `verify_gate_report`, `hardground.gate` Python module, CLI `gate`) certifying bundle integrity/signature, `>= 25%` human floor, leakage ceiling, bound grader soundness, and external decontamination in a signed `PreLoopGateReport`.
- Upgraded `hardground-fuzz` with `AuditOptions` / `audit_grader_full`, user-supplied `extra_probes` (`--extra-probe`), and `benign_payloads` completeness verification (`--benign`, `benign_rejected`).
- Upgraded `AZR` synthesis with multi-table `customers`/`orders` SQL `INNER JOIN` + `GROUP BY` + `HAVING` tasks and stateful Python loop templates verified under `python3`/`sqlite3` kernel checks.
- Upgraded `STP` ingestion with stratified `[0.2..0.4)` / `[0.4..0.6]` / `(0.6..0.8]` `FrontierBandSummary` (`max_per_band` / `--max-per-band`) and heterogeneous `parse_runner_rollouts_jsonl` normalization for `TRL`, `verl`, `OpenRLHF`, `Inspect`, and `Durer`.

## 0.2.0

- Added semantic/structural AST normalization in `leakage`: SQL `WHERE AND`-predicate reordering and `INNER JOIN` / `<>` normalization, canonical key-sorted JSON shape fingerprints, and Python augmented-assignment (`+=`) / docstring normalization.
- Added streaming external `tasks.jsonl` sidecar bundles (`write_vtb_bundle_sidecar`, `load_vtb_bundle_resolved`, `verify_vtb_bundle_path`, CLI `--sidecar`) bound by SHA-256, BLAKE3, and Ed25519 manifest signatures.
- Added Unix `RLIMIT_CPU` / `RLIMIT_FSIZE` / `RLIMIT_NOFILE` / `RLIMIT_AS` subprocess containment (`ResourceLimits`) and deterministic seeded mutation-guided fuzzing (`MutationConfig`, CLI `--mutate`) to `hardground-fuzz`.
- Added real `python3` / `sqlite3` kernel verification mode (`kernel_verify`, CLI `--kernel-verify`) to `AZR` triplet synthesis.
- Added Python framework adapters (`to_trl_records`, `to_verl_records`, `to_openrlhf_records`, `to_inspect_samples`, `to_hf_dataset`).
- Added `macos-latest` (`aarch64-apple-darwin`) `cp311-abi3` wheel publishing to the PyPI OIDC release workflow.

## 0.1.0

- Initial release of `hardground` (`hardground-core`, `hardground-fuzz`, `hardground-cli`, `hardground-py`).
- Added VTB v1 deterministic splitting, exact + MinHash + AST cross-split leakage checks, `>= 25%` human golden floor enforcement, SHA-256 + BLAKE3 + Merkle digests, and Ed25519 signing/verification.
- Added `audit-grader` adversarial anti-hack grader fuzzer for `sql`, `python-pytest`, `lean4`, `json-regex`, and `shell`.
- Added execution-grounded `AZR` triplet synthesis and `STP` `0.2 - 0.8` frontier failure ingestion.
- Added open exporters for `durer`, `verl` Parquet, `trl` / Hugging Face Datasets, and `jsonl`.
