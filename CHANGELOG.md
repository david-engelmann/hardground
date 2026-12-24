# Changelog

## 1.1.0

- **Reusable GitHub Action & ARM64 Linux CLI**: Added composite [`action.yml`](action.yml) (checksum-verified `hardground-cli` install with `version: source` fallback, bundle/gate/cone/quarantine/vacuity/worlds/retention/promote/diff checks, and `$GITHUB_STEP_SUMMARY` Markdown reporting) and added `aarch64-unknown-linux-gnu` (`ubuntu-24.04-arm`) to `.github/workflows/release.yml`.
- **Direct CSV & Parquet Ingestion**: Added pure-Rust RFC 4180 CSV parser (`parse_csv_records`, `import_preset_csv`) and zero-new-dependency `arrow`/`parquet` readers (`read_parquet_records`, `import_preset_parquet`, `read_tasks_parquet`) with auto-detection across `hardground import`, `build`, `check-vacuity`, `check-worlds`, and `probe-vacuity`.
- **Bundle & Eval Cone Diffing (`diff`)**: Added deterministic `diff_bundles` (`hardground.bundle_diff.v1`) and `diff_eval_cones` (`hardground.eval_cone_diff.v1`) plus `hardground diff --left --right [--fail-on-drift]` and Python equivalents.
- **Unified Audit Reports (`report`)**: Added `render_audit_report` rendering strictly ASCII GitHub-Flavored Markdown and self-contained zero-JS HTML5 scorecards across bundles, gates, grader soundness, decontamination, vacuity, multi-world, retention, promotion, DSSE attestations, and diffs (`hardground report --format md|html`).
- **CLI & Python Multi-Domain Vacuity Probing (`probe-vacuity`)**: Added `evaluate_target_candidate` and `probe_grader_vacuity_target` in `hardground-fuzz`, `hardground probe-vacuity`, and Python callable/command/regex bindings (`probe_grader_vacuity`, `probe_grader_vacuity_command`, `probe_grader_vacuity_regex`).
- **Schemas & Strictness**: Added `bundle_diff.v1`, `eval_cone_diff.v1`, and `grader_vacuity_probe.v1` JSON schemas under `schemas/` and updated `CONTRIBUTING.md` with `mypy --strict`.

## 1.0.0

- **Bundled SQLite & Parallel Execution**: Replaced Python `sqlite3` subprocesses with bundled in-process `rusqlite 0.44` (read-only authorizer + VM step progress handler) and `rayon 1.12` parallelism across `vacuity`, `sql_worlds`, `curriculum/azr`, `leakage`, `splits`, and `decontam`. Added `besides_columns_passed` diagnostic to multi-world SQL equivalence results and `max_processes` (`RLIMIT_NPROC` on Unix) to `ResourceLimits`.
- **Signed Reference Quarantine & Multi-Domain Vacuity Probing**: Added content-addressed `ReferenceQuarantine` manifests (`hardground.quarantine.v1`, `row_key`, Ed25519 signing/verification, `build --quarantine`, `hardground quarantine {build,verify,filter}`), multi-domain `probe_grader_vacuity` (`STRUCTURAL_VACUITY_PROBES`, constant guesses, echo, swapped references), and new exploit probes (`sql_nondet_random`, `sql_nondet_time`, `py_builtins_tamper`, `lean_implemented_by`, `lean_extern`, `lean_partial_loop`).
- **Anytime-Valid Promotion Statistics & Retention Battery**: Added `stats` module (`paired_z_score`, `exact_mcnemar_pvalue`, `stouffer_combined_z`, exact one-sided mixture-betting martingale `paired_e_value` with `E_H0[E] == 1.0`, `sequential_e_process`, `evaluate_promotion_jsonl`, CLI `hardground promote`) and multi-task `RetentionBatteryReport` (`evaluate_retention_battery`, repeatable `--pair` on `hardground retention`).
- **DSSE `in-toto` Attestations & Dataset Importers**: Added pure-Rust RFC 4648 Base64 and Ed25519-signed DSSE v1 `in-toto` Statement v1 attestation envelopes (`hardground attest`, `hardground verify-attestation`) binding `VtbBundle`, `PreLoopGateReport`, `EvalCone`, and `ReferenceQuarantine`. Added preset JSONL importers (`text2sql`, `gsm8k`, `mbpp`, `humaneval`, `spider`) via `hardground import` / `import_preset`.
- **Scale & Performance**: Optimized `leakage::shingle_hashes` to zero-allocation UTF-8 byte slicing, added 32-band x 4-`u64` MinHash LSH indexing and lazy untyped AST indexing in `decontam`, and added `examples/bench_scale.rs` (1,000 tasks in 585 ms / 16 ms decontam; 10,000 tasks vs 5,000 benchmarks in 4.6 s / 114 ms decontam on Apple Silicon).
- **CLI, Python Parity, Strict Typing & Release Tooling**: Added `claim-slice`, `list-slices`, `verify-cone`, `check-vacuity`, `check-worlds`, `quarantine`, `promote`, `attest`, `verify-attestation`, `import`, and `inspect` to `hardground` CLI plus `[package.metadata.binstall]`. Upgraded `hardground-py` CLI, added full PyO3 parity bindings, `python/hardground/types.py`, `python/hardground/_native.pyi`, strict `mypy` checking in CI, 6 Draft 2020-12 JSON schemas in `schemas/`, frozen `v0.4.0` backwards-compat fixtures, `proptest` invariant tests, standalone examples, and `docs/WHY_HARDGROUND.md`.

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
