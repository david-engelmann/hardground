# Changelog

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
