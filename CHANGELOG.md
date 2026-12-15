# Changelog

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
