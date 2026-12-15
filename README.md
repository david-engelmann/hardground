# hardground

[![CI](https://github.com/david-engelmann/hardground/actions/workflows/ci.yml/badge.svg)](https://github.com/david-engelmann/hardground/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Standalone, vendor-neutral **pre-loop verifiable task bundle, leak-free split manifest, adversarial anti-hack grader fuzzer, and frontier curriculum factory** for RLVR, post-training, and agentic evaluation.

`hardground` is designed to work directly with `TRL`, `verl`, `OpenRLHF`, `Inspect`, and `Durer` with zero vendor lock-in.

## Architecture

```text
  Human Golden (>=25% floor) + AZR Triplets + STP Hard Failures (0.2-0.8)
                                   |
                                   v
         [ hardground-core: Split + Exact/MinHash/AST Leak Check ]
                                   |
            +----------------------+----------------------+
            |                                             |
            v                                             v
   VTB v1 Signed Bundle                         [ hardground-fuzz ]
   (SHA-256 + BLAKE3 + Merkle                   (SQL / Python / Lean 4 /
    + Ed25519 Signature)                         JSON-Regex / Shell probes)
            |                                             |
            v                                             v
   Open Exporters:                              Signed Grader Soundness
   Durer | verl Parquet | TRL | JSONL           Report (Pre-GPU Gate)
```

## Core Capabilities

1. **Verifiable Task Bundles (VTB v1)**:
   - Deterministic `train` / `dev` / `anchor` / `test` splitting (`splitmix64`).
   - Cross-split leakage detection across three layers: exact canonical ID/content/normalized-text collisions, character n-gram Jaccard + MinHash LSH near-duplicates, and semantic/structural AST fingerprints (SQL `WHERE AND`-clause & `INNER JOIN` normalization, sorted-key JSON shapes, Python docstring/augmented-assign normalization, alpha-renamed identifiers).
   - Dual SHA-256 and BLAKE3 content digests plus a domain-separated BLAKE3 Merkle root, supporting both inline manifests and streaming external `tasks.jsonl` sidecars (`--sidecar`).
   - Provenance guardrail enforcing a `>= 25%` immutable human golden floor (anti-MAD / anti-model-collapse).
   - Ed25519 bundle signing and offline verification.
2. **Adversarial Anti-Hack Grader Fuzzer (`hardground audit-grader`)**:
   - Fuzzes `sql`, `python-pytest`, `lean4`, `json-regex`, and `shell` graders against built-in and mutation-generated (`--mutate`) reward-hacking payloads inside `RLIMIT`-bounded isolated subprocesses.
   - Fails closed and emits a signed `GraderSoundnessReport` JSON before a single GPU hour is spent.
3. **Frontier Curriculum Synthesis (`AZR` + `STP`)**:
   - `AZR`: execution-grounded `(program_or_schema, input, output)` triplet synthesis across `Deduction`, `Abduction`, and `Induction` regimes (`python`, `sql`, `json`), with optional `--kernel-verify` against real `python3`/`sqlite3`.
   - `STP`: ingests rollout failure logs from `TRL`, `verl`, `OpenRLHF`, `Inspect`, or `Durer`, selecting candidates inside the `0.2 - 0.8` solve-rate frontier while enforcing the `>= 25%` human golden floor.
4. **Open Exporters**:
   - `durer`: emits `split_manifest.json` (schema- and SHA-256-compatible with Durer's `SplitManifest`) plus `train_pool.jsonl` and `test_pool.jsonl`.
   - `verl`: emits `train.parquet`, `val.parquet`, `anchor.parquet`, and `test.parquet` via pure-Rust `parquet` + `arrow`.
   - `trl`: emits `{train,dev,anchor,test}.jsonl` plus `dataset_infos.json` for Hugging Face `datasets` / `TRL`.
   - `jsonl`: emits split-partitioned JSONL files plus canonical `manifest.vtb.json`.

## Quickstart

### Rust CLI

```bash
# Build and run the CLI
cargo run -p hardground-cli -- --help

# Generate an Ed25519 signing keypair
cargo run -p hardground-cli -- keygen --out-secret sk.hex --out-public pk.hex

# Build, sign, and verify a leak-free VTB v1 bundle
cargo run -p hardground-cli -- build \
  --train train.jsonl --test test.jsonl \
  --bundle-id demo-v1 --task-suite python_eval \
  --seed 7 --dev-size 100 --anchor-size 32 \
  --signing-key sk.hex --out manifest.vtb.json

cargo run -p hardground-cli -- verify --bundle manifest.vtb.json --public-key pk.hex

# Fuzz a programmatic grader before training
cargo run -p hardground-cli -- audit-grader \
  --kind python-pytest --cmd python3 --arg grader.py --script grader.py \
  --signing-key sk.hex --out grader_soundness.json

# Export to verl Parquet, TRL, Durer, or JSONL
cargo run -p hardground-cli -- export --bundle manifest.vtb.json --format verl --out-dir ./out_verl
```

### Python (`hardground`)

```python
import hardground

keys = hardground.keygen()
bundle = hardground.build_bundle(
    "demo-v1",
    "python_eval",
    train_pool,
    test_pool,
    config={"seed": 7, "dev_size": 100, "anchor_size": 32},
    signing_key_hex=keys["secret_key_hex"],
)
hardground.verify_bundle(bundle, public_key_hex=keys["public_key_hex"])
hardground.export_bundle(bundle, "verl", "./out_verl")
```

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build, test, `cargo-deny`, `ruff`, and zero-skip verification commands.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and grader-fuzzing safety boundaries.

## License

Apache-2.0. See [LICENSE](LICENSE).
