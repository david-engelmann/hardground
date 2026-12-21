# hardground

[![CI](https://github.com/david-engelmann/hardground/actions/workflows/ci.yml/badge.svg)](https://github.com/david-engelmann/hardground/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/hardground.svg)](https://pypi.org/project/hardground/)
[![crates.io](https://img.shields.io/crates/v/hardground-core.svg)](https://crates.io/crates/hardground-core)
[![docs.rs](https://img.shields.io/docsrs/hardground-core.svg)](https://docs.rs/hardground-core)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Standalone, vendor-neutral **pre-loop verifiable task bundle, leak-free split manifest, adversarial anti-hack grader fuzzer, and frontier curriculum factory** for RLVR, post-training, and agentic evaluation.

`hardground` is designed to work directly with `TRL`, `verl`, `OpenRLHF`, `Inspect`, and `Durer` with zero vendor lock-in.

## Architecture

```text
  Human Golden (>=25% floor) + AZR Triplets + STP Hard Failures (0.2-0.8)
                                   |
                                   v
         [ hardground-core: Vacuity Filter + Split + Leak Check ]
                                   |
            +----------------------+----------------------+
            |                                             |
            v                                             v
   VTB v1 Signed Bundle       Pre-Loop Gate       [ hardground-fuzz ]
   (SHA-256 + BLAKE3 +   ---> (Bundle + Grader +  <--- (SQL/Vacuity/8-World /
    Merkle + Ed25519 +         Decontam + Floor +       Python / Lean 4 /
    eval_cone_blake3)          Exact Sign-Test)         JSON-Regex / Benign)
            |                                             |
            v                                             v
   Open Exporters & Retention:                 Signed Grader, Decontam,
   Durer (test_slices.json, --sealed-exam)     & Gate Attestation Reports
   verl Parquet | TRL | JSONL
```

## Installation

### Python

```bash
pip install hardground
```

Prebuilt `cp311-abi3` wheels are published for Linux (`x86_64`, `aarch64`) and macOS (`arm64`) with zero runtime dependencies.

### Rust CLI

```bash
cargo install hardground-cli
```

Prebuilt release binaries with SHA-256 checksums for Linux (`x86_64-unknown-linux-gnu`) and macOS (`aarch64-apple-darwin`) are attached to each [GitHub Release](https://github.com/david-engelmann/hardground/releases).

## Core Capabilities

1. **Verifiable Task Bundles (VTB v1)**:
   - Deterministic `train` / `dev` / `anchor` / `test` splitting (`splitmix64`).
   - Cross-split leakage detection across three layers: exact canonical ID/content/normalized-text collisions, character n-gram Jaccard + MinHash LSH near-duplicates, and semantic/structural AST fingerprints (SQL `WHERE AND`-clause & `INNER JOIN` normalization, sorted-key JSON shapes, Python docstring/augmented-assign normalization, alpha-renamed identifiers).
   - Dual SHA-256 and BLAKE3 content digests plus a domain-separated BLAKE3 Merkle root, supporting both inline manifests and streaming external `tasks.jsonl` sidecars (`--sidecar`).
   - Provenance guardrail enforcing a `>= 25%` immutable human golden floor (anti-MAD / anti-model-collapse).
   - Ed25519 bundle signing and offline verification.
2. **Adversarial Anti-Hack Grader Fuzzer (`hardground audit-grader`)**:
   - Fuzzes `sql` (including constant vacuity probes `SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, `SELECT 1`), `python-pytest`, `lean4`, `json-regex`, and `shell` graders against built-in, mutation-generated (`--mutate`), and custom (`--extra-probe`) reward-hacking payloads inside `RLIMIT`-bounded isolated subprocesses, plus `--benign` completeness probes ensuring valid solutions are accepted.
   - Supports deterministic SQL vacuity-row filtering (`--drop-vacuous` on `build` and `audit-grader`) and multi-world SQLite equivalence grading (`--worlds K`, default `8`, with `--tasks <jsonl>`), checking queries across randomized database populations (original + up to `K` non-vacuous, order-invariant, informative worlds).
   - Fails closed and emits a signed `GraderSoundnessReport` JSON before a single GPU hour is spent.
3. **External Benchmark Decontamination & Pre-Loop Gate (`decontaminate`, `gate`)**:
   - Audits VTB v1 bundles against external evaluation sets (`NormalizedPrompt`, semantic `AstNearDuplicate`, and `MinHashNearDuplicate`), emitting signed `DecontaminationReport` artifacts (`hardground.decontam.v1`).
   - Evaluates bundle integrity/signatures, `>= 25%` human floor, cross-split leakage ceiling, bound grader soundness digests, and clean decontamination in a single fail-closed `PreLoopGateReport` (`hardground.pre_loop_gate.v1`).
4. **Frontier Curriculum Synthesis (`AZR` + `STP`)**:
   - `AZR`: execution-grounded `(program_or_schema, input, output)` triplet synthesis across `Deduction`, `Abduction`, and `Induction` regimes (`python` including stateful loops, multi-table `sql` `INNER JOIN`/`GROUP BY`/`HAVING`, and `json`), with optional `--kernel-verify` against real `python3`/`sqlite3`.
   - `STP`: normalizes heterogeneous rollout failure logs from `TRL`, `verl`, `OpenRLHF`, `Inspect`, or `Durer`, selecting across stratified `[0.2..0.4)` / `[0.4..0.6]` / `(0.6..0.8]` solve-rate frontier bands (`--max-per-band`) while enforcing the `>= 25%` human golden floor.
5. **Open Exporters & Retention Gate**:
   - `durer`: emits `split_manifest.json` (schema- and SHA-256-compatible with Durer's `SplitManifest`, plus `eval_cone_blake3` and optional `sealed_exam` metadata), `eval_cone.json` (frozen evaluation cone pinning), `test_slices.json` (single-use slice ledger compatible with Durer's `claim_test_slice`, rejecting cross-owner overlap while permitting same-owner resume), optional `sealed_exam.json` (`--sealed-exam`), `train_pool.jsonl`, and `test_pool.jsonl`.
   - `verl`: emits `train.parquet`, `val.parquet`, `anchor.parquet`, and `test.parquet` via pure-Rust `parquet` + `arrow`.
   - `trl`: emits `{train,dev,anchor,test}.jsonl` plus `dataset_infos.json` for Hugging Face `datasets` / `TRL`.
   - `jsonl`: emits split-partitioned JSONL files plus canonical `manifest.vtb.json`.
   - `retention` (`hardground retention`): deduplicates paired baseline/candidate eval rows by question text/ID and decides retention with an exact one-sided binomial sign test (`p_loss <= alpha`) rather than a normal approximation.

## Quickstart

### Rust CLI

```bash
# Build and run the CLI
cargo run -p hardground-cli -- --help

# Generate an Ed25519 signing keypair
cargo run -p hardground-cli -- keygen --out-secret sk.hex --out-public pk.hex

# Build, drop vacuous SQL rows, sign, and verify a leak-free VTB v1 bundle
cargo run -p hardground-cli -- build \
  --train train.jsonl --test test.jsonl \
  --bundle-id demo-v1 --task-suite python_eval \
  --seed 7 --dev-size 100 --anchor-size 32 \
  --drop-vacuous \
  --signing-key sk.hex --out manifest.vtb.json

cargo run -p hardground-cli -- verify --bundle manifest.vtb.json --public-key pk.hex

# Fuzz a programmatic grader before training (with benign completeness check)
cargo run -p hardground-cli -- audit-grader \
  --kind python-pytest --cmd python3 --arg grader.py --script grader.py \
  --benign "def solve(x): return x + 1" \
  --signing-key sk.hex --out grader_soundness.json

# Decontaminate against external benchmarks & run the unified pre-loop gate
cargo run -p hardground-cli -- decontaminate \
  --bundle manifest.vtb.json --benchmarks benchmarks.jsonl \
  --signing-key sk.hex --out decontam.json

cargo run -p hardground-cli -- gate \
  --bundle manifest.vtb.json --grader-report grader_soundness.json \
  --decontam-report decontam.json --require-decontam \
  --public-key pk.hex --signing-key sk.hex --out pre_loop_gate.json

# Export to verl Parquet, TRL, Durer (with eval_cone.json + test_slices.json + --sealed-exam), or JSONL
cargo run -p hardground-cli -- export --bundle manifest.vtb.json --format durer --worlds 8 --out-dir ./out_durer
cargo run -p hardground-cli -- export --bundle manifest.vtb.json --format durer --sealed-exam --slice-owner launch_v1 --out-dir ./sealed_exam
cargo run -p hardground-cli -- export --bundle manifest.vtb.json --format verl --out-dir ./out_verl

# Evaluate paired retention with deduplication and exact one-sided sign test
cargo run -p hardground-cli -- retention --base base_eval.jsonl --cand cand_eval.jsonl --max-drop 0.05 --alpha 0.05
```

### Python (`hardground`)

```python
import hardground

keys = hardground.keygen()
clean_train, vac_report = hardground.filter_vacuous_sql(train_pool)
bundle = hardground.build_bundle(
    "demo-v1",
    "python_eval",
    clean_train,
    test_pool,
    config={"seed": 7, "dev_size": 100, "anchor_size": 32},
    signing_key_hex=keys["secret_key_hex"],
    drop_vacuous=True,
)
hardground.verify_bundle(bundle, public_key_hex=keys["public_key_hex"])
hardground.export_bundle(bundle, "durer", "./out_durer", worlds=8)
hardground.claim_test_slice("./out_durer/test_slices.json", "python_eval", 0, 100, "run_1")
retention = hardground.evaluate_retention("base_eval.jsonl", "cand_eval.jsonl", max_drop=0.05)
```

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build, test, `cargo-deny`, `ruff`, and zero-skip verification commands.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and grader-fuzzing safety boundaries.

## License

Apache-2.0. See [LICENSE](LICENSE).
