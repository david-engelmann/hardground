# hardground

[![CI](https://github.com/david-engelmann/hardground/actions/workflows/ci.yml/badge.svg)](https://github.com/david-engelmann/hardground/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/hardground.svg)](https://pypi.org/project/hardground/)
[![crates.io](https://img.shields.io/crates/v/hardground-core.svg)](https://crates.io/crates/hardground-core)
[![docs.rs](https://img.shields.io/docsrs/hardground-core.svg)](https://docs.rs/hardground-core)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

Standalone, vendor-neutral **pre-loop verifiable task bundle, leak-free split manifest, adversarial anti-hack grader fuzzer, and frontier curriculum factory** for RLVR, post-training, and agentic evaluation.

`hardground` works directly with `TRL`, `verl`, `OpenRLHF`, `Inspect`, and `Durer` with zero vendor lock-in and zero Python runtime dependencies. See [docs/WHY_HARDGROUND.md](docs/WHY_HARDGROUND.md) for the empirical failure modes it eliminates and measured throughput numbers.

## Architecture

```text
  Human Golden (>=25% floor) + AZR Triplets + STP Hard Failures (0.2-0.8)
                                   |
                                   v
      [ hardground-core: Vacuity/Quarantine + Split + LSH Leak Check ]
                                   |
            +----------------------+----------------------+
            |                                             |
            v                                             v
   VTB v1 Signed Bundle       Pre-Loop Gate       [ hardground-fuzz ]
   (SHA-256 + BLAKE3 +   ---> (Bundle + Grader +  <--- (Bundled rusqlite /
    Merkle + Ed25519 +         Decontam + Floor +       8-World / Vacuity /
    eval_cone_blake3)          E-Value / Sign-Test)     Python / Lean 4 /
            |                                             |
            v                                             v
   Open Exporters & Retention:                 DSSE in-toto Attestations,
   Durer (test_slices.json, --sealed-exam)     Signed Grader/Decontam/
   verl Parquet | TRL | JSONL                  Quarantine & Gate Receipts
```

## Installation

### Python

```bash
pip install hardground
```

Prebuilt `cp311-abi3` wheels with bundled SQLite (`rusqlite`) and zero runtime dependencies are published for Linux (`x86_64`, `aarch64`) and macOS (`arm64`).

### Rust CLI

```bash
# Prebuilt binary via cargo-binstall
cargo binstall hardground-cli

# Or build from source
cargo install hardground-cli
```

Prebuilt release binaries with SHA-256 checksums for Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`) and macOS (`aarch64-apple-darwin`) are attached to each [GitHub Release](https://github.com/david-engelmann/hardground/releases).

### GitHub Action

```yaml
- uses: david-engelmann/hardground@v1.1.0
  with:
    bundle: manifest.vtb.json
    public-key: pk.hex
    grader-report: grader_soundness.json
    decontam-report: decontam.json
    diff-left: baseline.vtb.json
    diff-right: manifest.vtb.json
    fail-on-drift: "true"
```

Publishes a Markdown audit scorecard directly to `$GITHUB_STEP_SUMMARY` with SHA-256-verified release binaries.

## Core Capabilities

1. **Verifiable Task Bundles (VTB v1)**:
   - Deterministic `train` / `dev` / `anchor` / `test` splitting (`splitmix64`) parallelized with `rayon`.
   - Three-layer cross-split leakage detection: exact canonical collisions, zero-allocation UTF-8 byte-sliced character n-gram Jaccard + MinHash LSH near-duplicates, and semantic/structural AST fingerprints (SQL `WHERE AND`-clause & `INNER JOIN` normalization, sorted-key JSON shapes, Python docstring/augmented-assign normalization, alpha-renamed identifiers).
   - Dual SHA-256 and BLAKE3 content digests plus a domain-separated BLAKE3 Merkle root, inline or streaming external `tasks.jsonl` sidecars (`--sidecar`), and Ed25519 bundle signing.
   - Provenance guardrail enforcing a `>= 25%` immutable human golden floor.
2. **Adversarial Anti-Hack Grader Fuzzer (`hardground audit-grader`)**:
   - Fuzzes `sql` (including constant vacuity probes and non-deterministic `random()` / time probes), `python-pytest` (including `__builtins__` tampering), `lean4` (including `@[implemented_by]`, `@[extern]`, and `partial` loop escapes), `json-regex`, and `shell` graders inside `RLIMIT`-bounded subprocesses (`RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_AS`, optional `RLIMIT_NPROC`), plus `--benign` completeness probes and opt-in Harmony / `<think>` format-wrapper probes (`--check-format-wrappers`).
   - Bundled in-process `rusqlite` SQL vacuity filtering (`--drop-vacuous`, `check-vacuity`) and multi-world SQLite equivalence grading (`--worlds K`, default `8`, `check-worlds`) reporting `besides_columns_passed` for column-subset/reordering near misses.
   - Multi-domain `probe_grader_vacuity` checking structural empties, constant guesses, prompt echoes, and swapped references.
3. **Reference Quarantine, Decontamination, Pre-Loop Gate & DSSE Attestations**:
   - Signed, content-addressed `ReferenceQuarantine` manifests (`hardground.quarantine.v1`, keyed by `sha256("{prompt}\0{reference}")[:16]`) to permanently exclude bad upstream references (`hardground quarantine {build,verify,filter}`, `build --quarantine`).
   - External benchmark decontamination (`decontaminate`) accelerated by 32-band x 4-`u64` MinHash LSH and lazy untyped AST indexing.
   - Unified fail-closed `gate` report (`hardground.pre_loop_gate.v1`) and offline-verifiable Ed25519-signed DSSE v1 `in-toto` Statement v1 attestation envelopes (`attest`, `verify-attestation`).
4. **Statistical Retention & Anytime-Valid Promotion (`retention`, `promote`)**:
   - Exact one-sided binomial sign-test paired retention with question deduplication and multi-task batteries (`--pair <task>:<base>:<cand>`), eliminating the normal approximation's 3-of-27 false veto.
   - Paired promotion gate (`hardground promote`) combining paired z-score, exact two-sided McNemar p-value, exact one-sided mixture-betting martingale e-values (`E_H0[E] == 1.0`, optional-stopping safe), `sequential_e_process`, Stouffer z combination, KL/TV drift budgets, and retention batteries.
5. **Preset Importers, Curriculum Synthesis & Open Exporters**:
   - Built-in JSONL, CSV, and Parquet importers (`hardground import --preset {text2sql,gsm8k,mbpp,humaneval,spider,tpl1}` auto-detects `.jsonl`/`.csv`/`.parquet`; `build`, `check-vacuity`, `check-worlds`, and `probe-vacuity` accept `.parquet` directly). Template-structured `tpl1` bundles require `--max-jaccard 1.0` (exact duplicate rows are still refused).
   - Multi-domain grader vacuity probing (`hardground probe-vacuity`, Python callable `probe_grader_vacuity`), structural bundle/cone drift checks (`hardground diff --fail-on-drift`), and ASCII Markdown / zero-JS HTML5 scorecards (`hardground report --format md|html`).
   - Execution-grounded `AZR` triplet synthesis (in-process `rusqlite` SQL and pure-Rust JSON kernel checks) and `STP` `0.2 - 0.8` frontier failure ingestion.
   - Open exporters for `durer` (`split_manifest.json`, `eval_cone.json`, `test_slices.json`, optional `--sealed-exam`), `verl` Parquet, `trl` / Hugging Face Datasets, and `jsonl`.
   - JSON Schemas (Draft 2020-12) published under [`schemas/`](schemas/).

## Throughput

Measured on Apple Silicon (`arm64`, release build, `cargo run --release -p hardground-core --example bench_scale`):

| Tasks | External Benchmarks | Total Pairs | `build + leak` | `decontaminate` |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 1,000 | 1,000,000 | 585.2 ms | 16.4 ms |
| 10,000 | 5,000 | 50,000,000 | 4,602.5 ms | 113.5 ms |

## Quickstart

### Rust CLI

```bash
hardground keygen --out-secret sk.hex --out-public pk.hex
hardground import --preset text2sql --in raw.jsonl --source-uri hf://source --license apache-2.0 --human-verified --out train.jsonl
hardground quarantine build --task-suite sql_eval --reason audit --keys bad_keys.txt --signing-key sk.hex --out quarantine.json
hardground build --train train.jsonl --test test.jsonl --bundle-id demo-v1 --task-suite sql_eval --drop-vacuous --quarantine quarantine.json --quarantine-pub-key pk.hex --signing-key sk.hex --out manifest.vtb.json
hardground inspect --bundle manifest.vtb.json
hardground verify --bundle manifest.vtb.json --public-key pk.hex
hardground check-vacuity --tasks test.jsonl
hardground check-worlds --tasks test.jsonl --worlds 8
hardground gate --bundle manifest.vtb.json --grader-report grader_soundness.json --decontam-report decontam.json --require-decontam --public-key pk.hex --signing-key sk.hex --out gate.json
hardground attest --bundle manifest.vtb.json --gate-report gate.json --quarantine quarantine.json --signing-key sk.hex --out attest.dsse.json
hardground verify-attestation --envelope attest.dsse.json --public-key pk.hex
hardground promote --base base_eval.jsonl --cand cand_eval.jsonl --require-evalue --retention-pair sql:base_sql.jsonl:cand_sql.jsonl
```

### Python (`hardground` and `hardground-py`)

See [examples/quickstart_text2sql.py](examples/quickstart_text2sql.py) and [examples/quickstart_cli.sh](examples/quickstart_cli.sh) for runnable end-to-end examples executed in CI.

```python
import hardground

keys = hardground.keygen()
clean_train, vac_report = hardground.filter_vacuous_sql(train_pool)
quarantine = hardground.build_reference_quarantine(
    "sql_eval", "audit", [hardground.row_key(bad["prompt"], bad["reference"])],
    signing_key_hex=keys["secret_key_hex"],
)
bundle = hardground.build_bundle(
    "demo-v1", "sql_eval", clean_train, test_pool,
    config={"seed": 7, "dev_size": 100, "anchor_size": 32},
    signing_key_hex=keys["secret_key_hex"],
    drop_vacuous=True,
    quarantine=quarantine,
    quarantine_public_key_hex=keys["public_key_hex"],
)
gate = hardground.evaluate_pre_loop_gate(
    bundle, policy={"require_bundle_signature": True, "require_grader_soundness": False},
    public_key_hex=keys["public_key_hex"], signing_key_hex=keys["secret_key_hex"],
)
envelope = hardground.create_dsse_attestation(
    bundle, gate, keys["secret_key_hex"], quarantine=quarantine,
)
hardground.verify_dsse_attestation(envelope, keys["public_key_hex"])
```

## Open-Weight RSI Ecosystem

| Repository | Version | Role | Live Site |
| :--- | :--- | :--- | :--- |
| **`hardground`** | `v1.1.0` | Verifiable task bundles, 8-world SQL vacuity filtering, grader fuzzing, DSSE attestations | - |
| [`durer`](https://github.com/david-engelmann/durer) | `v1.0.0` | Four-ring gated compounding RL &amp; Ring-0 Merkle commit daemon | [GitHub Pages](https://david-engelmann.github.io/durer/) |
| [`schlieren`](https://github.com/david-engelmann/schlieren) | `v0.5.1` | Zero-copy weight diffs, factorized LoRA interference, TV vs. Pinsker cards | [GitHub Pages](https://david-engelmann.github.io/schlieren/) |
| [`drypoint`](https://github.com/david-engelmann/drypoint) | `v0.3.1` | Standalone Lean `4.36.0` theorem library &amp; 5-kernel paranoid verifier | [Drypoint Studio](https://david-engelmann.github.io/drypoint/) |
| [`trialproof`](https://github.com/david-engelmann/trialproof) | `v0.1.0` (`suite-v1`) | Open-weight malleability benchmark &amp; CN/US/EU 23-model leaderboard | [Leaderboard](https://david-engelmann.github.io/trialproof/) |

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build, test, `cargo-deny`, `ruff`, `mypy --strict`, and zero-skip verification commands.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and grader-fuzzing safety boundaries.

## License

Apache-2.0. See [LICENSE](LICENSE).
