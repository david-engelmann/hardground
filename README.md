<p align="center">
  <img src="docs/assets/hardground-banner.jpg" alt="hardground pre-loop verification banner" width="100%" />
</p>

<h1 align="center">hardground</h1>

<p align="center">
  <strong>Deterministic, zero-LLM pre-loop verifiable task bundles, 8-world SQL vacuity filtering, adversarial grader fuzzing, and offline Ed25519 DSSE attestations.</strong>
</p>

<p align="center">
  <a href="https://github.com/david-engelmann/hardground/actions/workflows/ci.yml"><img src="https://github.com/david-engelmann/hardground/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://pypi.org/project/hardground/"><img src="https://img.shields.io/pypi/v/hardground.svg" alt="PyPI" /></a>
  <a href="https://crates.io/crates/hardground-core"><img src="https://img.shields.io/crates/v/hardground-core.svg" alt="crates.io" /></a>
  <a href="https://docs.rs/hardground-core"><img src="https://img.shields.io/docsrs/hardground-core.svg" alt="docs.rs" /></a>
  <a href="https://hardground.durer.online/"><img src="https://img.shields.io/badge/Live_Site-hardground.durer.online-10b981.svg" alt="Live Site" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
</p>

<p align="center">
  <a href="https://hardground.durer.online/">Interactive Studio</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#documentation--runnable-examples">Docs</a> &middot;
  <a href="#documentation--runnable-examples">Examples</a> &middot;
  <a href="#60-second-quickstart">Quickstart</a>
</p>

<p align="center">
  <a href="https://hardground.durer.online/">
    <img src="docs/assets/money-shot-studio.png" alt="hardground.durer.online interactive pre-loop verification studio" width="100%" />
  </a>
</p>

`hardground` works directly with `durer`, `verl`, `TRL`, `OpenRLHF`, and `Inspect` with zero vendor lock-in, bundled SQLite (`rusqlite`), and zero Python runtime dependencies.

## Why hardground?

Every core gate eliminates a concrete failure mode observed in continual RLVR and executable benchmark audits (December 2026):

| Failure Mode | Empirical Rate / Case | `hardground` Defense |
| :--- | :--- | :--- |
| **Vacuous SQL rows** | **27%** pass constant queries (`SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, `SELECT 1`) | Bundled `rusqlite` vacuity filtering (`--drop-vacuous`, `check-vacuity`) + multi-domain `probe_grader_vacuity` |
| **Bad upstream references** | **15%** of non-vacuous SQL rows fail to answer their own prompt | Signed, reorder-invariant `ReferenceQuarantine` manifests (`sha256("{prompt}\0{reference}")[:16]`) |
| **Single-DB SQL overfitting** | Hard-coded filters pass original DB (`W0`) but fail under perturbation | Parallel 8-world randomized SQLite equivalence (`--worlds 8`, insertion-order invariant, `besides_columns_passed`) |
| **Statistical false vetoes** | **3 of 27** drop triggers normal `z = -1.732 <= -1.645` false reject | Exact `u128` one-sided binomial sign test (`p = 0.125` PASS), exact McNemar, and anytime-valid e-values (`E_H0[E] == 1.0`) |

<a id="architecture"></a>

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
    <img alt="hardground pre-loop verification architecture" src="docs/assets/architecture-dark.svg" width="100%" />
  </picture>
</p>

## Empirical Filtering & Statistical Guarantees

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/vacuity-and-evalue-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/vacuity-and-evalue-light.svg" />
    <img alt="hardground SQL vacuity funnel, 8-world equivalence, and exact sign-test comparison" src="docs/assets/vacuity-and-evalue-dark.svg" width="100%" />
  </picture>
</p>

## 60-Second Quickstart

### Python (`pip install hardground`)

Prebuilt `cp311-abi3` wheels with bundled `rusqlite` and zero runtime dependencies for Linux (`x86_64`, `aarch64`) and macOS (`arm64`).

```python
import hardground

keys = hardground.keygen()
clean_train, vac_report = hardground.filter_vacuous_sql(train_pool)
quarantine = hardground.build_reference_quarantine(
    "sql_eval",
    "audit",
    [hardground.row_key(bad["prompt"], bad["reference"])],
    signing_key_hex=keys["secret_key_hex"],
)
bundle = hardground.build_bundle(
    "demo-v1",
    "sql_eval",
    clean_train,
    test_pool,
    config={"seed": 7, "dev_size": 100, "anchor_size": 32},
    signing_key_hex=keys["secret_key_hex"],
    drop_vacuous=True,
    quarantine=quarantine,
    quarantine_public_key_hex=keys["public_key_hex"],
)
gate = hardground.evaluate_pre_loop_gate(
    bundle,
    policy={"require_bundle_signature": True, "require_grader_soundness": False},
    public_key_hex=keys["public_key_hex"],
    signing_key_hex=keys["secret_key_hex"],
)
envelope = hardground.create_dsse_attestation(
    bundle, gate, keys["secret_key_hex"], quarantine=quarantine
)
hardground.verify_dsse_attestation(envelope, keys["public_key_hex"])
```

### Rust CLI (`cargo binstall hardground-cli`)

```bash
hardground keygen --out-secret sk.hex --out-public pk.hex
hardground import --preset text2sql --in raw.jsonl --source-uri hf://source --license apache-2.0 --human-verified --out train.jsonl
hardground quarantine build --task-suite sql_eval --reason audit --keys bad_keys.txt --signing-key sk.hex --out quarantine.json
hardground build --train train.jsonl --test test.jsonl --bundle-id demo-v1 --task-suite sql_eval --drop-vacuous --quarantine quarantine.json --quarantine-pub-key pk.hex --signing-key sk.hex --out manifest.vtb.json
hardground check-worlds --tasks test.jsonl --worlds 8
hardground gate --bundle manifest.vtb.json --grader-report grader_soundness.json --decontam-report decontam.json --require-decontam --public-key pk.hex --signing-key sk.hex --out gate.json
hardground attest --bundle manifest.vtb.json --gate-report gate.json --quarantine quarantine.json --signing-key sk.hex --out attest.dsse.json
hardground verify-attestation --envelope attest.dsse.json --public-key pk.hex
hardground promote --base base_eval.jsonl --cand cand_eval.jsonl --require-evalue --retention-pair sql:base_sql.jsonl:cand_sql.jsonl
```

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

## Measured Throughput (Apple Silicon)

Measured on Apple Silicon (`arm64`, release build, `cargo run --release -p hardground-core --example bench_scale`) using zero-allocation UTF-8 byte-sliced shingles, `rayon` parallelism, and 32-band x 4-`u64` MinHash LSH decontamination:

| Tasks | External Benchmarks | Total Pairs | `build + leak` | `decontaminate` | Observed Max Jaccard |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 1,000 | 1,000,000 | 585.2 ms | 16.4 ms | 0.647 |
| 10,000 | 5,000 | 50,000,000 | 4,602.5 ms | 113.5 ms | 0.677 |

## Documentation & Runnable Examples

| Resource | Description |
| :--- | :--- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | VTB v1 format, `splitmix64` determinism, 3-layer leak check, bundled `rusqlite`, DSSE `in-toto` v1, and `eval_cone_blake3`. |
| [docs/PRE_LOOP_GATE_GUIDE.md](docs/PRE_LOOP_GATE_GUIDE.md) | Operator guide from raw JSONL/CSV/Parquet to signed DSSE attestations, CI gating, and `durer`/`verl`/`TRL` exports. |
| [docs/STATISTICAL_GATES.md](docs/STATISTICAL_GATES.md) | Exact binomial sign test, exact McNemar, mixture-betting martingale e-values (`E_H0[E] == 1.0`), and Stouffer z. |
| [docs/WHY_HARDGROUND.md](docs/WHY_HARDGROUND.md) | Empirical failure modes eliminated and design guarantees. |
| [examples/quickstart_text2sql.py](examples/quickstart_text2sql.py) | End-to-end Text-to-SQL vacuity filter, quarantine, 8-world check, pre-loop gate, and DSSE envelope. |
| [examples/quickstart_cli.sh](examples/quickstart_cli.sh) | End-to-end Rust CLI smoke workflow (keygen, GSM8K import, exact sign-test retention). |
| [examples/03_leak_check_and_quarantine.py](examples/03_leak_check_and_quarantine.py) | Exact + near-duplicate leak rejection, signed reference quarantine, decontamination, and DSSE verification. |
| [schemas/](schemas/) | Draft 2020-12 JSON Schemas for VTB v1, quarantine, eval cones, retention, pre-loop gate, and DSSE envelopes. |

## Open-Weight RSI Ecosystem

| Repository | Version | Role | Live Site |
| :--- | :--- | :--- | :--- |
| **`hardground`** | `v1.1.0` | Pre-loop verifiable task bundles, 8-world SQL vacuity filtering, adversarial grader fuzzing, DSSE attestations | [hardground.durer.online](https://hardground.durer.online/) |
| [`durer`](https://github.com/david-engelmann/durer) | `v1.0.0` | Four-ring gated compounding RL, Rust Ring-0 Merkle commit daemon, Lean 4.36.0 measured-TV proofs | [durer.online](https://durer.online/) |
| [`schlieren`](https://github.com/david-engelmann/schlieren) | `v0.5.1` | Zero-copy weight diffs, factorized LoRA chain interference, TV vs. Pinsker optical cards | [schlieren.durer.online](https://schlieren.durer.online/) |
| [`drypoint`](https://github.com/david-engelmann/drypoint) | `v0.4.0` | Standalone Lean 4.36.0 theorem library (16 modules, 87 theorems) & 5-kernel paranoid Rust verifier | [drypoint.durer.online](https://drypoint.durer.online/) |
| [`trialproof`](https://github.com/david-engelmann/trialproof) | `suite-v1` (41 runs) | Open-weight model malleability & refinability benchmark across 23 CN/US/EU models (TPL-1 zero-contamination DSL) | [trialproof.dev](https://trialproof.dev/) |

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and `RLIMIT`-bounded grader-fuzzing safety boundaries.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for local build, test, `cargo-deny`, `ruff`, `mypy --strict`, and zero-skip verification commands.

## License

Apache-2.0. See [LICENSE](LICENSE).
