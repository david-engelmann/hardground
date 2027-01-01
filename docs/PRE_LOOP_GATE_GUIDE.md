# Pre-Loop Gate Operator Guide

This guide walks from raw task pools (JSONL, CSV, or Parquet) to a signed DSSE `in-toto` attestation, automated GitHub Action CI gating, and clean exports for `durer`, `verl`, `TRL`, `OpenRLHF`, and `Inspect`.

## 1. Generate Signing Keys

Generate an Ed25519 keypair once per release pipeline or team environment. Store `sk.hex` in CI secrets and commit or distribute only `pk.hex`.

```bash
hardground keygen --out-secret sk.hex --out-public pk.hex
```

## 2. Import Raw Tasks

`hardground import` normalizes raw records from JSONL, CSV, or Parquet into VTB task JSONL. Supported presets: `text2sql`, `gsm8k`, `mbpp`, `humaneval`, `spider`, `tpl1`.

```bash
hardground import \
  --preset text2sql \
  --in raw_train.parquet \
  --source-uri hf://example/text2sql \
  --license apache-2.0 \
  --human-verified \
  --out train.jsonl
```

For template-structured `tpl1` benchmarks where repeated prompt scaffolds are intentional, pass `--max-jaccard 1.0` during `build`; exact duplicate rows are still refused.

## 3. Filter Vacuous Rows & Sign Reference Quarantine

Drop constant-passable SQL rows (`SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, `SELECT 1`, empty, all-NULL, lone binary scalar) using bundled `rusqlite`:

```bash
hardground check-vacuity --tasks train.jsonl
hardground check-worlds --tasks test.jsonl --worlds 8
```

If a manual or automated reference audit flags wrong references, record their reorder-invariant content keys (`sha256("{prompt}\0{reference}")[:16]`) in a signed quarantine manifest:

```bash
hardground quarantine build \
  --task-suite sql_eval \
  --reason dec-2026-audit \
  --keys bad_keys.txt \
  --signing-key sk.hex \
  --out quarantine.json

hardground quarantine verify \
  --quarantine quarantine.json \
  --public-key pk.hex
```

## 4. Build, Inspect, and Verify the VTB v1 Bundle

Combine vacuity filtering, quarantine enforcement, deterministic splitting, 3-layer cross-split leak checks, dual hashing, and Ed25519 signing in one step:

```bash
hardground build \
  --train train.jsonl \
  --test test.jsonl \
  --bundle-id sql-eval-v1 \
  --task-suite sql_eval \
  --drop-vacuous \
  --quarantine quarantine.json \
  --quarantine-pub-key pk.hex \
  --signing-key sk.hex \
  --out manifest.vtb.json

hardground inspect --bundle manifest.vtb.json
hardground verify --bundle manifest.vtb.json --public-key pk.hex
```

Pass `--sidecar` on large corpora to stream task rows into an external `tasks.jsonl` sidecar referenced by Merkle root from the signed manifest.

## 5. Fuzz the Grader & Decontaminate

Audit programmatic graders (`sql`, `python-pytest`, `lean4`, `json-regex`, `shell`) inside `RLIMIT`-bounded subprocesses (`RLIMIT_CPU`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, `RLIMIT_AS`, optional `RLIMIT_NPROC`). Add `--benign` for completeness probes and `--check-format-wrappers` to ensure Harmony (`<|channel|>final`) and `<think>...</think>` wrappers do not trigger false negatives.

```bash
hardground audit-grader \
  --kind sql \
  --command python3 \
  --args grade_sql.py \
  --benign \
  --check-format-wrappers \
  --signing-key sk.hex \
  --out grader_soundness.json

hardground probe-vacuity \
  --kind sql \
  --tasks test.jsonl \
  --command python3 \
  --args grade_sql.py

hardground decontaminate \
  --bundle manifest.vtb.json \
  --benchmarks external_eval.jsonl \
  --signing-key sk.hex \
  --out decontam.json
```

## 6. Evaluate the Fail-Closed Pre-Loop Gate & Emit DSSE

```bash
hardground gate \
  --bundle manifest.vtb.json \
  --grader-report grader_soundness.json \
  --decontam-report decontam.json \
  --require-decontam \
  --public-key pk.hex \
  --signing-key sk.hex \
  --out gate.json

hardground attest \
  --bundle manifest.vtb.json \
  --gate-report gate.json \
  --quarantine quarantine.json \
  --signing-key sk.hex \
  --out attest.dsse.json

hardground verify-attestation \
  --envelope attest.dsse.json \
  --public-key pk.hex
```

Every check in `gate` is strictly conjunctive: a missing signature, human floor below `0.25`, failed grader probe, digest mismatch, or external benchmark leak sets `passed: false` and records actionable `blocking_reasons`.

## 7. Detect Drift & Publish Scorecards

Compare two bundles or evaluation cones in CI and emit ASCII Markdown or zero-JS HTML5 scorecards:

```bash
hardground diff \
  --left baseline.vtb.json \
  --right manifest.vtb.json \
  --fail-on-drift

hardground report \
  --bundle manifest.vtb.json \
  --format html \
  --out scorecard.html
```

## 8. GitHub Action CI Gating

Use the composite action with SHA-256-verified release binaries to publish a Markdown scorecard directly to `$GITHUB_STEP_SUMMARY`:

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

## 9. Export to Trainers & `durer`

### `durer` (with sealed final exam & single-use slice ledger)

```bash
hardground export \
  --bundle manifest.vtb.json \
  --format durer \
  --sealed-exam \
  --out ./durer_export
```

This writes `split_manifest.json` (preserving Durer's 8-field `manifest_sha256` payload verbatim), `eval_cone.json`, and `test_slices.json`. Cross-owner slice claims fail closed while same-owner resumes are permitted.

### `verl`, `TRL`, `OpenRLHF`, and `Inspect` (Python)

```python
import hardground

bundle = hardground.load_bundle("manifest.vtb.json", public_key_hex=pk_hex)
verl_rows = hardground.to_verl_records(bundle, split="train")
trl_rows = hardground.to_trl_records(bundle, split="train")
hf_ds = hardground.to_hf_dataset(bundle, split="train")
openrlhf_rows = hardground.to_openrlhf_records(bundle, split="train")
inspect_samples = hardground.to_inspect_samples(bundle, split="test")
```

## Related Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) - VTB v1 schema, hashing, LSH, SQLite worlds, and DSSE layout.
- [STATISTICAL_GATES.md](STATISTICAL_GATES.md) - Exact retention and anytime-valid promotion tests.
- [WHY_HARDGROUND.md](WHY_HARDGROUND.md) - Empirical failure modes and throughput benchmarks.
