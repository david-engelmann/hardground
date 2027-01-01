# Architecture

`hardground v1.1.0` is a deterministic, zero-LLM-dependency pre-loop verification toolkit written in Rust with bundled SQLite (`rusqlite`) and thin `cp311-abi3` Python bindings (`hardground-py`). Every stage emits canonical, content-addressed artifacts that verify offline without running untrusted code.

## Workspace Layout

| Crate / Package | Role |
| :--- | :--- |
| `crates/hardground-core` | VTB v1 schema, `splitmix64` splitting, 3-layer leak detection, MinHash LSH decontamination, `ReferenceQuarantine`, `EvalCone`, `PreLoopGateReport`, DSSE `in-toto` attestations, exact statistical gates, preset importers, and exporters. |
| `crates/hardground-fuzz` | Bundled `rusqlite` SQL vacuity filtering, 8-world randomized SQLite equivalence grading, multi-domain `probe_grader_vacuity`, Harmony/`<think>` format-wrapper probes, static screening, and `RLIMIT`-bounded subprocess fuzzing. |
| `crates/hardground-cli` | Standalone `hardground` binary covering keygen, import, quarantine, build, inspect, verify, check-vacuity, check-worlds, probe-vacuity, audit-grader, decontaminate, diff, report, gate, attest, verify-attestation, retention, promote, and export. |
| `crates/hardground-py` | PyO3 `cp311-abi3` native extension exposing zero-runtime-dependency Python APIs wrapped by `python/hardground/`. |

## VTB v1 Bundle Format (`vtb.v1`)

A Verifiable Task Bundle (`schemas/vtb.v1.schema.json`) partitions task rows across four canonical splits:

- `train`: training pool used by RLVR or post-training loops.
- `dev`: validation split for hyperparameter selection and early stopping.
- `anchor`: immutable regression anchor split for KL/TV drift checks.
- `test`: isolated held-out evaluation split (never seen during training).

Every task row carries:

- `domain`: `sql`, `python`, `lean4`, `json`, `shell`, `math`, or `general`.
- `provenance`: `human_golden`, `synthetic_azr`, `frontier_stp`, or `hybrid`, plus `human_verified`, `source_uri`, and `license`.
- `grader`: kind, spec, `timeout_ms`, and SHA-256 digest.
- `digests`: dual SHA-256 and BLAKE3 content digests.

Integrity fields enforce:

1. **Human golden floor (`>= 0.25`)**: immutable anti-MAD guardrail ensuring at least 25% of tasks are human-verified golden examples.
2. **Dual hashing & Merkle root**: canonical JSON payloads carry both `manifest_sha256` and `manifest_blake3`, plus a domain-separated `tasks_merkle_blake3` root over the ordered task list.
3. **Inline or sidecar storage**: large bundles stream rows to `tasks.jsonl` via `--sidecar` while keeping the signed manifest compact.
4. **Domain-separated Ed25519 signatures**: each artifact type uses a distinct prefix so signatures cannot be replayed across artifact classes:
   - `HARDGROUND-VTB-V1\0` (`VtbBundle`)
   - `HARDGROUND-QUARANTINE-V1\0` (`ReferenceQuarantine`)
   - `HARDGROUND-PRE-LOOP-GATE-V1\0` (`PreLoopGateReport`)
   - `HARDGROUND-DECONTAM-V1\0` (`DecontaminationReport`)
   - `HARDGROUND-GRADER-REPORT-V1\0` (`GraderSoundnessReport`)

## Deterministic Splitting (`splitmix64`)

Split assignment and randomized SQL world generation rely exclusively on seeded `splitmix64` arithmetic with zero dependence on OS hash seeds or thread scheduling. Parallel scoring uses `rayon` over deterministic index ranges, producing bit-identical bundles across machines and runs for identical inputs and seeds.

## Three-Layer Cross-Split Leakage Detection

Before emitting a bundle, `hardground-core` runs three independent leakage layers across split boundaries (`train` / `dev` / `anchor` vs `test`):

1. **Exact canonical collisions**: lowercased, whitespace-normalized equality on prompts and references. Any exact collision fails closed with `LeakageError`.
2. **Character n-gram Jaccard + MinHash LSH**: zero-allocation UTF-8 byte-sliced character k-shingles hashed with BLAKE3 and mixed into deterministic MinHash signatures. Bundles exceeding `max_cross_split_jaccard` fail closed. Template-structured `tpl1` bundles may set `--max-jaccard 1.0`, while exact duplicate rows remain refused.
3. **Semantic / structural AST fingerprints**: domain-aware normalization strips comments/docstrings, sorts JSON object keys, canonicalizes SQL `WHERE AND`-clause and `INNER JOIN` ordering, normalizes Python augmented assignments, and alpha-renames local identifiers so superficial paraphrasing cannot bypass split isolation.

External benchmark decontamination (`decontaminate`) reuses this pipeline with a 32-band x 4-`u64` MinHash LSH index and lazy untyped AST indexing. On Apple Silicon (`arm64`, release build, `bench_scale`), 10,000 tasks vs 5,000 external benchmark items (50,000,000 pairs) complete `build + leak` in `4,602.5 ms` and `decontaminate` in `113.5 ms`.

## Bundled `rusqlite` & 8-World SQL Equivalence

Both the CLI and Python wheel compile SQLite directly inside `rusqlite`, removing Python subprocess overhead and system SQLite version drift.

- **Vacuity filtering (`vacuity.rs`)**: probes every SQL reference query against `SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, and `SELECT 1`, and flags empty results, all-NULL tables, or lone 1x1 binary scalars (`0`/`1`).
- **Multi-world equivalence (`sql_worlds.rs`)**: seeds a deterministic RNG from `sha256("{sql_context}\0{reference_sql}")[:16]`, reads table schemas and column domains via `PRAGMA table_info`, generates near-miss numeric/date/string pools, and retains up to `K` (default `8`) randomized worlds where the reference query is:
  - insertion-order invariant (verified against a reversed-insert mirror connection),
  - non-vacuous under `is_vacuous_sql_rows`, and
  - distinct from previously retained world outputs.
- **Near-miss diagnostics**: when exact equality fails, `besides_columns_passed` checks whether a single consistent column subset or reordering matches the reference across every retained world.

## Reference Quarantine (`hardground.quarantine.v1`)

To block bad upstream references (~15% of non-vacuous upstream SQL rows in the Dec 2026 audit), `ReferenceQuarantine` manifests store sorted, deduplicated content keys:

```text
row_key(prompt, reference) = sha256(prompt + "\0" + reference)[:16]
```

Because keys depend only on `(prompt, reference)`, quarantines survive dataset shuffling, re-indexing, and format conversion.

## Frozen Evaluation Cone (`eval_cone_blake3`)

`hardground.eval_cone.v1` pins a single BLAKE3 digest over every factor that determines an evaluation score except the model weights:

- `schema`, `task`, and `task_settings` (`seed`, `dev_size`, `anchor_size`, `exclude_tail`, `max_cross_split_jaccard`, `min_human_golden_floor`),
- `grader_sources` (canonical BLAKE3 digests of per-kind grader specs plus optional `grader_soundness_ref` digest),
- `manifest_sha256`,
- `test_rows_blake3` (canonical sorted BLAKE3 over `test` split payloads), and
- `eval_config` (e.g., `worlds`, `drop_vacuous`, `sealed_exam`).

Calling `pin_eval_cone(out_dir, cone)` writes `eval_cone.json` or fails closed if an existing cone digest differs.

## DSSE v1 `in-toto` Statement v1 Attestations

`attestation.rs` implements a pure-Rust RFC 4648 Base64 codec and DSSE v1 Pre-Authentication Encoding:

```text
PAE(payloadType, payload) = "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
```

The envelope uses `payloadType: "application/vnd.in-toto+json"`, `_type: "https://in-toto.io/Statement/v1"`, and `predicateType: "https://hardground.dev/attestation/pre-loop-gate/v1"`. It binds up to four subjects inside a single Ed25519-signed envelope:

1. `vtb:<bundle_id>` (`sha256`, `blake3`)
2. `pre_loop_gate:<bundle_id>` (`sha256`, `blake3`)
3. `eval_cone:<task>` (`blake3`, optional)
4. `quarantine:<task_suite>` (`sha256`, `blake3`, optional)

Verification requires only the signer's Ed25519 public key and zero network access.

## Related Documentation

- [WHY_HARDGROUND.md](WHY_HARDGROUND.md) - Empirical failure modes and measured throughput.
- [PRE_LOOP_GATE_GUIDE.md](PRE_LOOP_GATE_GUIDE.md) - Operator workflow from raw JSONL/Parquet to CI gating and trainer export.
- [STATISTICAL_GATES.md](STATISTICAL_GATES.md) - Exact sign-test retention, McNemar, and anytime-valid e-values.
