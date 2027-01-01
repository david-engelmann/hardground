# Why `hardground`?

Training and evaluating agents with Reinforcement Learning with Verifiable Rewards (RLVR) fails silently when the task pool, grader, or promotion rule is unsound. Even a single leaky split or vacuous reward collapses hours of compute into illusory gains.

`hardground` enforces deterministic, cryptographically verifiable pre-loop hygiene before a single GPU hour is spent.

## Empirical Failure Modes It Prevents

Every core check in `hardground v1.1.0` addresses a concrete failure observed in continual RLVR and executable benchmark runs (December 2026):

1. **27% vacuous SQL rows.**
   Roughly 27% of upstream executable text-to-SQL rows can be passed by a constant query that ignores the question (`SELECT NULL WHERE 0`, `SELECT NULL`, `SELECT 0`, `SELECT 1`), because the reference result is empty, all-NULL, or a lone `0` or `1`.
   - Defense: in-process bundled `rusqlite` vacuity probing and filtering (`--drop-vacuous`, `check-vacuity`, `filter_vacuous_sql`) plus multi-domain structural, constant-guess, echo, and swapped-reference probing (`probe_grader_vacuity`).
2. **15% bad references on non-vacuous rows.**
   About 15% of non-vacuous upstream SQL rows had reference queries that did not actually answer their question.
   - Defense: signed, reorder-invariant content-addressed reference quarantine manifests (`hardground.quarantine.v1`, keyed by `sha256("{prompt}\0{reference}")[:16]`) verified and enforced at bundle build time (`--quarantine`).
3. **Single-database SQL overfitting.**
   Checking a candidate query against only the original database accepts hard-coded filters, missing `WHERE` clauses, and accidental coincidences.
   - Defense: native bundled `rusqlite` multi-world verification (`--worlds K`, default `8`) enforcing insertion-order invariance, non-vacuity, and distinctness across randomized worlds, plus a `besides_columns_passed` diagnostic for column-ordering/extra-column near misses.
4. **Silent test-set reuse and evaluation drift.**
   Re-running evaluations on the same holdout rows or silently changing grader config destroys benchmark validity.
   - Defense: frozen `eval_cone_blake3` digests (`hardground.eval_cone.v1`), single-use `test_slices.json` ledgers rejecting cross-owner overlaps while permitting same-owner resume, and `--sealed-exam` metadata for one-shot final exams.
5. **Statistical false vetoes and optional stopping.**
   A normal z-score approximation falsely vetoed a candidate on a 3-of-27 drop (`z = -1.73 <= -1.645`) even though the exact one-sided binomial probability is `1/8 = 0.125`. Repeatedly peeking at p-values inflates false positives.
   - Defense: question-deduplicated exact one-sided binomial sign-test retention (`hardground retention`, multi-task `--pair` batteries), exact two-sided McNemar p-values, and exact one-sided mixture-betting martingale e-values (`E_H0[E] == 1.0` identically for every `n >= 0`) for anytime-valid optional stopping (`hardground promote`).
6. **Fragmented provenance receipts.**
   Ad-hoc JSON logs are hard to verify offline across CI systems and external auditors.
   - Defense: standard Ed25519-signed DSSE v1 `in-toto` Statement v1 attestation envelopes (`hardground attest` / `verify-attestation`) binding the `VtbBundle`, `PreLoopGateReport`, `EvalCone`, and `ReferenceQuarantine` together with zero external runtime dependencies.

## Measured Throughput (`bench_scale`)

Measured on Apple Silicon (`arm64`, release profile, `cargo run --release -p hardground-core --example bench_scale`) using zero-allocation UTF-8 byte-sliced shingles, `rayon` parallel scoring, and 32-band x 4-`u64` MinHash LSH decontamination:

| Tasks | External Benchmarks | Total Pairs | `build + leak` | `decontaminate` | Observed Max Jaccard |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 1,000 | 1,000,000 | 585.2 ms | 16.4 ms | 0.647 |
| 10,000 | 5,000 | 50,000,000 | 4,602.5 ms | 113.5 ms | 0.677 |

## Design Guarantees

- **Zero LLM / PyTorch / Python runtime dependencies.** Both the Rust CLI and the `cp311-abi3` Python wheel embed SQLite via bundled `rusqlite` and ship with zero runtime dependencies.
- **Fail-closed cryptography.** Dual SHA-256 + BLAKE3 digests, domain-separated BLAKE3 Merkle roots, Ed25519 signatures, and RFC 4648 DSSE `in-toto` envelopes verify completely offline.
- **Bit-exact backwards compatibility.** Frozen `v0.4.0` bundles, grader soundness reports, and eval cones verify unmodified under `v1.1.0`, and Durer's 8-field `SplitManifest` `manifest_sha256` payload is preserved verbatim.

## Further Reading

- [ARCHITECTURE.md](ARCHITECTURE.md) - VTB v1 schema, hashing, LSH, bundled SQLite worlds, and DSSE layout.
- [PRE_LOOP_GATE_GUIDE.md](PRE_LOOP_GATE_GUIDE.md) - Operator workflow from raw data to CI gating and trainer exports.
- [STATISTICAL_GATES.md](STATISTICAL_GATES.md) - Exact sign-test retention, McNemar, and anytime-valid martingale e-values.
