# Statistical Gates

`hardground` implements exact, overflow-safe paired hypothesis tests in `crates/hardground-core/src/retention.rs` and `crates/hardground-core/src/stats.rs`. They replace fragile normal approximations and naive repeated p-value peeking with finite-sample exact guarantees.

## 1. Why Exact Tests Matter: The 3-of-27 False Veto

In paired evaluation over `n = 27` unique questions where the candidate agrees on 24 items, wins `0`, and loses `3`:

- **Naive normal z-score**:
  `z = (0 - 3) / sqrt(3) = -1.732 <= -1.645` -> falsely **VETOED** at one-sided `alpha = 0.05`.
- **Exact one-sided binomial sign test**:
  `P(X >= 3 | X ~ Binomial(3, 0.5)) = (1/2)^3 = 1/8 = 0.125 > 0.05` -> **PASS**.

Under small discordant counts (`w + l`), normal approximations systematically overstate tail significance and block healthy checkpoints.

## 2. Exact One-Sided Binomial Sign Test (`retention.rs`)

Given baseline and candidate JSONL outcome files:

1. **Question deduplication**: rows are keyed by `question`, falling back to `id`, `task_id`, or `idx` (first occurrence wins). Repeated prompts cannot inflate loss counts.
2. **Discordant counts**: over unique shared keys, compute `wins = count(cand && !base)` and `losses = count(base && !cand)`, with `n_disc = wins + losses` and `delta = (wins - losses) / n_unique`.
3. **Exact p-value (`sign_test_p_loss`)**:
   - For `n_disc <= 126`, sums exact reduced `u128` binomial coefficients divided by `2^n_disc` with zero overflow or rounding drift.
   - For `n_disc > 126`, evaluates the tail in log-space using a Lanczos `ln_gamma` approximation and log-sum-exp stabilization.
4. **Conjunction veto rule**: a candidate fails retention only when BOTH the practical drop exceeds `max_drop` AND the exact sign test is significant:

```text
passed = !(delta < -max_drop - 1e-12 && p_loss <= alpha)
```

Defaults: `max_drop = 0.05`, `alpha = 0.05`. Multi-task batteries (`hardground retention --pair task:base:cand ...`) fail closed if any single task is vetoed.

## 3. Exact Two-Sided McNemar P-Value (`stats.rs`)

For two-sided paired comparison over `(wins, losses)`:

```text
mcnemar_p = min(1.0, 2.0 * min(sign_test_p_loss(wins, losses), sign_test_p_loss(losses, wins)))
```

This yields the exact small-sample McNemar probability without continuity-correction heuristics or chi-squared breakdown.

## 4. Anytime-Valid Mixture-Betting Martingale E-Values (`paired_e_value`)

Repeatedly peeking at fixed-horizon p-values across training checkpoints inflates the false-positive rate above `alpha`. `hardground promote` guards against optional stopping using the exact one-sided mixture-betting e-value over uniform `p in [0.5, 1.0]`:

```text
E(w, l) = 2^(w + l + 1) * integral_{0.5}^{1} p^w * (1 - p)^l dp
        = (w! * l! / (w + l + 1)!) * 2^(w + l + 1) * P(Bin(w + l + 1, 0.5) <= w)
```

In `stats.rs`, the tail factor is computed directly via `sign_test_p_loss(w, l + 1)` and combined in log-space using `ln_gamma`.

Key mathematical guarantees:

- **Exact null calibration**: `E_H0[E(W, n - W)] == 1.0` identically for every `n >= 0`.
- **Anytime-valid p-value bound**: `p_anytime = min(1.0, 1.0 / e_value)` remains valid under arbitrary data-dependent stopping rules by Ville's inequality.
- **Rejection threshold**: reject the null when `e_value >= 1.0 / alpha` (default `alpha = 0.01`, threshold `100.0`).

### Sequential E-Process (`sequential_e_process`)

Across ordered evaluation rounds `[(w_1, l_1), (w_2, l_2), ...]`, the product supermartingale tracks:

- `cumulative_e_value = prod_t E(w_t, l_t)`,
- `max_e_value = max_t cumulative_e_value_t`,
- `p_anytime = min(1.0, 1.0 / max_e_value)`, and
- `reject_null = max_e_value >= 1.0 / alpha`.

Because each factor satisfies `E_H0[E_t | F_{t-1}] == 1.0`, stopping the first time `cumulative_e_value` crosses `1 / alpha` preserves Type-I error at most `alpha`.

## 5. Stouffer Combined Z-Score (`stouffer_combined_z`)

For combining independent per-task z-scores `[z_1, ..., z_k]`:

```text
z_combined = sum(z_i) / sqrt(k)
```

Returns `0.0` for an empty slice.

## 6. Conjunctive Promotion Rule (`hardground promote`)

`evaluate_promotion_jsonl` enforces a strictly conjunctive promotion decision:

```text
promote = n_pass && z_pass && e_pass && kl_pass && tv_pass && retention_pass
```

Defaults:

- `min_n = 30` unique shared evaluation items
- `z_threshold = 2.0`
- `evalue_alpha = 0.01` (enforced when `--require-evalue` is set)
- `kl_budget = 0.003362` (enforced when measured `anchor_kl` is supplied)
- `tv_cap`: optional mean total-variation drift ceiling (enforced when both `total_variation` and `tv_cap` are supplied)
- `retention_pass`: true iff the optional multi-task retention battery passed every task

Example CLI invocation:

```bash
hardground promote \
  --base base_eval.jsonl \
  --cand cand_eval.jsonl \
  --require-evalue \
  --retention-pair sql:base_sql.jsonl:cand_sql.jsonl
```

## Related Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) - Core crate topology and receipt formats.
- [PRE_LOOP_GATE_GUIDE.md](PRE_LOOP_GATE_GUIDE.md) - End-to-end operator workflow.
- [WHY_HARDGROUND.md](WHY_HARDGROUND.md) - Empirical failure modes and throughput numbers.
