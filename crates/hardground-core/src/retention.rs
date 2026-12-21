//! Exact one-sided binomial sign-test paired retention evaluator.
//!
//! Mirrors Durer's PR-078 retention gate (`durer/train/gate.py`):
//! - Deduplicates repeated items by question text (falling back to `id` / `task_id` / `idx`)
//!   so repeated problems (such as `compare_semver` appearing 3 times in `code_pytest`)
//!   cannot inflate loss counts.
//! - Vetoes a candidate only when its drop exceeds `max_drop` AND the exact one-sided
//!   sign-test p-value satisfies `p_loss <= alpha` (avoiding the normal approximation's
//!   3-of-27 false veto where `z = -1.73 <= -1.645` even though `p_loss = 1/8 = 0.125`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::HardgroundError;

/// Schema identifier for paired retention evaluation reports.
pub const RETENTION_REPORT_SCHEMA: &str = "hardground.retention.v1";

/// Schema identifier for multi-task paired retention battery reports.
pub const RETENTION_BATTERY_SCHEMA: &str = "hardground.retention_battery.v1";

/// Default maximum allowed accuracy drop before significance can trigger a veto.
pub const DEFAULT_MAX_DROP: f64 = 0.05;

/// Default one-sided significance threshold for the exact binomial sign test.
pub const DEFAULT_ALPHA: f64 = 0.05;

/// Configuration for exact one-sided sign-test retention evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RetentionConfig {
    /// Maximum tolerated accuracy drop before statistical significance triggers a veto.
    pub max_drop: f64,
    /// Exact one-sided significance threshold (`p_loss <= alpha`).
    pub alpha: f64,
    /// Optional `z_loss` value from which `alpha` was derived (informational).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z_loss: Option<f64>,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            max_drop: DEFAULT_MAX_DROP,
            alpha: DEFAULT_ALPHA,
            z_loss: None,
        }
    }
}

/// Output report emitted by paired retention evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetentionReport {
    /// Schema identifier (`hardground.retention.v1`).
    pub schema_version: String,
    /// Number of unique shared question keys evaluated.
    pub n_unique: usize,
    /// Total non-empty rows parsed from baseline JSONL.
    pub raw_base_rows: usize,
    /// Total non-empty rows parsed from candidate JSONL.
    pub raw_cand_rows: usize,
    /// Duplicate baseline rows collapsed during deduplication.
    pub deduped_base_dropped: usize,
    /// Duplicate candidate rows collapsed during deduplication.
    pub deduped_cand_dropped: usize,
    /// Deduplicated baseline accuracy over shared keys.
    pub base_acc: f64,
    /// Deduplicated candidate accuracy over shared keys.
    pub cand_acc: f64,
    /// Paired accuracy change (`cand_acc - base_acc`).
    pub delta: f64,
    /// Unique items where candidate is correct and baseline is wrong.
    pub wins: usize,
    /// Unique items where baseline is correct and candidate is wrong.
    pub losses: usize,
    /// Informational paired normal z-score (`(wins - losses) / sqrt(wins + losses)`).
    pub z: f64,
    /// Configured drop threshold.
    pub max_drop: f64,
    /// Optional `z_loss` threshold if supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub z_loss: Option<f64>,
    /// Exact one-sided binomial sign-test p-value `P(X >= losses | n = wins + losses, p = 0.5)`.
    pub p_loss: f64,
    /// Significance cutoff (`p_loss <= alpha`).
    pub alpha: f64,
    /// Whether the candidate passes retention (`!(delta < -max_drop - 1e-12 && p_loss <= alpha)`).
    #[serde(rename = "pass")]
    pub passed: bool,
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Lanczos approximation for `ln(Gamma(z))`, accurate for `z > 0`.
fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    let x = z - 1.0;
    let mut sum = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        sum += c / (x + i as f64);
    }
    let t = x + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + sum.ln()
}

/// Standard normal complementary CDF `erfc(x)` for `x >= 0` using numerical quadrature-free expansion.
fn erfc_nonneg(x: f64) -> f64 {
    if x == 0.0 {
        return 1.0;
    }
    if x > 26.5 {
        return 0.0;
    }
    // Use regularized incomplete gamma: erfc(x) = Q(0.5, x^2).
    let a = 0.5_f64;
    let z = x * x;
    let ln_prefix = a * z.ln() - z - ln_gamma(a);
    if z < a + 1.0 {
        // Series expansion for P(a, z), then 1 - P(a, z).
        let mut ap = a;
        let mut term = 1.0 / a;
        let mut sum = term;
        for _ in 0..200 {
            ap += 1.0;
            term *= z / ap;
            sum += term;
            if term.abs() < sum.abs() * 1e-15 {
                break;
            }
        }
        let p = sum * ln_prefix.exp();
        (1.0 - p).clamp(0.0, 1.0)
    } else {
        // Lentz continued fraction for Q(a, z).
        let tiny = 1e-300_f64;
        let mut b = z + 1.0 - a;
        let mut c = 1.0 / tiny;
        let mut d = 1.0 / b;
        let mut h = d;
        for i in 1..=200 {
            let fi = i as f64;
            let an = -fi * (fi - a);
            b += 2.0;
            d = an * d + b;
            if d.abs() < tiny {
                d = tiny;
            }
            c = b + an / c;
            if c.abs() < tiny {
                c = tiny;
            }
            d = 1.0 / d;
            let del = d * c;
            h *= del;
            if (del - 1.0).abs() < 1e-15 {
                break;
            }
        }
        (h * ln_prefix.exp()).clamp(0.0, 1.0)
    }
}

/// Convert a one-sided z-score threshold `z_loss` into its exact normal tail probability `alpha`.
///
/// Matches Python's `0.5 * math.erfc(z_loss / math.sqrt(2.0))`.
pub fn alpha_from_z_loss(z_loss: f64) -> Result<f64, HardgroundError> {
    if !z_loss.is_finite() || z_loss < 0.0 {
        return Err(HardgroundError::InvalidInput(format!(
            "z_loss must be finite and non-negative, got {z_loss}"
        )));
    }
    Ok(0.5 * erfc_nonneg(z_loss / std::f64::consts::SQRT_2))
}

/// Compute the exact one-sided binomial sign-test p-value for `losses` out of `wins + losses`.
///
/// Returns `P(X >= losses | X ~ Binomial(wins + losses, 0.5))`, or `1.0` when `wins + losses == 0`.
pub fn sign_test_p_loss(wins: usize, losses: usize) -> f64 {
    let n = match wins.checked_add(losses) {
        Some(total) => total,
        None => return 0.0,
    };
    if n == 0 || losses == 0 {
        return 1.0;
    }
    if n <= 126 {
        // Compute exact integer binomial tail sum in u128 without overflow.
        let mut c: u128 = 1;
        let mut k = 1usize;
        let target = losses.min(n - losses);
        while k <= target {
            let num = (n - k + 1) as u128;
            let den = k as u128;
            let g1 = gcd_u128(c, den);
            let c_reduced = c / g1;
            let den_reduced = den / g1;
            let num_reduced = num / den_reduced;
            c = c_reduced * num_reduced;
            k += 1;
        }
        // `c` is now C(n, losses). Walk upward from k = losses to n.
        let mut tail: u128 = c;
        let mut cur = c;
        for step in losses..n {
            let num = (n - step) as u128;
            let den = (step + 1) as u128;
            let g = gcd_u128(cur, den);
            cur = (cur / g) * (num / (den / g));
            tail += cur;
        }
        let denom = (1u128 << n) as f64;
        return ((tail as f64) / denom).clamp(0.0, 1.0);
    }

    // For large n (> 126), sum log-space binomial probabilities cleanly without overflow.
    let ln_fact_n = ln_gamma((n + 1) as f64);
    let ln_denom = (n as f64) * std::f64::consts::LN_2;
    let mut log_terms = Vec::with_capacity(n - losses + 1);
    let mut max_log = f64::NEG_INFINITY;
    for k in losses..=n {
        let lp = ln_fact_n - ln_gamma((k + 1) as f64) - ln_gamma((n - k + 1) as f64) - ln_denom;
        if lp > max_log {
            max_log = lp;
        }
        log_terms.push(lp);
    }
    if max_log < -745.0 {
        return 0.0;
    }
    let sum_scaled: f64 = log_terms.iter().map(|&lp| (lp - max_log).exp()).sum();
    (max_log.exp() * sum_scaled).clamp(0.0, 1.0)
}

fn extract_item_key(
    row: &Value,
    line_no: usize,
    source_label: &str,
) -> Result<String, HardgroundError> {
    if let Some(q) = row.get("question").and_then(Value::as_str)
        && !q.is_empty()
    {
        return Ok(q.to_string());
    }
    for field in ["id", "task_id", "idx"] {
        if let Some(v) = row.get(field) {
            match v {
                Value::String(s) if !s.is_empty() => return Ok(s.clone()),
                Value::Number(n) => return Ok(n.to_string()),
                _ => {}
            }
        }
    }
    Err(HardgroundError::InvalidInput(format!(
        "retention row on line {} of {source_label} is missing question/id/task_id/idx key",
        line_no + 1
    )))
}

/// Parse evaluation JSONL into deduplicated `key -> correct` map (first occurrence wins).
pub fn parse_retention_rows_jsonl(
    content: &str,
    source_label: &str,
) -> Result<(BTreeMap<String, bool>, usize), HardgroundError> {
    let mut map: BTreeMap<String, bool> = BTreeMap::new();
    let mut raw_count = 0usize;
    for (line_no, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        raw_count += 1;
        let row: Value = serde_json::from_str(trimmed).map_err(|e| {
            HardgroundError::InvalidInput(format!(
                "invalid JSON on line {} of {source_label}: {e}",
                line_no + 1
            ))
        })?;
        let key = extract_item_key(&row, line_no, source_label)?;
        let correct = row.get("correct").and_then(Value::as_bool).ok_or_else(|| {
            HardgroundError::InvalidInput(format!(
                "retention row on line {} of {source_label} is missing boolean 'correct'",
                line_no + 1
            ))
        })?;
        map.entry(key).or_insert(correct);
    }
    Ok((map, raw_count))
}

fn validate_config(config: &RetentionConfig) -> Result<(), HardgroundError> {
    if !config.max_drop.is_finite() || config.max_drop < 0.0 || config.max_drop > 1.0 {
        return Err(HardgroundError::InvalidInput(format!(
            "max_drop must be finite in [0.0, 1.0], got {}",
            config.max_drop
        )));
    }
    if !config.alpha.is_finite() || config.alpha <= 0.0 || config.alpha > 1.0 {
        return Err(HardgroundError::InvalidInput(format!(
            "alpha must be finite in (0.0, 1.0], got {}",
            config.alpha
        )));
    }
    Ok(())
}

/// Evaluate paired retention from deduplicated baseline and candidate outcome maps.
pub fn evaluate_retention_pairs(
    base: &BTreeMap<String, bool>,
    cand: &BTreeMap<String, bool>,
    raw_base_rows: usize,
    raw_cand_rows: usize,
    config: &RetentionConfig,
) -> Result<RetentionReport, HardgroundError> {
    validate_config(config)?;
    let shared_keys: BTreeSet<&str> = base
        .keys()
        .filter(|k| cand.contains_key(*k))
        .map(String::as_str)
        .collect();
    if shared_keys.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "retention evals share no questions".to_string(),
        ));
    }

    let mut base_correct = 0usize;
    let mut cand_correct = 0usize;
    let mut wins = 0usize;
    let mut losses = 0usize;
    for key in &shared_keys {
        let b = base[*key];
        let c = cand[*key];
        if b {
            base_correct += 1;
        }
        if c {
            cand_correct += 1;
        }
        if c && !b {
            wins += 1;
        } else if b && !c {
            losses += 1;
        }
    }

    let n = shared_keys.len();
    let base_acc = (base_correct as f64) / (n as f64);
    let cand_acc = (cand_correct as f64) / (n as f64);
    let delta = ((wins as f64) - (losses as f64)) / (n as f64);
    let disc = wins + losses;
    let z = if disc > 0 {
        ((wins as f64) - (losses as f64)) / (disc as f64).sqrt()
    } else {
        0.0
    };
    let p_loss = sign_test_p_loss(wins, losses);
    let passed = !(delta < -config.max_drop - 1e-12 && p_loss <= config.alpha);

    Ok(RetentionReport {
        schema_version: RETENTION_REPORT_SCHEMA.to_string(),
        n_unique: n,
        raw_base_rows,
        raw_cand_rows,
        deduped_base_dropped: raw_base_rows.saturating_sub(base.len()),
        deduped_cand_dropped: raw_cand_rows.saturating_sub(cand.len()),
        base_acc,
        cand_acc,
        delta,
        wins,
        losses,
        z,
        max_drop: config.max_drop,
        z_loss: config.z_loss,
        p_loss,
        alpha: config.alpha,
        passed,
    })
}

/// Evaluate paired retention directly from baseline and candidate JSONL files.
pub fn evaluate_retention_jsonl(
    base_path: &Path,
    cand_path: &Path,
    config: &RetentionConfig,
) -> Result<RetentionReport, HardgroundError> {
    if !base_path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "baseline eval JSONL not found: {}",
            base_path.display()
        )));
    }
    if !cand_path.is_file() {
        return Err(HardgroundError::NotFound(format!(
            "candidate eval JSONL not found: {}",
            cand_path.display()
        )));
    }
    let base_raw = fs::read_to_string(base_path)?;
    let cand_raw = fs::read_to_string(cand_path)?;
    let (base_map, raw_base_rows) =
        parse_retention_rows_jsonl(&base_raw, &base_path.display().to_string())?;
    let (cand_map, raw_cand_rows) =
        parse_retention_rows_jsonl(&cand_raw, &cand_path.display().to_string())?;
    evaluate_retention_pairs(&base_map, &cand_map, raw_base_rows, raw_cand_rows, config)
}

/// Multi-task paired retention battery report aggregating per-task sign-test evaluations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetentionBatteryReport {
    /// Schema identifier (`hardground.retention_battery.v1`).
    pub schema_version: String,
    /// Whether every task in the battery passed retention.
    #[serde(rename = "pass")]
    pub passed: bool,
    /// Per-task retention reports keyed by task name in sorted order.
    pub tasks: BTreeMap<String, RetentionReport>,
    /// Names of tasks vetoed by the retention gate (sorted).
    pub vetoed_tasks: Vec<String>,
}

/// Evaluate paired retention across multiple `(task_name, base_jsonl, cand_jsonl)` entries.
pub fn evaluate_retention_battery(
    pairs: &[(String, PathBuf, PathBuf)],
    config: &RetentionConfig,
) -> Result<RetentionBatteryReport, HardgroundError> {
    if pairs.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "retention battery requires at least one task pair".to_string(),
        ));
    }
    validate_config(config)?;
    let mut tasks = BTreeMap::new();
    for (task_name, base_path, cand_path) in pairs {
        if task_name.trim().is_empty() {
            return Err(HardgroundError::InvalidInput(
                "retention battery task name must be non-empty".to_string(),
            ));
        }
        let report = evaluate_retention_jsonl(base_path, cand_path, config)?;
        if tasks.insert(task_name.clone(), report).is_some() {
            return Err(HardgroundError::InvalidInput(format!(
                "duplicate task name '{task_name}' in retention battery"
            )));
        }
    }
    let vetoed_tasks: Vec<String> = tasks
        .iter()
        .filter(|(_, r)| !r.passed)
        .map(|(name, _)| name.clone())
        .collect();
    let passed = vetoed_tasks.is_empty();
    Ok(RetentionBatteryReport {
        schema_version: RETENTION_BATTERY_SCHEMA.to_string(),
        passed,
        tasks,
        vetoed_tasks,
    })
}
