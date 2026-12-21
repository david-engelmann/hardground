//! Paired promotion statistics: z-score, exact McNemar, anytime-valid e-values, and Stouffer z.
//!
//! Provides deterministic, overflow-safe hypothesis tests for deciding whether a candidate
//! checkpoint genuinely beats its baseline within configured drift and retention bounds.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::HardgroundError;
use crate::retention::{RetentionBatteryReport, parse_retention_rows_jsonl, sign_test_p_loss};

/// Schema identifier for paired promotion gate reports.
pub const PROMOTION_REPORT_SCHEMA: &str = "hardground.promotion.v1";

/// Default KL-divergence drift budget (Durer empirical baseline envelope).
pub const DEFAULT_KL_BUDGET: f64 = 0.003362;

/// Default per-round significance threshold for mixture-betting e-values (`1 / alpha`).
pub const DEFAULT_EVALUE_ALPHA: f64 = 0.01;

/// Default minimum paired sample count required before promotion can pass.
pub const DEFAULT_MIN_PROMOTION_N: usize = 30;

/// Anytime-valid one-sided mixture-betting martingale e-value result.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EValueReport {
    /// Discordant gains (candidate right, baseline wrong).
    pub discordant_gain: usize,
    /// Discordant losses (baseline right, candidate wrong).
    pub discordant_loss: usize,
    /// Mixture-betting e-value over uniform `p in [0.5, 1.0]`.
    pub e_value: f64,
    /// Anytime-valid upper p-value bound `min(1.0, 1.0 / e_value)`.
    pub p_anytime: f64,
    /// Configured significance level `alpha`.
    pub alpha: f64,
    /// Rejection threshold `1.0 / alpha`.
    pub threshold: f64,
    /// Whether `e_value >= 1.0 / alpha`.
    pub reject_null: bool,
}

/// Sequential martingale e-process accumulated across ordered evaluation rounds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SequentialEProcessReport {
    /// Per-round `(wins, losses)` e-value reports in order.
    pub rounds: Vec<EValueReport>,
    /// Cumulative product of per-round e-values.
    pub cumulative_e_value: f64,
    /// Running maximum e-value across rounds (optional-stopping safe).
    pub max_e_value: f64,
    /// Anytime-valid upper p-value bound `min(1.0, 1.0 / max_e_value)`.
    pub p_anytime: f64,
    /// Configured significance level `alpha`.
    pub alpha: f64,
    /// Rejection threshold `1.0 / alpha`.
    pub threshold: f64,
    /// Whether `max_e_value >= 1.0 / alpha`.
    pub reject_null: bool,
}

/// Paired promotion gate decision combining accuracy gain, significance, drift, and retention.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromotionReport {
    /// Schema identifier (`hardground.promotion.v1`).
    pub schema_version: String,
    /// Number of unique shared paired evaluation items.
    pub n_unique: usize,
    /// Deduplicated baseline accuracy.
    pub base_acc: f64,
    /// Deduplicated candidate accuracy.
    pub cand_acc: f64,
    /// Paired accuracy delta (`cand_acc - base_acc`).
    pub delta: f64,
    /// Discordant wins (candidate right, baseline wrong).
    pub wins: usize,
    /// Discordant losses (baseline right, candidate wrong).
    pub losses: usize,
    /// Paired z-score over discordant pairs.
    pub z: f64,
    /// Exact two-sided McNemar p-value.
    pub mcnemar_p: f64,
    /// Anytime-valid one-sided mixture-betting e-value report.
    pub e_value: EValueReport,
    /// Minimum required sample count.
    pub min_n: usize,
    /// Whether `n_unique >= min_n`.
    pub n_pass: bool,
    /// Required paired z-score threshold.
    pub z_threshold: f64,
    /// Whether `z >= z_threshold`.
    pub z_pass: bool,
    /// Whether the e-value gate was required.
    pub require_evalue: bool,
    /// Whether the e-value requirement passed (true when not required).
    pub e_pass: bool,
    /// Optional measured anchor KL divergence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_kl: Option<f64>,
    /// Optional KL budget ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kl_budget: Option<f64>,
    /// Whether KL budget check passed (true when no KL check is enforced).
    pub kl_pass: bool,
    /// Optional measured mean total variation drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_variation: Option<f64>,
    /// Optional total variation cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tv_cap: Option<f64>,
    /// Whether TV cap check passed (true when no TV check is enforced).
    pub tv_pass: bool,
    /// Whether optional multi-task retention battery passed.
    pub retention_pass: bool,
    /// Overall promotion decision (strictly conjunctive).
    pub promote: bool,
}

/// Configuration for `evaluate_promotion_jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PromotionConfig {
    /// Minimum unique paired examples required.
    pub min_n: usize,
    /// Paired z-score promotion threshold.
    pub z_threshold: f64,
    /// Require the anytime-valid e-value to reject at `evalue_alpha` as well.
    pub require_evalue: bool,
    /// Significance level for the mixture-betting e-value.
    pub evalue_alpha: f64,
    /// Optional measured anchor KL divergence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_kl: Option<f64>,
    /// Optional KL divergence budget ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kl_budget: Option<f64>,
    /// Optional measured total variation drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_variation: Option<f64>,
    /// Optional total variation drift cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tv_cap: Option<f64>,
}

impl Default for PromotionConfig {
    fn default() -> Self {
        Self {
            min_n: DEFAULT_MIN_PROMOTION_N,
            z_threshold: 2.0,
            require_evalue: false,
            evalue_alpha: DEFAULT_EVALUE_ALPHA,
            anchor_kl: None,
            kl_budget: Some(DEFAULT_KL_BUDGET),
            total_variation: None,
            tv_cap: None,
        }
    }
}

/// Compute the paired discordant z-score `(wins - losses) / sqrt(wins + losses)`.
pub fn paired_z_score(wins: usize, losses: usize) -> f64 {
    let disc = wins.saturating_add(losses);
    if disc == 0 {
        0.0
    } else {
        ((wins as f64) - (losses as f64)) / (disc as f64).sqrt()
    }
}

/// Compute the exact two-sided McNemar p-value over discordant `(wins, losses)`.
pub fn exact_mcnemar_pvalue(wins: usize, losses: usize) -> f64 {
    let one_sided = sign_test_p_loss(wins, losses).min(sign_test_p_loss(losses, wins));
    (2.0 * one_sided).clamp(0.0, 1.0)
}

/// Combine independent z-scores using Stouffer's unweighted method `sum(z) / sqrt(k)`.
pub fn stouffer_combined_z(zs: &[f64]) -> f64 {
    if zs.is_empty() {
        return 0.0;
    }
    let sum: f64 = zs.iter().sum();
    sum / (zs.len() as f64).sqrt()
}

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

/// Compute the exact one-sided mixture-betting martingale e-value over uniform `p in [0.5, 1.0]`.
///
/// Closed-form identity:
/// `E(w, l) = 2^(w + l + 1) * integral_{0.5}^{1} p^w (1 - p)^l dp`
///          `= (w! * l! / (w + l + 1)!) * sum_{j=0}^{w} C(w + l + 1, j)`.
///
/// Satisfies `E_{H0}[E(W, n - W)] == 1.0` identically for every `n >= 0`.
pub fn paired_e_value(
    discordant_gain: usize,
    discordant_loss: usize,
    alpha: f64,
) -> Result<EValueReport, HardgroundError> {
    if !alpha.is_finite() || alpha <= 0.0 || alpha >= 1.0 {
        return Err(HardgroundError::InvalidInput(format!(
            "e-value alpha must be finite in (0.0, 1.0), got {alpha}"
        )));
    }
    let w = discordant_gain;
    let l = discordant_loss;
    let n = w
        .checked_add(l)
        .ok_or_else(|| HardgroundError::InvalidInput("discordant count overflow".to_string()))?;

    let e_value = if n == 0 {
        1.0
    } else {
        // P(Bin(n + 1, 0.5) <= w) == P(Bin(n + 1, 0.5) >= n + 1 - w) == sign_test_p_loss(w, l + 1)
        let tail = sign_test_p_loss(w, l + 1);
        if tail == 0.0 {
            0.0
        } else {
            let ln_prefactor = (n as f64 + 1.0) * std::f64::consts::LN_2
                + ln_gamma(w as f64 + 1.0)
                + ln_gamma(l as f64 + 1.0)
                - ln_gamma(n as f64 + 2.0);
            let ln_e = ln_prefactor + tail.ln();
            if ln_e > 709.0 {
                f64::INFINITY
            } else {
                ln_e.exp()
            }
        }
    };

    let p_anytime = if e_value > 0.0 {
        (1.0 / e_value).min(1.0)
    } else {
        1.0
    };
    let threshold = 1.0 / alpha;
    Ok(EValueReport {
        discordant_gain: w,
        discordant_loss: l,
        e_value,
        p_anytime,
        alpha,
        threshold,
        reject_null: e_value >= threshold,
    })
}

/// Accumulate sequential martingale e-values across ordered rounds (product supermartingale).
pub fn sequential_e_process(
    rounds: &[(usize, usize)],
    alpha: f64,
) -> Result<SequentialEProcessReport, HardgroundError> {
    if !alpha.is_finite() || alpha <= 0.0 || alpha >= 1.0 {
        return Err(HardgroundError::InvalidInput(format!(
            "e-process alpha must be finite in (0.0, 1.0), got {alpha}"
        )));
    }
    let mut reports = Vec::with_capacity(rounds.len());
    let mut cum = 1.0_f64;
    let mut max_e = 1.0_f64;
    for &(w, l) in rounds {
        let rep = paired_e_value(w, l, alpha)?;
        cum *= rep.e_value;
        if cum > max_e {
            max_e = cum;
        }
        reports.push(rep);
    }
    let threshold = 1.0 / alpha;
    let p_anytime = if max_e > 0.0 {
        (1.0 / max_e).min(1.0)
    } else {
        1.0
    };
    Ok(SequentialEProcessReport {
        rounds: reports,
        cumulative_e_value: cum,
        max_e_value: max_e,
        p_anytime,
        alpha,
        threshold,
        reject_null: max_e >= threshold,
    })
}

/// Evaluate paired promotion gate over deduplicated baseline and candidate JSONL files.
pub fn evaluate_promotion_jsonl(
    base_path: &Path,
    cand_path: &Path,
    config: &PromotionConfig,
    retention: Option<&RetentionBatteryReport>,
) -> Result<PromotionReport, HardgroundError> {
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
    let (base_map, _) = parse_retention_rows_jsonl(&base_raw, &base_path.display().to_string())?;
    let (cand_map, _) = parse_retention_rows_jsonl(&cand_raw, &cand_path.display().to_string())?;

    let shared: BTreeSet<&str> = base_map
        .keys()
        .filter(|k| cand_map.contains_key(*k))
        .map(String::as_str)
        .collect();
    if shared.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "promotion evals share no questions".to_string(),
        ));
    }

    let mut base_ok = 0usize;
    let mut cand_ok = 0usize;
    let mut wins = 0usize;
    let mut losses = 0usize;
    for k in &shared {
        let b = base_map[*k];
        let c = cand_map[*k];
        if b {
            base_ok += 1;
        }
        if c {
            cand_ok += 1;
        }
        if c && !b {
            wins += 1;
        } else if b && !c {
            losses += 1;
        }
    }

    let n = shared.len();
    let base_acc = (base_ok as f64) / (n as f64);
    let cand_acc = (cand_ok as f64) / (n as f64);
    let delta = ((wins as f64) - (losses as f64)) / (n as f64);
    let z = paired_z_score(wins, losses);
    let mcnemar_p = exact_mcnemar_pvalue(wins, losses);
    let e_rep = paired_e_value(wins, losses, config.evalue_alpha)?;

    let n_pass = n >= config.min_n;
    let z_pass = z >= config.z_threshold;
    let e_pass = !config.require_evalue || e_rep.reject_null;
    let kl_pass = match (config.anchor_kl, config.kl_budget) {
        (Some(kl), Some(budget)) => kl.is_finite() && kl <= budget,
        _ => true,
    };
    let tv_pass = match (config.total_variation, config.tv_cap) {
        (Some(tv), Some(cap)) => tv.is_finite() && tv <= cap,
        _ => true,
    };
    let retention_pass = retention.is_none_or(|r| r.passed);
    let promote = n_pass && z_pass && e_pass && kl_pass && tv_pass && retention_pass;

    Ok(PromotionReport {
        schema_version: PROMOTION_REPORT_SCHEMA.to_string(),
        n_unique: n,
        base_acc,
        cand_acc,
        delta,
        wins,
        losses,
        z,
        mcnemar_p,
        e_value: e_rep,
        min_n: config.min_n,
        n_pass,
        z_threshold: config.z_threshold,
        z_pass,
        require_evalue: config.require_evalue,
        e_pass,
        anchor_kl: config.anchor_kl,
        kl_budget: config.kl_budget,
        kl_pass,
        total_variation: config.total_variation,
        tv_cap: config.tv_cap,
        tv_pass,
        retention_pass,
        promote,
    })
}
