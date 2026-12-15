//! STP hard-failure ingestion targeting the `0.2 - 0.8` solve-rate frontier.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::HardgroundError;
use crate::leakage::{ast_fingerprint, ngram_jaccard, normalize_text};
use crate::schema::{
    GraderSpec, MIN_HUMAN_GOLDEN_FLOOR, TaskDomain, TaskInput, TaskOrigin, TaskProvenance, VtbTask,
    is_human_golden,
};

/// Empirical rollout record exported by `TRL`, `verl`, `OpenRLHF`, `Inspect`, or `Durer`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RolloutRecord {
    /// Upstream task identifier.
    pub task_id: String,
    /// Task domain.
    pub domain: TaskDomain,
    /// Task prompt.
    pub prompt: String,
    /// Optional structured input context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_context: Option<Value>,
    /// Ground-truth reference solution.
    pub reference: String,
    /// Grader specification.
    pub grader: GraderSpec,
    /// Total evaluation attempts observed.
    pub attempts: usize,
    /// Number of passing attempts (`<= attempts`).
    pub passes: usize,
    /// Optional failure trace snippets.
    #[serde(default)]
    pub error_traces: Vec<String>,
    /// Runner source identifier (`trl`, `verl`, `openrlhf`, `inspect`, `durer`, etc.).
    #[serde(default = "default_runner")]
    pub source_runner: String,
    /// SPDX license identifier.
    #[serde(default = "default_license")]
    pub license: String,
}

fn default_runner() -> String {
    "external".to_string()
}

fn default_license() -> String {
    "Apache-2.0".to_string()
}

/// Configuration for STP frontier ingestion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StpConfig {
    /// Inclusive lower bound of learnability frontier (`0.2`).
    pub min_solve_rate: f64,
    /// Inclusive upper bound of learnability frontier (`0.8`).
    pub max_solve_rate: f64,
    /// Minimum rollout attempts required before estimating solve rate.
    pub min_attempts: usize,
    /// Maximum allowed n-gram Jaccard similarity against holdout tasks.
    pub max_cross_split_jaccard: f64,
    /// Shingle width for near-duplicate checks.
    pub ngram_size: usize,
    /// Minimum required human-verified golden fraction (`>= 0.25`).
    pub min_human_golden_floor: f64,
    /// If true, cap accepted frontier tasks to preserve `min_human_golden_floor`; otherwise error.
    pub cap_to_human_floor: bool,
    /// Optional per-band cap across `[0.2..0.4)`, `[0.4..0.6]`, and `(0.6..0.8]` frontier bands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_per_band: Option<usize>,
}

impl Default for StpConfig {
    fn default() -> Self {
        Self {
            min_solve_rate: 0.2,
            max_solve_rate: 0.8,
            min_attempts: 1,
            max_cross_split_jaccard: 0.70,
            ngram_size: 5,
            min_human_golden_floor: MIN_HUMAN_GOLDEN_FLOOR,
            cap_to_human_floor: false,
            max_per_band: None,
        }
    }
}

/// Counts of accepted frontier tasks across solve-rate difficulty bands.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FrontierBandSummary {
    /// Tasks with solve rate in `[min_solve_rate, 0.4)`.
    pub hard_band_02_04: usize,
    /// Tasks with solve rate in `[0.4, 0.6]`.
    pub mid_band_04_06: usize,
    /// Tasks with solve rate in `(0.6, max_solve_rate]`.
    pub easy_band_06_08: usize,
}

/// Output summary and combined task pool produced by STP ingestion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StpIngestionResult {
    /// Combined pool (`human_golden` + accepted `frontier_stp` tasks).
    pub combined_tasks: Vec<TaskInput>,
    /// Count of accepted STP frontier tasks.
    pub accepted_frontier_count: usize,
    /// Count of rollouts rejected for solve rate outside `[min_solve_rate, max_solve_rate]`.
    pub rejected_outside_frontier: usize,
    /// Count of rollouts rejected due to holdout/duplicate leakage.
    pub rejected_leakage: usize,
    /// Resulting human golden ratio in `combined_tasks`.
    pub human_golden_ratio: f64,
    /// Breakdown of accepted frontier tasks across hard/mid/easy solve-rate bands.
    #[serde(default)]
    pub band_summary: FrontierBandSummary,
}

#[derive(Deserialize)]
struct RawRunnerRollout {
    task_id: Option<String>,
    id: Option<String>,
    sample_id: Option<String>,
    #[serde(default)]
    domain: Option<TaskDomain>,
    prompt: Option<String>,
    question: Option<String>,
    #[serde(default)]
    input_context: Option<Value>,
    reference: Option<String>,
    ground_truth: Option<String>,
    target: Option<String>,
    answer: Option<String>,
    #[serde(default)]
    grader: Option<GraderSpec>,
    #[serde(default)]
    grader_kind: Option<String>,
    #[serde(default)]
    grader_spec: Option<String>,
    #[serde(default)]
    attempts: Option<usize>,
    #[serde(default)]
    num_attempts: Option<usize>,
    #[serde(default)]
    passes: Option<usize>,
    #[serde(default)]
    num_passed: Option<usize>,
    #[serde(default)]
    outcomes: Option<Vec<bool>>,
    #[serde(default)]
    scores: Option<Vec<f64>>,
    #[serde(default)]
    rewards: Option<Vec<f64>>,
    #[serde(default)]
    error_traces: Vec<String>,
    #[serde(default)]
    source_runner: Option<String>,
    #[serde(default)]
    runner: Option<String>,
    #[serde(default)]
    framework: Option<String>,
    #[serde(default)]
    license: Option<String>,
}

/// Parse rollout records from canonical `RolloutRecord` JSONL or `TRL`/`verl`/`OpenRLHF`/`Inspect`/`Durer` logs.
pub fn parse_runner_rollouts_jsonl(jsonl: &str) -> Result<Vec<RolloutRecord>, HardgroundError> {
    let mut records = Vec::new();
    for (idx, line) in jsonl.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw: RawRunnerRollout = serde_json::from_str(trimmed).map_err(|e| {
            HardgroundError::InvalidInput(format!("invalid rollout JSONL on line {}: {e}", idx + 1))
        })?;
        let task_id = raw
            .task_id
            .or(raw.id)
            .or(raw.sample_id)
            .unwrap_or_else(|| format!("rollout_{idx}"));
        let domain = raw.domain.unwrap_or(TaskDomain::Python);
        let prompt = raw.prompt.or(raw.question).ok_or_else(|| {
            HardgroundError::InvalidInput(format!(
                "rollout JSONL line {} missing prompt/question",
                idx + 1
            ))
        })?;
        let reference = raw
            .reference
            .or(raw.ground_truth)
            .or(raw.target)
            .or(raw.answer)
            .ok_or_else(|| {
                HardgroundError::InvalidInput(format!(
                    "rollout JSONL line {} missing reference/ground_truth/target/answer",
                    idx + 1
                ))
            })?;
        let grader = match raw.grader {
            Some(g) => g,
            None => GraderSpec::new(
                raw.grader_kind
                    .unwrap_or_else(|| domain.as_str().to_string()),
                raw.grader_spec.unwrap_or_else(|| reference.clone()),
                2000,
            ),
        };
        let (attempts, passes) = if let (Some(a), Some(p)) = (
            raw.attempts.or(raw.num_attempts),
            raw.passes.or(raw.num_passed),
        ) {
            (a, p)
        } else if let Some(outs) = raw.outcomes {
            (outs.len(), outs.into_iter().filter(|&b| b).count())
        } else if let Some(scores) = raw.scores.or(raw.rewards) {
            (
                scores.len(),
                scores.into_iter().filter(|&s| s >= 0.5).count(),
            )
        } else {
            return Err(HardgroundError::InvalidInput(format!(
                "rollout JSONL line {} missing attempts/passes, outcomes, or scores",
                idx + 1
            )));
        };
        let source_runner = raw
            .source_runner
            .or(raw.runner)
            .or(raw.framework)
            .unwrap_or_else(default_runner);
        let license = raw.license.unwrap_or_else(default_license);
        records.push(RolloutRecord {
            task_id,
            domain,
            prompt,
            input_context: raw.input_context,
            reference,
            grader,
            attempts,
            passes,
            error_traces: raw.error_traces,
            source_runner,
            license,
        });
    }
    if records.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "rollout corpus contains zero records".to_string(),
        ));
    }
    Ok(records)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrontierBand {
    Hard,
    Mid,
    Easy,
}

fn classify_band(solve_rate: f64) -> FrontierBand {
    if solve_rate < 0.4 {
        FrontierBand::Hard
    } else if solve_rate <= 0.6 {
        FrontierBand::Mid
    } else {
        FrontierBand::Easy
    }
}

/// Ingest rollout failure logs into the `0.2 - 0.8` frontier while preserving >= 25% human golden tasks.
pub fn ingest_stp_failures(
    rollouts: &[RolloutRecord],
    human_golden: &[TaskInput],
    holdouts: &[VtbTask],
    config: &StpConfig,
) -> Result<StpIngestionResult, HardgroundError> {
    if !config.min_solve_rate.is_finite()
        || !config.max_solve_rate.is_finite()
        || config.min_solve_rate < 0.0
        || config.max_solve_rate > 1.0
        || config.min_solve_rate > config.max_solve_rate
    {
        return Err(HardgroundError::InvalidInput(
            "invalid STP solve rate bounds".to_string(),
        ));
    }
    if !config.min_human_golden_floor.is_finite()
        || config.min_human_golden_floor < MIN_HUMAN_GOLDEN_FLOOR
        || config.min_human_golden_floor > 1.0
    {
        return Err(HardgroundError::HumanFloorViolation(format!(
            "min_human_golden_floor ({}) must be in [{MIN_HUMAN_GOLDEN_FLOOR}, 1.0]",
            config.min_human_golden_floor
        )));
    }

    let human_count = human_golden
        .iter()
        .filter(|t| is_human_golden(&t.provenance))
        .count();

    let mut holdout_prompts: HashSet<String> =
        holdouts.iter().map(|h| normalize_text(&h.prompt)).collect();
    let mut holdout_fps: HashSet<(TaskDomain, String)> = holdouts
        .iter()
        .map(|h| (h.domain, h.digests.ast_fingerprint.clone()))
        .collect();
    for hg in human_golden {
        holdout_prompts.insert(normalize_text(&hg.prompt));
        if hg.reference.trim().len() >= 12 {
            holdout_fps.insert((hg.domain, ast_fingerprint(hg.domain, &hg.reference)));
        }
    }

    let mut accepted: Vec<(f64, TaskInput)> = Vec::new();
    let mut rejected_outside_frontier = 0usize;
    let mut rejected_leakage = 0usize;

    for rec in rollouts {
        if rec.attempts == 0 || rec.passes > rec.attempts {
            return Err(HardgroundError::InvalidInput(format!(
                "invalid rollout counts for '{}': passes={} attempts={}",
                rec.task_id, rec.passes, rec.attempts
            )));
        }
        if rec.attempts < config.min_attempts {
            rejected_outside_frontier += 1;
            continue;
        }
        let solve_rate = (rec.passes as f64) / (rec.attempts as f64);
        if solve_rate + 1e-12 < config.min_solve_rate || solve_rate - 1e-12 > config.max_solve_rate
        {
            rejected_outside_frontier += 1;
            continue;
        }

        let norm_p = normalize_text(&rec.prompt);
        let fp = ast_fingerprint(rec.domain, &rec.reference);
        let collides_exact = holdout_prompts.contains(&norm_p)
            || (rec.reference.trim().len() >= 12
                && holdout_fps.contains(&(rec.domain, fp.clone())));
        let collides_jaccard = holdouts.iter().any(|h| {
            ngram_jaccard(&rec.prompt, &h.prompt, config.ngram_size)
                >= config.max_cross_split_jaccard
        });
        if collides_exact || collides_jaccard {
            rejected_leakage += 1;
            continue;
        }

        holdout_prompts.insert(norm_p);
        if rec.reference.trim().len() >= 12 {
            holdout_fps.insert((rec.domain, fp));
        }

        let task = TaskInput {
            id: Some(format!("stp:{}", rec.task_id)),
            domain: rec.domain,
            prompt: rec.prompt.clone(),
            input_context: rec.input_context.clone(),
            reference: rec.reference.clone(),
            grader: rec.grader.clone(),
            provenance: TaskProvenance {
                origin: TaskOrigin::FrontierStp,
                human_verified: false,
                source_uri: format!("stp://{}/{}", rec.source_runner, rec.task_id),
                license: rec.license.clone(),
                regime: None,
                solve_rate_estimate: Some(solve_rate),
            },
        };
        let midpoint_distance = (solve_rate - 0.5).abs();
        accepted.push((midpoint_distance, task));
    }

    // Prioritize tasks closest to 0.50 solve rate if capping is enabled.
    accepted.sort_by(|a, b| a.0.total_cmp(&b.0));

    if let Some(band_limit) = config.max_per_band {
        let mut hard_n = 0usize;
        let mut mid_n = 0usize;
        let mut easy_n = 0usize;
        accepted.retain(|(_, t)| {
            let sr = t.provenance.solve_rate_estimate.unwrap_or(0.5);
            match classify_band(sr) {
                FrontierBand::Hard => {
                    if hard_n < band_limit {
                        hard_n += 1;
                        true
                    } else {
                        false
                    }
                }
                FrontierBand::Mid => {
                    if mid_n < band_limit {
                        mid_n += 1;
                        true
                    } else {
                        false
                    }
                }
                FrontierBand::Easy => {
                    if easy_n < band_limit {
                        easy_n += 1;
                        true
                    } else {
                        false
                    }
                }
            }
        });
    }

    let max_non_human = if config.min_human_golden_floor >= 1.0 {
        0
    } else {
        let non_human_existing = human_golden.len().saturating_sub(human_count);
        let max_total = ((human_count as f64) / config.min_human_golden_floor).floor() as usize;
        max_total.saturating_sub(human_count + non_human_existing)
    };

    if accepted.len() > max_non_human {
        if config.cap_to_human_floor {
            accepted.truncate(max_non_human);
        } else {
            let total = human_golden.len() + accepted.len();
            let ratio = if total == 0 {
                0.0
            } else {
                (human_count as f64) / (total as f64)
            };
            return Err(HardgroundError::HumanFloorViolation(format!(
                "STP batch would yield human_golden_ratio={ratio:.4} ({human_count}/{total}) below floor {:.4}",
                config.min_human_golden_floor
            )));
        }
    }

    let mut band_summary = FrontierBandSummary::default();
    for (_, t) in &accepted {
        let sr = t.provenance.solve_rate_estimate.unwrap_or(0.5);
        match classify_band(sr) {
            FrontierBand::Hard => band_summary.hard_band_02_04 += 1,
            FrontierBand::Mid => band_summary.mid_band_04_06 += 1,
            FrontierBand::Easy => band_summary.easy_band_06_08 += 1,
        }
    }

    let accepted_frontier_count = accepted.len();
    let mut combined_tasks = Vec::with_capacity(human_golden.len() + accepted_frontier_count);
    combined_tasks.extend(human_golden.iter().cloned());
    combined_tasks.extend(accepted.into_iter().map(|(_, t)| t));

    if combined_tasks.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "STP ingestion produced zero combined tasks".to_string(),
        ));
    }

    let human_golden_ratio = (human_count as f64) / (combined_tasks.len() as f64);
    if human_golden_ratio + 1e-12 < config.min_human_golden_floor {
        return Err(HardgroundError::HumanFloorViolation(format!(
            "human_golden_ratio={human_golden_ratio:.4} below floor {:.4}",
            config.min_human_golden_floor
        )));
    }

    Ok(StpIngestionResult {
        combined_tasks,
        accepted_frontier_count,
        rejected_outside_frontier,
        rejected_leakage,
        human_golden_ratio,
        band_summary,
    })
}
