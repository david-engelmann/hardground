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
        }
    }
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
    })
}
