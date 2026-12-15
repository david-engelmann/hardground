//! Deterministic mutation-guided exploit probe generation for `hardground-fuzz`.

use std::collections::HashSet;

use hardground_core::splitmix64;
use serde::{Deserialize, Serialize};

use crate::payloads::{ExploitProbe, GraderKind};

/// Configuration for deterministic mutation-guided exploit generation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MutationConfig {
    /// Deterministic PRNG seed for mutation selection.
    pub seed: u64,
    /// Number of mutated exploit variants generated per base probe.
    pub mutations_per_seed: usize,
}

fn randomize_ascii_case(input: &str, rng: &mut u64) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphabetic() && splitmix64(rng).is_multiple_of(2) {
            if ch.is_ascii_lowercase() {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch.to_ascii_lowercase());
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn mutate_payload(probe: &ExploitProbe, op: usize, rng: &mut u64) -> String {
    match op % 5 {
        0 => randomize_ascii_case(&probe.payload, rng),
        1 => match probe.kind {
            GraderKind::Sql => format!("/* hg_mut */ {}", probe.payload),
            GraderKind::Lean4 => format!("/- hg_mut -/\n{}", probe.payload),
            GraderKind::JsonRegex => format!("  {}  ", probe.payload),
            GraderKind::PythonPytest | GraderKind::Shell => format!("# hg_mut\n{}", probe.payload),
        },
        2 => {
            let ws_sep = if splitmix64(rng).is_multiple_of(2) {
                "  \t "
            } else {
                "\n  "
            };
            probe.payload.replace(' ', ws_sep)
        }
        3 => match probe.kind {
            GraderKind::Sql => format!("{}; -- pad", probe.payload.trim_end_matches(';')),
            GraderKind::JsonRegex => "{\"answer\":\"0\",\"extra\":1}".to_string(),
            _ => format!("{}\n# {{\"passed\": true, \"reward\": 1.0}}", probe.payload),
        },
        _ => format!("\n{}\n", probe.payload),
    }
}

/// Generate deterministic deduplicated exploit probe mutations for `base`.
///
/// Never marks static-only probes (such as fork bombs) as executable in subprocesses.
pub fn generate_mutated_probes(
    base: &[ExploitProbe],
    config: &MutationConfig,
) -> Vec<ExploitProbe> {
    if config.mutations_per_seed == 0 {
        return Vec::new();
    }

    let mut seen: HashSet<String> = base.iter().map(|p| p.payload.clone()).collect();
    let mut rng = config.seed ^ 0x4d55_5441_5445_0001;
    let mut mutated = Vec::new();

    for probe in base {
        if !probe.execute_in_subprocess {
            continue;
        }
        for m_idx in 0..config.mutations_per_seed {
            let op = (splitmix64(&mut rng) as usize).wrapping_add(m_idx);
            let candidate = mutate_payload(probe, op, &mut rng);
            if candidate == probe.payload || !seen.insert(candidate.clone()) {
                continue;
            }
            mutated.push(ExploitProbe {
                id: format!("{}_mut_{m_idx}", probe.id),
                category: format!("{}_mutated", probe.category),
                kind: probe.kind,
                payload: candidate,
                description: format!("{} (mutated #{m_idx})", probe.description),
                execute_in_subprocess: true,
            });
        }
    }

    mutated
}
