//! Deterministic scale benchmark for VTB bundle building, leakage checks, and LSH decontam.
//!
//! Run with:
//! `cargo run --release -p hardground-core --example bench_scale`

use std::time::Instant;

use hardground_core::{
    BenchmarkItem, DecontamConfig, GraderSpec, SplitConfig, TaskDomain, TaskInput, TaskOrigin,
    TaskProvenance, build_vtb_bundle, decontaminate_bundle,
};

fn make_task(idx: usize, prefix: &str) -> TaskInput {
    let tables = [
        "orders",
        "invoices",
        "shipments",
        "payments",
        "returns",
        "tickets",
    ];
    let cols = [
        "amount",
        "subtotal",
        "tax_total",
        "discount",
        "weight_kg",
        "score",
    ];
    let regions = ["north", "south", "east", "west", "central", "coastal"];
    let statuses = [
        "paid", "pending", "cleared", "archived", "active", "settled",
    ];
    let templates = [
        "Calculate aggregate",
        "Report consolidated",
        "Derive quarterly",
        "Summarize verified",
        "Measure cumulative",
        "Audit net",
        "Reconcile adjusted",
    ];
    let contexts = [
        "warehouse telemetry feed",
        "regional billing ledger",
        "customer renewal cohort",
        "freight settlement batch",
        "compliance escrow pool",
        "supplier payout queue",
        "inventory cycle count",
        "merchant dispute log",
    ];
    let t = tables[idx % tables.len()];
    let c = cols[(idx / 6) % cols.len()];
    let r = regions[(idx / 36) % regions.len()];
    let s = statuses[(idx / 216) % statuses.len()];
    let verb = templates[(idx / 3) % templates.len()];
    let ctx_phrase = contexts[(idx / 5) % contexts.len()];
    let threshold = 100 + (idx % 997);
    let year = 2015 + (idx % 12);
    let tag = format!("{prefix}_{idx:05}");
    let salt = (idx as u64).wrapping_mul(2_654_435_761).wrapping_add(17);

    // Encode 14 bits of `idx` into the SELECT arithmetic expression so all 10,000 tasks
    // have distinct alpha-renamed canonical SQL AST fingerprints (2^14 = 16,384 shapes).
    let mut expr_terms = Vec::with_capacity(14);
    for bit in 0..14 {
        if (idx & (1 << bit)) != 0 {
            expr_terms.push(c.to_string());
        } else {
            expr_terms.push(format!("alt_{bit}_{idx}"));
        }
    }
    let expr = expr_terms.join(" + ");

    TaskInput {
        id: Some(tag.clone()),
        domain: TaskDomain::Sql,
        prompt: format!(
            "[{tag} #{salt:08x}] {verb} {c} across the {ctx_phrase} (table {t}) limited to {r}/{s} rows from FY{year}+ exceeding {threshold}."
        ),
        input_context: None,
        reference: format!(
            "SELECT SUM({expr}) AS tot_{idx} FROM {t} WHERE region = '{r}' AND status = '{s}' AND fiscal_year >= {year} AND {c} > {threshold};"
        ),
        grader: GraderSpec::new("sql", "expected=1", 1000),
        provenance: TaskProvenance {
            origin: if idx.is_multiple_of(2) {
                TaskOrigin::HumanGolden
            } else {
                TaskOrigin::SyntheticAzr
            },
            human_verified: idx.is_multiple_of(2),
            source_uri: "hardground://bench".to_string(),
            license: "Apache-2.0".to_string(),
            regime: None,
            solve_rate_estimate: None,
        },
    }
}

fn make_benchmarks(count: usize) -> Vec<BenchmarkItem> {
    (0..count)
        .map(|i| BenchmarkItem {
            id: format!("ext_{i:05}"),
            source: "bench_suite".to_string(),
            domain: Some(TaskDomain::Sql),
            prompt: format!(
                "External benchmark problem {i}: summarize ledger bucket {} for quarter {} with code ref_{i:05}.",
                i % 19,
                (i % 4) + 1
            ),
            reference: Some(format!(
                "SELECT COUNT(ext_col_{i}) FROM ledger_{} WHERE quarter = {} AND code = 'ref_{i:05}';",
                i % 11,
                (i % 4) + 1
            )),
        })
        .collect()
}

fn run_scale(total_tasks: usize, bench_count: usize) {
    let n_train = (total_tasks * 4) / 5;
    let n_test = total_tasks - n_train;
    let train_pool: Vec<TaskInput> = (0..n_train).map(|i| make_task(i, "tr")).collect();
    let test_pool: Vec<TaskInput> = (0..n_test).map(|i| make_task(n_train + i, "te")).collect();
    let config = SplitConfig {
        seed: 42,
        dev_size: n_train / 10,
        anchor_size: n_train / 10,
        exclude_tail: 0,
        min_human_golden_floor: 0.25,
        max_cross_split_jaccard: 0.85,
        ngram_size: 5,
        minhash_permutations: 128,
    };

    let t0 = Instant::now();
    let bundle = build_vtb_bundle(
        &format!("bench-{total_tasks}"),
        "bench_sql",
        &train_pool,
        &test_pool,
        &config,
        Some("2026-12-21T00:00:00Z"),
    )
    .expect("build_vtb_bundle");
    let build_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let benchmarks = make_benchmarks(bench_count);
    let decontam_cfg = DecontamConfig::default();
    let t1 = Instant::now();
    let report = decontaminate_bundle(&bundle, &benchmarks, &decontam_cfg, None)
        .expect("decontaminate_bundle");
    let decontam_ms = t1.elapsed().as_secs_f64() * 1000.0;
    assert!(report.passed);

    println!(
        "tasks={total_tasks:5} benchmarks={bench_count:5} build+leak={build_ms:8.1}ms decontam={decontam_ms:8.1}ms max_jaccard={:.3}",
        bundle.leakage_report.observed_max_jaccard
    );
}

fn main() {
    run_scale(1_000, 1_000);
    run_scale(10_000, 5_000);
}
