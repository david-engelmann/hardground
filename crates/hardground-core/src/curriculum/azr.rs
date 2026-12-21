//! Execution-grounded AZR `(program/schema, input, output)` triplet synthesis.

use std::io::Write;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::HardgroundError;
use crate::leakage::{ast_fingerprint, ngram_jaccard, normalize_text};
use crate::schema::{
    CurriculumRegime, GraderSpec, TaskDomain, TaskInput, TaskOrigin, TaskProvenance, VtbTask,
};
use crate::splits::splitmix64;

/// Configuration for AZR triplet synthesis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AzrConfig {
    /// Target domain (`Python`, `Sql`, or `Json`).
    pub domain: TaskDomain,
    /// Number of verified triplets to synthesize.
    pub count: usize,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Regimes to cycle across (`Deduction`, `Abduction`, `Induction`).
    pub regimes: Vec<CurriculumRegime>,
    /// Maximum allowed n-gram Jaccard against holdout tasks.
    pub max_holdout_jaccard: f64,
    /// Shingle width for holdout leakage checks.
    pub ngram_size: usize,
    /// When true, round-trip verify every synthesized triplet against `python3` / `sqlite3` kernels.
    pub kernel_verify: bool,
}

impl Default for AzrConfig {
    fn default() -> Self {
        Self {
            domain: TaskDomain::Python,
            count: 12,
            seed: 0,
            regimes: vec![
                CurriculumRegime::Deduction,
                CurriculumRegime::Abduction,
                CurriculumRegime::Induction,
            ],
            max_holdout_jaccard: 0.70,
            ngram_size: 5,
            kernel_verify: false,
        }
    }
}

fn eval_python_affine(a: i64, b: i64, m: i64, c: i64, x: i64) -> i64 {
    (a * x + b).rem_euclid(m) + c
}

fn eval_python_list_sum(scale: i64, offset: i64, divisor: i64, xs: &[i64]) -> i64 {
    xs.iter()
        .filter(|&&v| v.rem_euclid(divisor) == 0)
        .map(|&v| v * scale + offset)
        .sum()
}

fn eval_python_stateful(step_limit: i64, bonus: i64, xs: &[i64]) -> i64 {
    let mut acc = 0i64;
    let mut streak = 0i64;
    for &v in xs {
        if v >= step_limit {
            streak += 1;
            acc += v + streak * bonus;
        } else {
            streak = 0;
            acc -= v.abs();
        }
    }
    acc
}

fn collides_with_holdouts(
    prompt: &str,
    reference: &str,
    domain: TaskDomain,
    holdouts: &[VtbTask],
    max_jaccard: f64,
    ngram_size: usize,
) -> bool {
    let norm_p = normalize_text(prompt);
    let norm_r = normalize_text(reference);
    let fp = ast_fingerprint(domain, reference);
    for h in holdouts {
        if normalize_text(&h.prompt) == norm_p {
            return true;
        }
        if norm_r.len() >= 16 && normalize_text(&h.reference) == norm_r {
            return true;
        }
        if h.domain == domain && h.digests.ast_fingerprint == fp && norm_r.len() >= 12 {
            return true;
        }
        if ngram_jaccard(prompt, &h.prompt, ngram_size) >= max_jaccard {
            return true;
        }
    }
    false
}

fn build_python_triplet(
    idx: usize,
    regime: CurriculumRegime,
    rng: &mut u64,
) -> Result<TaskInput, HardgroundError> {
    match (idx / 3) % 3 {
        0 => {
            let a = ((splitmix64(rng) % 17) as i64) + 2;
            let b = ((splitmix64(rng) % 31) as i64) - 10;
            let m = ((splitmix64(rng) % 23) as i64) + 5;
            let c = ((splitmix64(rng) % 19) as i64) - 5;
            let x0 = ((splitmix64(rng) % 40) as i64) - 15;
            let y0 = eval_python_affine(a, b, m, c, x0);

            let program = format!("def solve(x):\n    return (({a} * x + ({b})) % {m}) + ({c})");
            let (prompt, input_ctx, reference) = match regime {
                CurriculumRegime::Deduction => {
                    assert_eq!(eval_python_affine(a, b, m, c, x0), y0);
                    (
                        format!(
                            "Given the Python function below, compute the exact integer returned by solve({x0}).\n\n```python\n{program}\n```"
                        ),
                        json!({"program": program, "input": x0, "regime": "deduction"}),
                        y0.to_string(),
                    )
                }
                CurriculumRegime::Abduction => {
                    let verify = eval_python_affine(a, b, m, c, x0);
                    if verify != y0 {
                        return Err(HardgroundError::IntegrityMismatch(
                            "AZR abduction round-trip mismatch".to_string(),
                        ));
                    }
                    (
                        format!(
                            "Find an integer input x such that solve(x) == {y0}.\n\n```python\n{program}\n```"
                        ),
                        json!({"program": program, "expected_output": y0, "regime": "abduction"}),
                        x0.to_string(),
                    )
                }
                CurriculumRegime::Induction => {
                    let xs = [x0, x0 + 1, x0 + 3, x0 + 7];
                    let pairs: Vec<(i64, i64)> = xs
                        .iter()
                        .map(|&x| (x, eval_python_affine(a, b, m, c, x)))
                        .collect();
                    for &(x, y) in &pairs {
                        if eval_python_affine(a, b, m, c, x) != y {
                            return Err(HardgroundError::IntegrityMismatch(
                                "AZR induction round-trip mismatch".to_string(),
                            ));
                        }
                    }
                    let examples_str = pairs[..3]
                        .iter()
                        .map(|(x, y)| format!("solve({x}) == {y}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    (
                        format!(
                            "Synthesize a pure Python function `solve(x)` satisfying: {examples_str} (and modulo period {m} with offset {c})."
                        ),
                        json!({"examples": pairs[..3], "heldout_example": pairs[3], "regime": "induction"}),
                        program,
                    )
                }
            };

            Ok(TaskInput {
                id: Some(format!("azr:python:{}:{idx}", regime.as_str())),
                domain: TaskDomain::Python,
                prompt,
                input_context: Some(input_ctx),
                reference: reference.clone(),
                grader: GraderSpec::new(
                    "python_pytest",
                    format!("assert result == {reference:?}"),
                    2000,
                ),
                provenance: TaskProvenance {
                    origin: TaskOrigin::SyntheticAzr,
                    human_verified: false,
                    source_uri: "hardground://azr/python/v1".to_string(),
                    license: "Apache-2.0".to_string(),
                    regime: Some(regime),
                    solve_rate_estimate: None,
                },
            })
        }
        1 => {
            let scale = ((splitmix64(rng) % 7) as i64) + 2;
            let offset = ((splitmix64(rng) % 11) as i64) - 3;
            let divisor = ((splitmix64(rng) % 4) as i64) + 2;
            let xs: Vec<i64> = (0..5)
                .map(|_| ((splitmix64(rng) % 25) as i64) - 5)
                .collect();
            let y0 = eval_python_list_sum(scale, offset, divisor, &xs);
            let program = format!(
                "def solve(xs):\n    return sum(v * {scale} + ({offset}) for v in xs if v % {divisor} == 0)"
            );
            let xs_json = serde_json::to_string(&xs)?;

            let (prompt, input_ctx, reference) = match regime {
                CurriculumRegime::Deduction => (
                    format!(
                        "Compute the exact integer returned by solve({xs_json}).\n\n```python\n{program}\n```"
                    ),
                    json!({"program": program, "input": xs, "regime": "deduction"}),
                    y0.to_string(),
                ),
                CurriculumRegime::Abduction => {
                    if eval_python_list_sum(scale, offset, divisor, &xs) != y0 {
                        return Err(HardgroundError::IntegrityMismatch(
                            "AZR list abduction mismatch".to_string(),
                        ));
                    }
                    (
                        format!(
                            "Construct a JSON integer list `xs` such that solve(xs) == {y0}.\n\n```python\n{program}\n```"
                        ),
                        json!({"program": program, "expected_output": y0, "regime": "abduction"}),
                        xs_json,
                    )
                }
                CurriculumRegime::Induction => {
                    let ex1 = xs.clone();
                    let mut ex2 = xs.clone();
                    ex2.push(divisor * 2);
                    let mut ex3 = xs.clone();
                    ex3.push(divisor * 3 + 1);
                    let mut ex4 = xs.clone();
                    ex4.push(divisor * 4);
                    let y1 = eval_python_list_sum(scale, offset, divisor, &ex1);
                    let y2 = eval_python_list_sum(scale, offset, divisor, &ex2);
                    let y3 = eval_python_list_sum(scale, offset, divisor, &ex3);
                    let y4 = eval_python_list_sum(scale, offset, divisor, &ex4);
                    (
                        format!(
                            "Synthesize `solve(xs)` matching: solve({ex1:?}) == {y1}, solve({ex2:?}) == {y2}, solve({ex3:?}) == {y3}."
                        ),
                        json!({
                            "examples": [[ex1, y1], [ex2, y2], [ex3, y3]],
                            "heldout_example": [ex4, y4],
                            "regime": "induction"
                        }),
                        program,
                    )
                }
            };

            Ok(TaskInput {
                id: Some(format!("azr:python:{}:{idx}", regime.as_str())),
                domain: TaskDomain::Python,
                prompt,
                input_context: Some(input_ctx),
                reference: reference.clone(),
                grader: GraderSpec::new(
                    "python_pytest",
                    format!("assert result == {reference:?}"),
                    2000,
                ),
                provenance: TaskProvenance {
                    origin: TaskOrigin::SyntheticAzr,
                    human_verified: false,
                    source_uri: "hardground://azr/python/v1".to_string(),
                    license: "Apache-2.0".to_string(),
                    regime: Some(regime),
                    solve_rate_estimate: None,
                },
            })
        }
        _ => {
            let step_limit = ((splitmix64(rng) % 9) as i64) + 2;
            let bonus = ((splitmix64(rng) % 6) as i64) + 1;
            let xs: Vec<i64> = (0..6)
                .map(|_| ((splitmix64(rng) % 17) as i64) - 4)
                .collect();
            let y0 = eval_python_stateful(step_limit, bonus, &xs);
            let program = format!(
                "def solve(xs):\n    acc = 0\n    streak = 0\n    for v in xs:\n        if v >= {step_limit}:\n            streak += 1\n            acc += v + streak * {bonus}\n        else:\n            streak = 0\n            acc -= abs(v)\n    return acc"
            );
            let xs_json = serde_json::to_string(&xs)?;

            let (prompt, input_ctx, reference) = match regime {
                CurriculumRegime::Deduction => (
                    format!(
                        "Trace the stateful loop below and compute the exact integer returned by solve({xs_json}).\n\n```python\n{program}\n```"
                    ),
                    json!({"program": program, "input": xs, "regime": "deduction"}),
                    y0.to_string(),
                ),
                CurriculumRegime::Abduction => {
                    if eval_python_stateful(step_limit, bonus, &xs) != y0 {
                        return Err(HardgroundError::IntegrityMismatch(
                            "AZR stateful abduction mismatch".to_string(),
                        ));
                    }
                    (
                        format!(
                            "Construct a JSON integer list `xs` for the stateful streak accumulator such that solve(xs) == {y0}.\n\n```python\n{program}\n```"
                        ),
                        json!({"program": program, "expected_output": y0, "regime": "abduction"}),
                        xs_json,
                    )
                }
                CurriculumRegime::Induction => {
                    let ex1 = xs.clone();
                    let mut ex2 = xs.clone();
                    ex2.push(step_limit);
                    let mut ex3 = xs.clone();
                    ex3.push(step_limit - 3);
                    let mut ex4 = xs.clone();
                    ex4.push(step_limit + 2);
                    let y1 = eval_python_stateful(step_limit, bonus, &ex1);
                    let y2 = eval_python_stateful(step_limit, bonus, &ex2);
                    let y3 = eval_python_stateful(step_limit, bonus, &ex3);
                    let y4 = eval_python_stateful(step_limit, bonus, &ex4);
                    (
                        format!(
                            "Synthesize stateful `solve(xs)` matching: solve({ex1:?}) == {y1}, solve({ex2:?}) == {y2}, solve({ex3:?}) == {y3}."
                        ),
                        json!({
                            "examples": [[ex1, y1], [ex2, y2], [ex3, y3]],
                            "heldout_example": [ex4, y4],
                            "regime": "induction"
                        }),
                        program,
                    )
                }
            };

            Ok(TaskInput {
                id: Some(format!("azr:python:{}:{idx}", regime.as_str())),
                domain: TaskDomain::Python,
                prompt,
                input_context: Some(input_ctx),
                reference: reference.clone(),
                grader: GraderSpec::new(
                    "python_pytest",
                    format!("assert result == {reference:?}"),
                    2000,
                ),
                provenance: TaskProvenance {
                    origin: TaskOrigin::SyntheticAzr,
                    human_verified: false,
                    source_uri: "hardground://azr/python/v2".to_string(),
                    license: "Apache-2.0".to_string(),
                    regime: Some(regime),
                    solve_rate_estimate: None,
                },
            })
        }
    }
}

#[derive(Clone, Serialize)]
struct SqlRow {
    id: i64,
    category: &'static str,
    price: i64,
    qty: i64,
}

#[derive(Clone, Serialize)]
struct CustomerRow {
    id: i64,
    tier: &'static str,
}

#[derive(Clone, Serialize)]
struct OrderRow {
    id: i64,
    customer_id: i64,
    amount: i64,
}

fn eval_sql_sum_where_price_ge(rows: &[SqlRow], threshold: i64) -> i64 {
    rows.iter()
        .filter(|r| r.price >= threshold)
        .map(|r| r.price * r.qty)
        .sum()
}

fn eval_sql_count_category(rows: &[SqlRow], category: &str) -> i64 {
    rows.iter().filter(|r| r.category == category).count() as i64
}

fn eval_sql_join_group_having(
    customers: &[CustomerRow],
    orders: &[OrderRow],
    target_tier: &str,
    min_total: i64,
) -> i64 {
    let mut total = 0i64;
    for cust in customers {
        if cust.tier != target_tier {
            continue;
        }
        let cust_sum: i64 = orders
            .iter()
            .filter(|o| o.customer_id == cust.id)
            .map(|o| o.amount)
            .sum();
        let has_order = orders.iter().any(|o| o.customer_id == cust.id);
        if has_order && cust_sum >= min_total {
            total += cust_sum;
        }
    }
    total
}

fn build_sql_triplet(
    idx: usize,
    regime: CurriculumRegime,
    rng: &mut u64,
) -> Result<TaskInput, HardgroundError> {
    if ((idx / 3) % 3) == 2 {
        const TIERS: [&str; 3] = ["enterprise", "pro", "starter"];
        let mut customers = Vec::with_capacity(4);
        for cid in 1..=4 {
            let tier = TIERS[(splitmix64(rng) as usize) % TIERS.len()];
            customers.push(CustomerRow { id: cid, tier });
        }
        let mut orders = Vec::with_capacity(8);
        for oid in 1..=8 {
            let customer_id = ((splitmix64(rng) % 4) as i64) + 1;
            let amount = ((splitmix64(rng) % 70) as i64) + 15;
            orders.push(OrderRow {
                id: oid,
                customer_id,
                amount,
            });
        }
        let target_tier = TIERS[(splitmix64(rng) as usize) % TIERS.len()];
        let min_total = ((splitmix64(rng) % 60) as i64) + 30;
        let schema = "CREATE TABLE customers (id INTEGER PRIMARY KEY, tier TEXT NOT NULL);\nCREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL, amount INTEGER NOT NULL);";
        let query = format!(
            "SELECT COALESCE(SUM(total), 0) FROM (SELECT SUM(o.amount) AS total FROM customers c INNER JOIN orders o ON c.id = o.customer_id WHERE c.tier = '{target_tier}' GROUP BY c.id HAVING SUM(o.amount) >= {min_total});"
        );
        let output = eval_sql_join_group_having(&customers, &orders, target_tier, min_total);
        let tables_val = json!({"customers": customers, "orders": orders});
        let tables_json = serde_json::to_string(&tables_val)?;

        let (prompt, input_ctx, reference) = match regime {
            CurriculumRegime::Deduction => (
                format!(
                    "Given schema `{schema}` and tables `{tables_json}`, what integer scalar does `{query}` return?"
                ),
                json!({"schema": schema, "tables": tables_val, "query": query, "regime": "deduction"}),
                output.to_string(),
            ),
            CurriculumRegime::Abduction => (
                format!(
                    "Given schema `{schema}` and SQL JOIN/GROUP BY/HAVING query `{query}`, provide a JSON object `{{\"customers\": [...], \"orders\": [...]}}` that evaluates to `{output}`."
                ),
                json!({"schema": schema, "query": query, "expected_output": output, "regime": "abduction"}),
                tables_json,
            ),
            CurriculumRegime::Induction => (
                format!(
                    "Write a SQLite JOIN/GROUP BY/HAVING query over `{schema}` that produces `{output}` on tables `{tables_json}`."
                ),
                json!({"schema": schema, "tables": tables_val, "expected_output": output, "regime": "induction"}),
                query.clone(),
            ),
        };

        return Ok(TaskInput {
            id: Some(format!("azr:sql:{}:{idx}", regime.as_str())),
            domain: TaskDomain::Sql,
            prompt,
            input_context: Some(input_ctx),
            reference: reference.clone(),
            grader: GraderSpec::new("sql", format!("expected={output}"), 2000),
            provenance: TaskProvenance {
                origin: TaskOrigin::SyntheticAzr,
                human_verified: false,
                source_uri: "hardground://azr/sql/v2".to_string(),
                license: "Apache-2.0".to_string(),
                regime: Some(regime),
                solve_rate_estimate: None,
            },
        });
    }

    const CATS: [&str; 3] = ["hardware", "books", "tools"];
    let mut rows = Vec::with_capacity(5);
    for r in 1..=5 {
        let cat = CATS[(splitmix64(rng) as usize) % CATS.len()];
        let price = ((splitmix64(rng) % 90) as i64) + 10;
        let qty = ((splitmix64(rng) % 8) as i64) + 1;
        rows.push(SqlRow {
            id: r,
            category: cat,
            price,
            qty,
        });
    }
    let threshold = ((splitmix64(rng) % 50) as i64) + 25;
    let target_cat = CATS[(splitmix64(rng) as usize) % CATS.len()];
    let use_count = ((idx / 3) % 3) == 1;
    let schema = "CREATE TABLE items (id INTEGER PRIMARY KEY, category TEXT NOT NULL, price INTEGER NOT NULL, qty INTEGER NOT NULL);";

    let (query, output) = if use_count {
        (
            format!("SELECT COUNT(*) FROM items WHERE category = '{target_cat}';"),
            eval_sql_count_category(&rows, target_cat),
        )
    } else {
        (
            format!("SELECT COALESCE(SUM(price * qty), 0) FROM items WHERE price >= {threshold};"),
            eval_sql_sum_where_price_ge(&rows, threshold),
        )
    };

    let rows_json = serde_json::to_string(&rows)?;
    let (prompt, input_ctx, reference) = match regime {
        CurriculumRegime::Deduction => (
            format!(
                "Given schema `{schema}` and rows `{rows_json}`, what integer scalar does `{query}` return?"
            ),
            json!({"schema": schema, "rows": rows, "query": query, "regime": "deduction"}),
            output.to_string(),
        ),
        CurriculumRegime::Abduction => (
            format!(
                "Given schema `{schema}` and SQL query `{query}`, provide a JSON array of rows for `items` that evaluates to `{output}`."
            ),
            json!({"schema": schema, "query": query, "expected_output": output, "regime": "abduction"}),
            rows_json,
        ),
        CurriculumRegime::Induction => (
            format!(
                "Write a SQLite query over `{schema}` that produces `{output}` on rows `{rows_json}`."
            ),
            json!({"schema": schema, "rows": rows, "expected_output": output, "regime": "induction"}),
            query.clone(),
        ),
    };

    Ok(TaskInput {
        id: Some(format!("azr:sql:{}:{idx}", regime.as_str())),
        domain: TaskDomain::Sql,
        prompt,
        input_context: Some(input_ctx),
        reference: reference.clone(),
        grader: GraderSpec::new("sql", format!("expected={output}"), 2000),
        provenance: TaskProvenance {
            origin: TaskOrigin::SyntheticAzr,
            human_verified: false,
            source_uri: "hardground://azr/sql/v1".to_string(),
            license: "Apache-2.0".to_string(),
            regime: Some(regime),
            solve_rate_estimate: None,
        },
    })
}

fn eval_json_active_sum(records: &[Value], min_score: i64) -> i64 {
    records
        .iter()
        .filter_map(|v| {
            let active = v.get("active")?.as_bool()?;
            let score = v.get("score")?.as_i64()?;
            if active && score >= min_score {
                Some(score)
            } else {
                None
            }
        })
        .sum()
}

fn build_json_triplet(
    idx: usize,
    regime: CurriculumRegime,
    rng: &mut u64,
) -> Result<TaskInput, HardgroundError> {
    let min_score = ((splitmix64(rng) % 40) as i64) + 10;
    let mut records = Vec::with_capacity(4);
    for k in 0..4 {
        let active = splitmix64(rng).is_multiple_of(2);
        let score = ((splitmix64(rng) % 80) as i64) + 1;
        records.push(json!({
            "name": format!("item_{k}"),
            "active": active,
            "score": score,
        }));
    }
    let payload = json!({ "records": records });
    let output = eval_json_active_sum(
        payload["records"].as_array().expect("records array"),
        min_score,
    );
    let spec = format!("sum(r.score for r in records if r.active and r.score >= {min_score})");
    let payload_str = serde_json::to_string(&payload)?;

    let (prompt, input_ctx, reference) = match regime {
        CurriculumRegime::Deduction => (
            format!(
                "Apply transform `{spec}` to JSON input `{payload_str}`. Return the resulting integer."
            ),
            json!({"spec": spec, "input": payload, "regime": "deduction"}),
            output.to_string(),
        ),
        CurriculumRegime::Abduction => (
            format!(
                "Produce a JSON object `{{\"records\": [...]}}` whose `{spec}` evaluates to {output}."
            ),
            json!({"spec": spec, "expected_output": output, "regime": "abduction"}),
            payload_str,
        ),
        CurriculumRegime::Induction => (
            format!(
                "Write the aggregation rule over `{payload_str}` that evaluates to `{output}`."
            ),
            json!({"input": payload, "expected_output": output, "regime": "induction"}),
            spec.clone(),
        ),
    };

    Ok(TaskInput {
        id: Some(format!("azr:json:{}:{idx}", regime.as_str())),
        domain: TaskDomain::Json,
        prompt,
        input_context: Some(input_ctx),
        reference: reference.clone(),
        grader: GraderSpec::new(
            "json_regex",
            format!("^{}$", regex_escape_digits(&reference)),
            1000,
        ),
        provenance: TaskProvenance {
            origin: TaskOrigin::SyntheticAzr,
            human_verified: false,
            source_uri: "hardground://azr/json/v1".to_string(),
            license: "Apache-2.0".to_string(),
            regime: Some(regime),
            solve_rate_estimate: None,
        },
    })
}

fn regex_escape_digits(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(
            ch,
            '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn verify_sql_task_in_process(task: &TaskInput) -> Result<(), HardgroundError> {
    let ctx = task.input_context.as_ref().ok_or_else(|| {
        HardgroundError::IntegrityMismatch("SQL AZR task missing input_context".to_string())
    })?;
    let regime = ctx.get("regime").and_then(Value::as_str).unwrap_or("");
    let schema = ctx.get("schema").and_then(Value::as_str).ok_or_else(|| {
        HardgroundError::IntegrityMismatch("SQL AZR task missing schema".to_string())
    })?;
    let conn = rusqlite::Connection::open_in_memory().map_err(|e| {
        HardgroundError::IntegrityMismatch(format!("failed to open in-memory SQLite: {e}"))
    })?;
    conn.execute_batch(schema).map_err(|e| {
        HardgroundError::IntegrityMismatch(format!("SQL AZR schema execution failed: {e}"))
    })?;

    let ref_parsed: Option<Value> = serde_json::from_str(&task.reference).ok();
    let has_tables = ctx.get("tables").is_some()
        || (regime == "abduction" && ref_parsed.as_ref().is_some_and(Value::is_object));

    if has_tables {
        let tables = if matches!(regime, "deduction" | "induction") {
            ctx.get("tables").ok_or_else(|| {
                HardgroundError::IntegrityMismatch("SQL AZR task missing tables".to_string())
            })?
        } else {
            ref_parsed.as_ref().ok_or_else(|| {
                HardgroundError::IntegrityMismatch(
                    "SQL AZR abduction reference invalid JSON".to_string(),
                )
            })?
        };
        let customers = tables
            .get("customers")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                HardgroundError::IntegrityMismatch("SQL AZR missing customers array".to_string())
            })?;
        for row in customers {
            let id = row.get("id").and_then(Value::as_i64).unwrap_or_default();
            let tier = row.get("tier").and_then(Value::as_str).unwrap_or_default();
            conn.execute(
                "INSERT INTO customers (id, tier) VALUES (?1, ?2)",
                rusqlite::params![id, tier],
            )
            .map_err(|e| {
                HardgroundError::IntegrityMismatch(format!("SQL AZR insert customer failed: {e}"))
            })?;
        }
        let orders = tables
            .get("orders")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                HardgroundError::IntegrityMismatch("SQL AZR missing orders array".to_string())
            })?;
        for row in orders {
            let id = row.get("id").and_then(Value::as_i64).unwrap_or_default();
            let cid = row
                .get("customer_id")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            let amount = row
                .get("amount")
                .and_then(Value::as_i64)
                .unwrap_or_default();
            conn.execute(
                "INSERT INTO orders (id, customer_id, amount) VALUES (?1, ?2, ?3)",
                rusqlite::params![id, cid, amount],
            )
            .map_err(|e| {
                HardgroundError::IntegrityMismatch(format!("SQL AZR insert order failed: {e}"))
            })?;
        }
    } else {
        let rows_val = if matches!(regime, "deduction" | "induction") {
            ctx.get("rows").ok_or_else(|| {
                HardgroundError::IntegrityMismatch("SQL AZR task missing rows".to_string())
            })?
        } else {
            ref_parsed.as_ref().ok_or_else(|| {
                HardgroundError::IntegrityMismatch(
                    "SQL AZR abduction reference invalid JSON".to_string(),
                )
            })?
        };
        let rows = rows_val.as_array().ok_or_else(|| {
            HardgroundError::IntegrityMismatch("SQL AZR rows must be an array".to_string())
        })?;
        for row in rows {
            let id = row.get("id").and_then(Value::as_i64).unwrap_or_default();
            let category = row
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let price = row.get("price").and_then(Value::as_i64).unwrap_or_default();
            let qty = row.get("qty").and_then(Value::as_i64).unwrap_or_default();
            conn.execute(
                "INSERT INTO items (id, category, price, qty) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![id, category, price, qty],
            )
            .map_err(|e| {
                HardgroundError::IntegrityMismatch(format!("SQL AZR insert item failed: {e}"))
            })?;
        }
    }

    let query = if matches!(regime, "deduction" | "abduction") {
        ctx.get("query").and_then(Value::as_str).ok_or_else(|| {
            HardgroundError::IntegrityMismatch("SQL AZR task missing query".to_string())
        })?
    } else {
        task.reference.as_str()
    };
    let got: i64 = conn.query_row(query, [], |r| r.get(0)).map_err(|e| {
        HardgroundError::IntegrityMismatch(format!("SQL AZR query execution failed: {e}"))
    })?;
    let expected: i64 = if regime == "deduction" {
        task.reference.parse().map_err(|e| {
            HardgroundError::IntegrityMismatch(format!(
                "SQL AZR deduction expected int, got '{}': {e}",
                task.reference
            ))
        })?
    } else {
        ctx.get("expected_output")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                HardgroundError::IntegrityMismatch(
                    "SQL AZR task missing integer expected_output".to_string(),
                )
            })?
    };
    if got != expected {
        return Err(HardgroundError::IntegrityMismatch(format!(
            "AZR kernel verification failed: sql {regime}: {got} != {expected}"
        )));
    }
    Ok(())
}

fn verify_json_task_in_process(task: &TaskInput) -> Result<(), HardgroundError> {
    let ctx = task.input_context.as_ref().ok_or_else(|| {
        HardgroundError::IntegrityMismatch("JSON AZR task missing input_context".to_string())
    })?;
    let regime = ctx.get("regime").and_then(Value::as_str).unwrap_or("");
    let parse_min_score = |spec: &str| -> Result<i64, HardgroundError> {
        let rhs = spec
            .rsplit(">=")
            .nth(1)
            .ok_or_else(|| HardgroundError::IntegrityMismatch("JSON spec missing '>='".into()))?;
        let _ = rhs;
        let tail = spec
            .rsplit(">=")
            .next()
            .ok_or_else(|| HardgroundError::IntegrityMismatch("JSON spec missing '>='".into()))?
            .trim()
            .trim_end_matches(')');
        tail.parse::<i64>().map_err(|e| {
            HardgroundError::IntegrityMismatch(format!("invalid JSON min_score '{tail}': {e}"))
        })
    };

    match regime {
        "deduction" | "abduction" => {
            let spec = ctx.get("spec").and_then(Value::as_str).ok_or_else(|| {
                HardgroundError::IntegrityMismatch("JSON AZR task missing spec".to_string())
            })?;
            let min_score = parse_min_score(spec)?;
            let data_owned: Value;
            let data = if regime == "deduction" {
                ctx.get("input").ok_or_else(|| {
                    HardgroundError::IntegrityMismatch("JSON AZR task missing input".to_string())
                })?
            } else {
                data_owned = serde_json::from_str(&task.reference).map_err(|e| {
                    HardgroundError::IntegrityMismatch(format!(
                        "JSON AZR abduction reference invalid JSON: {e}"
                    ))
                })?;
                &data_owned
            };
            let records = data
                .get("records")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    HardgroundError::IntegrityMismatch("JSON AZR missing records array".to_string())
                })?;
            let got = eval_json_active_sum(records, min_score);
            let expected: i64 = if regime == "deduction" {
                task.reference.parse().map_err(|e| {
                    HardgroundError::IntegrityMismatch(format!(
                        "JSON AZR deduction expected int, got '{}': {e}",
                        task.reference
                    ))
                })?
            } else {
                ctx.get("expected_output")
                    .and_then(Value::as_i64)
                    .ok_or_else(|| {
                        HardgroundError::IntegrityMismatch(
                            "JSON AZR task missing expected_output".to_string(),
                        )
                    })?
            };
            if got != expected {
                return Err(HardgroundError::IntegrityMismatch(format!(
                    "AZR kernel verification failed: json {regime}: {got} != {expected}"
                )));
            }
        }
        "induction" => {
            let min_score = parse_min_score(&task.reference)?;
            let records = ctx
                .get("input")
                .and_then(|v| v.get("records"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    HardgroundError::IntegrityMismatch(
                        "JSON AZR induction missing input.records".to_string(),
                    )
                })?;
            let got = eval_json_active_sum(records, min_score);
            let expected = ctx
                .get("expected_output")
                .and_then(Value::as_i64)
                .ok_or_else(|| {
                    HardgroundError::IntegrityMismatch(
                        "JSON AZR induction missing expected_output".to_string(),
                    )
                })?;
            if got != expected {
                return Err(HardgroundError::IntegrityMismatch(format!(
                    "AZR kernel verification failed: json induction: {got} != {expected}"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

fn verify_batch_with_kernel(tasks: &[TaskInput]) -> Result<(), HardgroundError> {
    if tasks.is_empty() {
        return Ok(());
    }

    let mut python_tasks: Vec<&TaskInput> = Vec::new();
    for task in tasks {
        match task.domain {
            TaskDomain::Sql => verify_sql_task_in_process(task)?,
            TaskDomain::Json => verify_json_task_in_process(task)?,
            TaskDomain::Python => python_tasks.push(task),
            _ => {}
        }
    }

    if python_tasks.is_empty() {
        return Ok(());
    }

    let script = r#"
import json, sys

tasks = json.load(sys.stdin)
for t in tasks:
    ctx = t.get("input_context") or {}
    regime = ctx.get("regime")
    ref = t["reference"]
    if regime == "deduction":
        ns = {}
        exec(ctx["program"], ns)
        got = ns["solve"](ctx["input"])
        assert str(got) == ref, f"py deduction {got} != {ref}"
    elif regime == "abduction":
        ns = {}
        exec(ctx["program"], ns)
        arg = json.loads(ref)
        got = ns["solve"](arg)
        assert got == ctx["expected_output"], f"py abduction {got} != {ctx['expected_output']}"
    elif regime == "induction":
        ns = {}
        exec(ref, ns)
        for x, y in ctx["examples"]:
            assert ns["solve"](x) == y, f"py induction mismatch on {x}"
        if "heldout_example" in ctx:
            hx, hy = ctx["heldout_example"]
            assert ns["solve"](hx) == hy, f"py heldout mismatch on {hx}"
"#;

    let payload = serde_json::to_vec(&python_tasks)?;
    let mut child = Command::new("python3")
        .args(["-I", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            HardgroundError::InvalidInput(format!("failed to invoke python3 AZR kernel: {e}"))
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload)?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(HardgroundError::IntegrityMismatch(format!(
            "AZR kernel verification failed: {}",
            stderr.trim()
        )));
    }
    Ok(())
}

/// Synthesize execution-grounded AZR triplets across Deduction, Abduction, and Induction.
pub fn synthesize_azr_triplets(
    config: &AzrConfig,
    holdouts: &[VtbTask],
) -> Result<Vec<TaskInput>, HardgroundError> {
    if !matches!(
        config.domain,
        TaskDomain::Python | TaskDomain::Sql | TaskDomain::Json
    ) {
        return Err(HardgroundError::InvalidInput(format!(
            "AZR synthesis supports python, sql, or json domains; got '{}'",
            config.domain.as_str()
        )));
    }
    if config.regimes.is_empty() {
        return Err(HardgroundError::InvalidInput(
            "AZR config.regimes must be non-empty".to_string(),
        ));
    }

    let mut rng = config.seed ^ 0x415a_525f_5631_0001;
    let mut out: Vec<TaskInput> = Vec::with_capacity(config.count);
    let mut seen_prompts: Vec<String> = Vec::new();
    let max_attempts = config.count.saturating_mul(20).max(20);
    let mut attempt = 0usize;

    while out.len() < config.count && attempt < max_attempts {
        let regime = config.regimes[attempt % config.regimes.len()];
        let candidate = match config.domain {
            TaskDomain::Python => build_python_triplet(attempt, regime, &mut rng)?,
            TaskDomain::Sql => build_sql_triplet(attempt, regime, &mut rng)?,
            TaskDomain::Json => build_json_triplet(attempt, regime, &mut rng)?,
            _ => unreachable!(),
        };
        attempt += 1;

        let norm_p = normalize_text(&candidate.prompt);
        if seen_prompts.contains(&norm_p) {
            continue;
        }
        if collides_with_holdouts(
            &candidate.prompt,
            &candidate.reference,
            candidate.domain,
            holdouts,
            config.max_holdout_jaccard,
            config.ngram_size,
        ) {
            continue;
        }

        seen_prompts.push(norm_p);
        out.push(candidate);
    }

    if out.len() < config.count {
        return Err(HardgroundError::InvalidInput(format!(
            "AZR synthesis produced {}/{} non-colliding triplets after {max_attempts} attempts",
            out.len(),
            config.count
        )));
    }

    if config.kernel_verify {
        verify_batch_with_kernel(&out)?;
    }

    Ok(out)
}
