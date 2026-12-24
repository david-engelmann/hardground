//! Self-contained ASCII Markdown and zero-JS HTML5 audit report rendering.

use serde_json::Value;

use crate::attestation::DsseEnvelope;
use crate::decontam::DecontaminationReport;
use crate::diff::{BundleDiffReport, EvalConeDiffReport};
use crate::error::HardgroundError;
use crate::eval_cone::EvalCone;
use crate::gate::PreLoopGateReport;
use crate::quarantine::ReferenceQuarantine;
use crate::retention::{RetentionBatteryReport, RetentionReport};
use crate::schema::VtbBundle;
use crate::stats::PromotionReport;

/// Output format for `render_audit_report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// GitHub-Flavored Markdown suitable for `$GITHUB_STEP_SUMMARY` and PR comments.
    Markdown,
    /// Self-contained zero-JS, zero-external-asset HTML5 scorecard.
    Html,
}

impl ReportFormat {
    /// Parse a report format identifier (`md`/`markdown` or `html`).
    pub fn parse(s: &str) -> Result<Self, HardgroundError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "md" | "markdown" => Ok(Self::Markdown),
            "html" | "htm" => Ok(Self::Html),
            other => Err(HardgroundError::InvalidInput(format!(
                "unsupported report format '{other}', expected 'md' or 'html'"
            ))),
        }
    }
}

/// Optional artifacts assembled into one unified `hardground` audit report.
#[derive(Default)]
pub struct AuditReportInputs<'a> {
    /// Optional report title.
    pub title: Option<&'a str>,
    /// Optional VTB v1 bundle manifest.
    pub bundle: Option<&'a VtbBundle>,
    /// Optional unified pre-loop gate report.
    pub gate: Option<&'a PreLoopGateReport>,
    /// Optional raw `GraderSoundnessReport` JSON value (keeps core decoupled from fuzz).
    pub grader_soundness: Option<&'a Value>,
    /// Optional external benchmark decontamination report.
    pub decontam: Option<&'a DecontaminationReport>,
    /// Optional frozen evaluation cone manifest.
    pub eval_cone: Option<&'a EvalCone>,
    /// Optional signed reference quarantine manifest.
    pub quarantine: Option<&'a ReferenceQuarantine>,
    /// Optional single-task exact sign-test retention report.
    pub retention: Option<&'a RetentionReport>,
    /// Optional multi-task retention battery report.
    pub retention_battery: Option<&'a RetentionBatteryReport>,
    /// Optional paired promotion gate report.
    pub promotion: Option<&'a PromotionReport>,
    /// Optional raw `VacuityReport` JSON value.
    pub vacuity: Option<&'a Value>,
    /// Optional raw `MultiWorldReport` JSON value.
    pub multi_world: Option<&'a Value>,
    /// Optional raw `GraderVacuityProbeReport` JSON value.
    pub grader_vacuity_probe: Option<&'a Value>,
    /// Optional DSSE `in-toto` attestation envelope.
    pub attestation: Option<&'a DsseEnvelope>,
    /// Optional VTB bundle diff report.
    pub bundle_diff: Option<&'a BundleDiffReport>,
    /// Optional frozen eval cone diff report.
    pub cone_diff: Option<&'a EvalConeDiffReport>,
}

fn status_tag(passed: bool) -> &'static str {
    if passed { "[PASS]" } else { "[FAIL]" }
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => {
                if other.is_ascii() {
                    out.push(other);
                } else {
                    out.push('?');
                }
            }
        }
    }
    out
}

fn sanitize_ascii(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii() { c } else { '?' })
        .collect()
}

fn md_cell(raw: &str) -> String {
    sanitize_ascii(raw).replace('|', "\\|").replace('\n', " ")
}

fn overall_verdict(inputs: &AuditReportInputs<'_>) -> Option<bool> {
    let mut checks = Vec::new();
    if let Some(g) = inputs.gate {
        checks.push(g.passed);
    }
    if let Some(d) = inputs.decontam {
        checks.push(d.passed);
    }
    if let Some(r) = inputs.retention {
        checks.push(r.passed);
    }
    if let Some(rb) = inputs.retention_battery {
        checks.push(rb.passed);
    }
    if let Some(p) = inputs.promotion {
        checks.push(p.promote);
    }
    if let Some(gs) = inputs.grader_soundness
        && let Some(ok) = gs.get("passed").and_then(Value::as_bool)
    {
        checks.push(ok);
    }
    if let Some(mw) = inputs.multi_world
        && let Some(ok) = mw.get("passed").and_then(Value::as_bool)
    {
        checks.push(ok);
    }
    if let Some(vp) = inputs.grader_vacuity_probe
        && let Some(ok) = vp.get("passed").and_then(Value::as_bool)
    {
        checks.push(ok);
    }
    if let Some(v) = inputs.vacuity
        && let Some(cnt) = v.get("vacuous_count").and_then(Value::as_u64)
    {
        checks.push(cnt == 0);
    }
    if checks.is_empty() {
        None
    } else {
        Some(checks.into_iter().all(|b| b))
    }
}

fn short_hex(h: &str) -> String {
    if h.len() > 16 {
        format!("{}...", &h[..16])
    } else {
        h.to_string()
    }
}

fn render_markdown(inputs: &AuditReportInputs<'_>) -> String {
    let title = sanitize_ascii(inputs.title.unwrap_or("hardground Audit Report"));
    let mut out = format!("# {title}\n\n");

    if let Some(ok) = overall_verdict(inputs) {
        out.push_str(&format!(
            "**Overall Verdict:** {} {}\n\n",
            status_tag(ok),
            if ok {
                "All checked gates passed"
            } else {
                "One or more gates failed"
            }
        ));
    }

    if let Some(b) = inputs.bundle {
        out.push_str("## VTB Bundle\n\n");
        out.push_str("| Field | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Bundle ID | `{}` |\n", md_cell(&b.bundle_id)));
        out.push_str(&format!("| Task Suite | `{}` |\n", md_cell(&b.task_suite)));
        out.push_str(&format!("| Schema | `{}` |\n", md_cell(&b.schema_version)));
        out.push_str(&format!(
            "| Total Tasks | {} |\n",
            b.provenance_summary.total_tasks
        ));
        out.push_str(&format!(
            "| Human Golden Ratio | {:.2}% (floor {:.2}%) |\n",
            b.provenance_summary.human_golden_ratio * 100.0,
            b.provenance_summary.min_human_golden_floor * 100.0
        ));
        out.push_str(&format!(
            "| Leakage | {} (max Jaccard {:.3}) |\n",
            status_tag(b.leakage_report.passed),
            b.leakage_report.observed_max_jaccard
        ));
        out.push_str(&format!(
            "| Signed | {} |\n",
            if b.signature.is_some() { "yes" } else { "no" }
        ));
        out.push_str(&format!(
            "| Manifest SHA-256 | `{}` |\n\n",
            short_hex(&b.integrity.manifest_sha256)
        ));
    }

    if let Some(g) = inputs.gate {
        out.push_str(&format!(
            "## Pre-Loop Safety Gate {}\n\n",
            status_tag(g.passed)
        ));
        out.push_str("| Check | Status | Detail |\n| --- | --- | --- |\n");
        for c in &g.checks {
            out.push_str(&format!(
                "| `{}` | {} | {} |\n",
                md_cell(&c.name),
                status_tag(c.passed),
                md_cell(&c.detail)
            ));
        }
        out.push('\n');
    }

    if let Some(gs) = inputs.grader_soundness {
        let passed = gs.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let kind = gs
            .get("grader_kind")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let executed = gs
            .get("probes_executed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = gs.get("probes_total").and_then(Value::as_u64).unwrap_or(0);
        let bypassed = gs
            .get("exploits_bypassed")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        out.push_str(&format!("## Grader Soundness {}\n\n", status_tag(passed)));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Grader Kind | `{}` |\n", md_cell(kind)));
        out.push_str(&format!("| Probes Executed | {executed}/{total} |\n"));
        out.push_str(&format!("| Exploits Bypassed | {bypassed} |\n\n"));
    }

    if let Some(d) = inputs.decontam {
        out.push_str(&format!("## Decontamination {}\n\n", status_tag(d.passed)));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Tasks Checked | {} |\n", d.tasks_checked));
        out.push_str(&format!(
            "| Benchmarks Checked | {} |\n",
            d.benchmarks_checked
        ));
        out.push_str(&format!("| Exact Matches | {} |\n", d.exact_matches));
        out.push_str(&format!("| AST Matches | {} |\n", d.ast_matches));
        out.push_str(&format!("| N-gram Matches | {} |\n\n", d.ngram_matches));
    }

    if let Some(v) = inputs.vacuity {
        let total = v.get("total_rows").and_then(Value::as_u64).unwrap_or(0);
        let vac = v.get("vacuous_count").and_then(Value::as_u64).unwrap_or(0);
        let clean = v.get("clean_count").and_then(Value::as_u64).unwrap_or(0);
        out.push_str(&format!(
            "## SQL Vacuity Check {}\n\n",
            status_tag(vac == 0)
        ));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Total Rows | {total} |\n"));
        out.push_str(&format!("| Vacuous Flagged | {vac} |\n"));
        out.push_str(&format!("| Clean Rows | {clean} |\n\n"));
    }

    if let Some(mw) = inputs.multi_world {
        let passed = mw.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let checked = mw.get("cases_checked").and_then(Value::as_u64).unwrap_or(0);
        let ok = mw.get("cases_passed").and_then(Value::as_u64).unwrap_or(0);
        let worlds = mw
            .get("worlds_requested")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out.push_str(&format!(
            "## Multi-World SQL Verification {}\n\n",
            status_tag(passed)
        ));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Worlds Requested | {worlds} |\n"));
        out.push_str(&format!("| Cases Passed | {ok}/{checked} |\n\n"));
    }

    if let Some(vp) = inputs.grader_vacuity_probe {
        let passed = vp.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let n_ex = vp.get("n_examples").and_then(Value::as_u64).unwrap_or(0);
        let n_wrong = vp
            .get("n_wrong_answers")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        out.push_str(&format!(
            "## Multi-Domain Grader Vacuity Probe {}\n\n",
            status_tag(passed)
        ));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Examples | {n_ex} |\n"));
        out.push_str(&format!("| Wrong Answers Probed | {n_wrong} |\n\n"));
    }

    if let Some(c) = inputs.eval_cone {
        out.push_str("## Frozen Eval Cone\n\n");
        out.push_str("| Field | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Task | `{}` |\n", md_cell(&c.task)));
        out.push_str(&format!(
            "| `eval_cone_blake3` | `{}` |\n",
            short_hex(&c.eval_cone_blake3)
        ));
        out.push_str(&format!(
            "| `manifest_sha256` | `{}` |\n\n",
            short_hex(&c.manifest_sha256)
        ));
    }

    if let Some(q) = inputs.quarantine {
        out.push_str("## Reference Quarantine\n\n");
        out.push_str("| Field | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Task Suite | `{}` |\n", md_cell(&q.task_suite)));
        out.push_str(&format!("| Rejected Keys | {} |\n", q.rejected_count));
        out.push_str(&format!("| Reason | {} |\n\n", md_cell(&q.reason)));
    }

    if let Some(r) = inputs.retention {
        out.push_str(&format!(
            "## Exact Sign-Test Retention {}\n\n",
            status_tag(r.passed)
        ));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!("| Unique Pairs | {} |\n", r.n_unique));
        out.push_str(&format!(
            "| Base / Cand Acc | {:.4} / {:.4} |\n",
            r.base_acc, r.cand_acc
        ));
        out.push_str(&format!(
            "| Delta | {:+.4} (max drop {:.4}) |\n",
            r.delta, r.max_drop
        ));
        out.push_str(&format!("| Wins / Losses | {} / {} |\n", r.wins, r.losses));
        out.push_str(&format!(
            "| Exact `p_loss` | {:.6} (alpha {:.4}) |\n\n",
            r.p_loss, r.alpha
        ));
    }

    if let Some(rb) = inputs.retention_battery {
        out.push_str(&format!(
            "## Retention Battery {}\n\n",
            status_tag(rb.passed)
        ));
        out.push_str("| Task | Status | Unique | Delta | Wins/Losses | `p_loss` |\n| --- | --- | ---: | ---: | ---: | ---: |\n");
        for (name, r) in &rb.tasks {
            out.push_str(&format!(
                "| `{}` | {} | {} | {:+.4} | {}/{} | {:.6} |\n",
                md_cell(name),
                status_tag(r.passed),
                r.n_unique,
                r.delta,
                r.wins,
                r.losses,
                r.p_loss
            ));
        }
        out.push('\n');
    }

    if let Some(p) = inputs.promotion {
        out.push_str(&format!("## Promotion Gate {}\n\n", status_tag(p.promote)));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!(
            "| Unique Pairs | {} (min {}) |\n",
            p.n_unique, p.min_n
        ));
        out.push_str(&format!(
            "| Base / Cand Acc | {:.4} / {:.4} |\n",
            p.base_acc, p.cand_acc
        ));
        out.push_str(&format!("| Wins / Losses | {} / {} |\n", p.wins, p.losses));
        out.push_str(&format!(
            "| Paired z | {:.4} (min {:.4}) |\n",
            p.z, p.z_threshold
        ));
        out.push_str(&format!("| Exact McNemar p | {:.6} |\n", p.mcnemar_p));
        out.push_str(&format!(
            "| Martingale E-Value | {:.4} (threshold {:.1}, reject={}) |\n\n",
            p.e_value.e_value, p.e_value.threshold, p.e_value.reject_null
        ));
    }

    if let Some(bd) = inputs.bundle_diff {
        out.push_str(&format!(
            "## Bundle Diff {}\n\n",
            if bd.identical {
                "[IDENTICAL]"
            } else {
                "[DRIFT]"
            }
        ));
        out.push_str("| Metric | Value |\n| --- | --- |\n");
        out.push_str(&format!(
            "| Bundles | `{}` -> `{}` |\n",
            md_cell(&bd.left_bundle_id),
            md_cell(&bd.right_bundle_id)
        ));
        out.push_str(&format!(
            "| Total Task Delta | {:+} |\n",
            bd.total_tasks_delta
        ));
        out.push_str(&format!(
            "| Added / Removed / Modified | {} / {} / {} |\n",
            bd.added_task_ids.len(),
            bd.removed_task_ids.len(),
            bd.modified_task_ids.len()
        ));
        out.push_str(&format!(
            "| Cross-Split Moves | {} |\n",
            bd.split_moves.len()
        ));
        out.push_str(&format!(
            "| Human Floor Delta | {:+.4} |\n\n",
            bd.human_golden_ratio_delta
        ));
    }

    if let Some(cd) = inputs.cone_diff {
        out.push_str(&format!(
            "## Eval Cone Diff {}\n\n",
            if cd.identical {
                "[IDENTICAL]"
            } else {
                "[DRIFT]"
            }
        ));
        if cd.changes.is_empty() {
            out.push_str("No differences detected.\n\n");
        } else {
            out.push_str("| Field | Left | Right |\n| --- | --- | --- |\n");
            for ch in &cd.changes {
                let lv = ch
                    .left
                    .as_ref()
                    .map(|v| serde_json::to_string(v).unwrap_or_default())
                    .unwrap_or_else(|| "(absent)".to_string());
                let rv = ch
                    .right
                    .as_ref()
                    .map(|v| serde_json::to_string(v).unwrap_or_default())
                    .unwrap_or_else(|| "(absent)".to_string());
                out.push_str(&format!(
                    "| `{}` | `{}` | `{}` |\n",
                    md_cell(&ch.field),
                    md_cell(&lv),
                    md_cell(&rv)
                ));
            }
            out.push('\n');
        }
    }

    if let Some(att) = inputs.attestation {
        out.push_str("## DSSE Attestation\n\n");
        out.push_str("| Field | Value |\n| --- | --- |\n");
        out.push_str(&format!(
            "| Payload Type | `{}` |\n",
            md_cell(&att.payload_type)
        ));
        out.push_str(&format!("| Signatures | {} |\n\n", att.signatures.len()));
    }

    out
}

fn html_section(out: &mut String, heading: &str, badge: Option<bool>, rows: &[(&str, String)]) {
    out.push_str("<section><h2>");
    out.push_str(&escape_html(heading));
    if let Some(ok) = badge {
        let cls = if ok { "pass" } else { "fail" };
        let label = if ok { "PASS" } else { "FAIL" };
        out.push_str(&format!(" <span class=\"badge {cls}\">{label}</span>"));
    }
    out.push_str("</h2><table><tbody>");
    for (k, v) in rows {
        out.push_str("<tr><th>");
        out.push_str(&escape_html(k));
        out.push_str("</th><td>");
        out.push_str(&escape_html(v));
        out.push_str("</td></tr>");
    }
    out.push_str("</tbody></table></section>\n");
}

fn render_html(inputs: &AuditReportInputs<'_>) -> String {
    let title = inputs.title.unwrap_or("hardground Audit Report");
    let mut out = String::new();
    out.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"ascii\">");
    out.push_str("<title>");
    out.push_str(&escape_html(title));
    out.push_str("</title><style>");
    out.push_str(
        "body{font-family:system-ui,-apple-system,sans-serif;max-width:920px;margin:2rem auto;padding:0 1rem;color:#111;background:#fafafa}"
    );
    out.push_str(
        "section{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:1rem 1.25rem;margin:1rem 0}"
    );
    out.push_str("table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:0.4rem 0.6rem;border-bottom:1px solid #edf2f7;font-size:0.92rem}th{width:35%;color:#475569}");
    out.push_str(".badge{display:inline-block;padding:0.15rem 0.5rem;border-radius:4px;font-size:0.78rem;font-weight:600;vertical-align:middle}");
    out.push_str(".pass{background:#dcfce7;color:#166534}.fail{background:#fee2e2;color:#991b1b}");
    out.push_str("</style></head><body><h1>");
    out.push_str(&escape_html(title));
    if let Some(ok) = overall_verdict(inputs) {
        let cls = if ok { "pass" } else { "fail" };
        let label = if ok { "PASS" } else { "FAIL" };
        out.push_str(&format!(" <span class=\"badge {cls}\">{label}</span>"));
    }
    out.push_str("</h1>\n");

    if let Some(b) = inputs.bundle {
        html_section(
            &mut out,
            "VTB Bundle",
            Some(b.leakage_report.passed),
            &[
                ("Bundle ID", b.bundle_id.clone()),
                ("Task Suite", b.task_suite.clone()),
                ("Total Tasks", b.provenance_summary.total_tasks.to_string()),
                (
                    "Human Golden Ratio",
                    format!("{:.2}%", b.provenance_summary.human_golden_ratio * 100.0),
                ),
                (
                    "Max Cross-Split Jaccard",
                    format!("{:.3}", b.leakage_report.observed_max_jaccard),
                ),
                ("Manifest SHA-256", short_hex(&b.integrity.manifest_sha256)),
            ],
        );
    }

    if let Some(g) = inputs.gate {
        let rows: Vec<(&str, String)> = g
            .checks
            .iter()
            .map(|c| {
                (
                    c.name.as_str(),
                    format!("{} {}", status_tag(c.passed), c.detail),
                )
            })
            .collect();
        html_section(&mut out, "Pre-Loop Safety Gate", Some(g.passed), &rows);
    }

    if let Some(gs) = inputs.grader_soundness {
        let ok = gs.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let kind = gs
            .get("grader_kind")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let exec = gs
            .get("probes_executed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = gs.get("probes_total").and_then(Value::as_u64).unwrap_or(0);
        html_section(
            &mut out,
            "Grader Soundness",
            Some(ok),
            &[
                ("Grader Kind", kind.to_string()),
                ("Probes Executed", format!("{exec}/{total}")),
            ],
        );
    }

    if let Some(d) = inputs.decontam {
        html_section(
            &mut out,
            "Decontamination",
            Some(d.passed),
            &[
                ("Tasks Checked", d.tasks_checked.to_string()),
                ("Benchmarks Checked", d.benchmarks_checked.to_string()),
                (
                    "Exact / AST / N-gram",
                    format!(
                        "{} / {} / {}",
                        d.exact_matches, d.ast_matches, d.ngram_matches
                    ),
                ),
            ],
        );
    }

    if let Some(v) = inputs.vacuity {
        let vac = v.get("vacuous_count").and_then(Value::as_u64).unwrap_or(0);
        let total = v.get("total_rows").and_then(Value::as_u64).unwrap_or(0);
        html_section(
            &mut out,
            "SQL Vacuity Check",
            Some(vac == 0),
            &[
                ("Total Rows", total.to_string()),
                ("Vacuous Flagged", vac.to_string()),
            ],
        );
    }

    if let Some(mw) = inputs.multi_world {
        let ok = mw.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let passed = mw.get("cases_passed").and_then(Value::as_u64).unwrap_or(0);
        let total = mw.get("cases_checked").and_then(Value::as_u64).unwrap_or(0);
        html_section(
            &mut out,
            "Multi-World SQL Verification",
            Some(ok),
            &[("Cases Passed", format!("{passed}/{total}"))],
        );
    }

    if let Some(vp) = inputs.grader_vacuity_probe {
        let ok = vp.get("passed").and_then(Value::as_bool).unwrap_or(false);
        let n_ex = vp.get("n_examples").and_then(Value::as_u64).unwrap_or(0);
        let n_wrong = vp
            .get("n_wrong_answers")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        html_section(
            &mut out,
            "Multi-Domain Grader Vacuity Probe",
            Some(ok),
            &[
                ("Examples", n_ex.to_string()),
                ("Wrong Answers Probed", n_wrong.to_string()),
            ],
        );
    }

    if let Some(c) = inputs.eval_cone {
        html_section(
            &mut out,
            "Frozen Eval Cone",
            None,
            &[
                ("Task", c.task.clone()),
                ("eval_cone_blake3", short_hex(&c.eval_cone_blake3)),
            ],
        );
    }

    if let Some(q) = inputs.quarantine {
        html_section(
            &mut out,
            "Reference Quarantine",
            None,
            &[
                ("Task Suite", q.task_suite.clone()),
                ("Rejected Keys", q.rejected_count.to_string()),
                ("Reason", q.reason.clone()),
            ],
        );
    }

    if let Some(r) = inputs.retention {
        html_section(
            &mut out,
            "Exact Sign-Test Retention",
            Some(r.passed),
            &[
                ("Unique Pairs", r.n_unique.to_string()),
                ("Delta", format!("{:+.4}", r.delta)),
                ("Wins / Losses", format!("{} / {}", r.wins, r.losses)),
                ("Exact p_loss", format!("{:.6}", r.p_loss)),
            ],
        );
    }

    if let Some(rb) = inputs.retention_battery {
        let rows: Vec<(&str, String)> = rb
            .tasks
            .iter()
            .map(|(k, r)| {
                (
                    k.as_str(),
                    format!(
                        "{} delta={:+.4} p_loss={:.6}",
                        status_tag(r.passed),
                        r.delta,
                        r.p_loss
                    ),
                )
            })
            .collect();
        html_section(&mut out, "Retention Battery", Some(rb.passed), &rows);
    }

    if let Some(p) = inputs.promotion {
        html_section(
            &mut out,
            "Promotion Gate",
            Some(p.promote),
            &[
                ("Unique Pairs", p.n_unique.to_string()),
                ("Paired z", format!("{:.4}", p.z)),
                ("McNemar p", format!("{:.6}", p.mcnemar_p)),
                ("Martingale E-Value", format!("{:.4}", p.e_value.e_value)),
            ],
        );
    }

    if let Some(bd) = inputs.bundle_diff {
        html_section(
            &mut out,
            "Bundle Diff",
            Some(bd.identical),
            &[
                (
                    "Bundles",
                    format!("{} -> {}", bd.left_bundle_id, bd.right_bundle_id),
                ),
                (
                    "Added / Removed / Modified",
                    format!(
                        "{} / {} / {}",
                        bd.added_task_ids.len(),
                        bd.removed_task_ids.len(),
                        bd.modified_task_ids.len()
                    ),
                ),
                ("Cross-Split Moves", bd.split_moves.len().to_string()),
            ],
        );
    }

    if let Some(cd) = inputs.cone_diff {
        html_section(
            &mut out,
            "Eval Cone Diff",
            Some(cd.identical),
            &[
                ("Changes", cd.changes.len().to_string()),
                ("Drift Reasons", cd.drift_reasons.join("; ")),
            ],
        );
    }

    if let Some(att) = inputs.attestation {
        html_section(
            &mut out,
            "DSSE Attestation",
            None,
            &[
                ("Payload Type", att.payload_type.clone()),
                ("Signatures", att.signatures.len().to_string()),
            ],
        );
    }

    out.push_str("</body></html>\n");
    out
}

/// Render an ASCII-only Markdown or self-contained zero-JS HTML5 audit report.
pub fn render_audit_report(inputs: &AuditReportInputs<'_>, format: ReportFormat) -> String {
    match format {
        ReportFormat::Markdown => render_markdown(inputs),
        ReportFormat::Html => render_html(inputs),
    }
}
