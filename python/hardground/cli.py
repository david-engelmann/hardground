"""Full Python CLI wrapper backed by `hardground._native`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from hardground import (
    build_bundle,
    check_sql_worlds,
    claim_test_slice,
    detect_vacuous_sql,
    evaluate_pre_loop_gate,
    evaluate_promotion,
    evaluate_retention,
    evaluate_retention_battery,
    export_bundle,
    import_preset,
    load_bundle,
    save_bundle,
    version,
)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped:
            rows.append(dict(json.loads(stripped)))
    return rows


def _parse_pair(spec: str) -> tuple[str, Path, Path]:
    parts = spec.split(":", 2)
    if len(parts) != 3 or not parts[0].strip():
        raise ValueError(f"invalid --pair '{spec}', expected <task>:<base>:<cand>")
    return parts[0].strip(), Path(parts[1]), Path(parts[2])


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hardground-py",
        description="Python CLI for hardground VTB v1 bundles, anti-hack auditing, and gates",
    )
    parser.add_argument("--version", action="store_true", help="Print native extension version")
    sub = parser.add_subparsers(dest="cmd")

    p_build = sub.add_parser("build", help="Build a VTB v1 bundle from JSONL pools")
    p_build.add_argument("--train", required=True)
    p_build.add_argument("--test", required=True)
    p_build.add_argument("--bundle-id", required=True)
    p_build.add_argument("--task-suite", required=True)
    p_build.add_argument("--seed", type=int, default=0)
    p_build.add_argument("--dev-size", type=int, default=100)
    p_build.add_argument("--anchor-size", type=int, default=32)
    p_build.add_argument("--max-jaccard", type=float, default=0.70)
    p_build.add_argument("--drop-vacuous", action="store_true")
    p_build.add_argument("--out", required=True)

    p_verify = sub.add_parser("verify", help="Verify a VTB v1 bundle")
    p_verify.add_argument("--bundle", required=True)
    p_verify.add_argument("--public-key")

    p_export = sub.add_parser("export", help="Export a verified VTB v1 bundle")
    p_export.add_argument("--bundle", required=True)
    p_export.add_argument("--format", required=True)
    p_export.add_argument("--out-dir", required=True)
    p_export.add_argument("--worlds", type=int, default=8)
    p_export.add_argument("--sealed-exam", action="store_true")

    p_claim = sub.add_parser("claim-slice", help="Claim a single-use test slice")
    p_claim.add_argument("--ledger", required=True)
    p_claim.add_argument("--task", required=True)
    p_claim.add_argument("--slice-index", type=int, required=True)
    p_claim.add_argument("--slice-size", type=int, required=True)
    p_claim.add_argument("--owner", required=True)

    p_vac = sub.add_parser("check-vacuity", help="Detect vacuous SQL rows")
    p_vac.add_argument("--tasks", required=True)
    p_vac.add_argument("--no-sqlite", action="store_true")

    p_worlds = sub.add_parser("check-worlds", help="Check SQL equivalence across random worlds")
    p_worlds.add_argument("--tasks", required=True)
    p_worlds.add_argument("--worlds", type=int, default=8)

    p_ret = sub.add_parser("retention", help="Exact one-sided sign-test paired retention")
    p_ret.add_argument("--base")
    p_ret.add_argument("--cand")
    p_ret.add_argument("--pair", action="append", default=[])
    p_ret.add_argument("--max-drop", type=float, default=0.05)
    p_ret.add_argument("--alpha", type=float)
    p_ret.add_argument("--z-loss", type=float)

    p_promo = sub.add_parser("promote", help="Evaluate paired promotion gate")
    p_promo.add_argument("--base", required=True)
    p_promo.add_argument("--cand", required=True)
    p_promo.add_argument("--min-n", type=int, default=30)
    p_promo.add_argument("--z-threshold", type=float, default=2.0)
    p_promo.add_argument("--require-evalue", action="store_true")

    p_gate = sub.add_parser("gate", help="Evaluate unified pre-loop safety gate")
    p_gate.add_argument("--bundle", required=True)
    p_gate.add_argument("--public-key")
    p_gate.add_argument("--allow-unsigned-bundle", action="store_true")
    p_gate.add_argument("--allow-missing-grader", action="store_true")

    p_inspect = sub.add_parser("inspect", help="Print a concise summary of a VTB v1 bundle")
    p_inspect.add_argument("--bundle", required=True)

    p_imp = sub.add_parser("import", help="Import a public dataset preset JSONL")
    p_imp.add_argument("--preset", required=True)
    p_imp.add_argument("--in", dest="input_path", required=True)
    p_imp.add_argument("--source-uri", required=True)
    p_imp.add_argument("--license", default="unknown")
    p_imp.add_argument("--human-verified", action="store_true")
    p_imp.add_argument("--out", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for `hardground-py`."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(json.dumps({"version": version()}))
        return 0
    if args.cmd is None:
        parser.print_help()
        return 0

    if args.cmd == "build":
        train = _read_jsonl(Path(args.train))
        test = _read_jsonl(Path(args.test))
        cfg = {
            "seed": args.seed,
            "dev_size": args.dev_size,
            "anchor_size": args.anchor_size,
            "max_cross_split_jaccard": args.max_jaccard,
        }
        bundle = build_bundle(
            args.bundle_id,
            args.task_suite,
            train,
            test,
            config=cfg,
            drop_vacuous=args.drop_vacuous,
        )
        save_bundle(bundle, args.out)
        print(
            json.dumps(
                {
                    "status": "ok",
                    "bundle_id": bundle["bundle_id"],
                    "manifest_sha256": bundle["integrity"]["manifest_sha256"],
                    "out": args.out,
                }
            )
        )
        return 0

    if args.cmd == "verify":
        pk = Path(args.public_key).read_text(encoding="utf-8").strip() if args.public_key else None
        bundle = load_bundle(args.bundle, public_key_hex=pk)
        print(
            json.dumps(
                {
                    "status": "verified",
                    "bundle_id": bundle["bundle_id"],
                    "manifest_sha256": bundle["integrity"]["manifest_sha256"],
                }
            )
        )
        return 0

    if args.cmd == "export":
        bundle = load_bundle(args.bundle)
        summary = export_bundle(
            bundle,
            args.format,
            args.out_dir,
            worlds=args.worlds,
            sealed_exam=args.sealed_exam,
        )
        print(json.dumps(summary))
        return 0

    if args.cmd == "claim-slice":
        claim = claim_test_slice(
            args.ledger, args.task, args.slice_index, args.slice_size, args.owner
        )
        print(json.dumps(claim))
        return 0

    if args.cmd == "check-vacuity":
        rows = _read_jsonl(Path(args.tasks))
        report = detect_vacuous_sql(rows, use_sqlite=not args.no_sqlite)
        print(json.dumps(report))
        return 0 if report["vacuous_count"] == 0 else 2

    if args.cmd == "check-worlds":
        rows = _read_jsonl(Path(args.tasks))
        cases: list[dict[str, Any]] = []
        for idx, row in enumerate(rows):
            ctx = row.get("input_context") or {}
            sql_ctx = ctx.get("sql_context") or ctx.get("schema")
            ref_sql = ctx.get("reference_sql") or ctx.get("query") or row.get("reference")
            if sql_ctx and ref_sql:
                cases.append(
                    {
                        "task_id": row.get("id") or f"row:{idx}",
                        "sql_context": sql_ctx,
                        "reference_sql": ref_sql,
                        "candidate_sql": ref_sql,
                    }
                )
        report = check_sql_worlds(cases, worlds=args.worlds)
        print(json.dumps(report))
        return 0 if report["passed"] else 2

    if args.cmd == "retention":
        if args.pair:
            pairs = [_parse_pair(p) for p in args.pair]
            rep = evaluate_retention_battery(
                pairs, max_drop=args.max_drop, alpha=args.alpha, z_loss=args.z_loss
            )
            print(json.dumps(rep))
            return 0 if rep["pass"] else 2
        if not args.base or not args.cand:
            parser.error("retention requires --base/--cand or repeatable --pair")
        rep = evaluate_retention(
            args.base, args.cand, max_drop=args.max_drop, alpha=args.alpha, z_loss=args.z_loss
        )
        print(json.dumps(rep))
        return 0 if rep["pass"] else 2

    if args.cmd == "promote":
        rep = evaluate_promotion(
            args.base,
            args.cand,
            min_n=args.min_n,
            z_threshold=args.z_threshold,
            require_evalue=args.require_evalue,
        )
        print(json.dumps(rep))
        return 0 if rep["promote"] else 2

    if args.cmd == "gate":
        pk = Path(args.public_key).read_text(encoding="utf-8").strip() if args.public_key else None
        bundle = load_bundle(args.bundle)
        policy = {
            "require_bundle_signature": not args.allow_unsigned_bundle,
            "require_grader_soundness": not args.allow_missing_grader,
        }
        rep = evaluate_pre_loop_gate(bundle, policy=policy, public_key_hex=pk)
        print(json.dumps(rep))
        return 0 if rep["passed"] else 2

    if args.cmd == "inspect":
        bundle = load_bundle(args.bundle)
        print(
            json.dumps(
                {
                    "schema_version": bundle["schema_version"],
                    "bundle_id": bundle["bundle_id"],
                    "task_suite": bundle["task_suite"],
                    "total_tasks": bundle["provenance_summary"]["total_tasks"],
                    "human_golden_ratio": bundle["provenance_summary"]["human_golden_ratio"],
                    "counts_by_split": bundle["provenance_summary"]["counts_by_split"],
                    "manifest_sha256": bundle["integrity"]["manifest_sha256"],
                    "signed": bundle.get("signature") is not None,
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "import":
        rows = import_preset(
            args.preset,
            args.input_path,
            args.source_uri,
            license=args.license,
            human_verified=args.human_verified,
        )
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        print(json.dumps({"status": "ok", "imported": len(rows), "out": args.out}))
        return 0

    parser.error(f"unknown subcommand: {args.cmd}")


if __name__ == "__main__":
    sys.exit(main())
