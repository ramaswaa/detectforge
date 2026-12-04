"""Command-line interface for DetectForge."""

from __future__ import annotations

import argparse
from pathlib import Path

from detectforge.agent import (
    run_agentic_closed_loop,
    run_baseline_single_shot,
    run_offline_reference,
)
from detectforge.corpus import SCENARIOS
from detectforge.env import load_openai_credentials
from detectforge.schemas import AgentRunResult
from detectforge.signing import SignatureError
from detectforge.evals import run_eval_suite, run_gate_controls
from detectforge.report import (
    render_html_report,
    sign_approval_bundle,
    verify_approved_bundle,
    write_approval_bundle,
    write_audit_jsonl,
)


def _clear_stale_bundles(out_dir: Path, scenario_ids) -> None:
    """Delete earlier PR bundles for these scenarios, so a scenario that fails this
    run cannot leave an old (possibly unsigned) bundle that looks current."""
    for scn_id in scenario_ids:
        (out_dir / f"pr_bundle_{scn_id}.json").unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="detectforge",
        description="Evidence-first agentic detection engineering & attack-replay validation.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=None,
        help="Optional path to .env containing OPENAI_API_KEY.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run a single purple-team scenario.")
    p_run.add_argument("--scenario", choices=list(SCENARIOS.keys()), default="SCN-01")
    p_run.add_argument(
        "--mode",
        choices=["agentic", "baseline", "offline"],
        default="agentic",
    )
    p_run.add_argument("--model", default=None)
    p_run.add_argument("--out-dir", type=Path, default=Path("results"))

    p_demo = sub.add_parser("demo", help="Run all 5 scenarios (offline or --live OpenAI).")
    p_demo.add_argument("--live", action="store_true", help="Use OpenAI API instead of offline reference.")
    p_demo.add_argument("--model", default=None)
    p_demo.add_argument("--out-dir", type=Path, default=Path("results"))

    p_eval = sub.add_parser(
        "eval",
        help="Run Baseline vs Agentic benchmark + 6 deterministic Gate Controls.",
    )
    p_eval.add_argument("--model", default=None)
    p_eval.add_argument("--scenarios", nargs="*", default=None)
    p_eval.add_argument("--runs", type=int, default=1, help="Repeated runs per (scenario, arm).")
    p_eval.add_argument("--temperature", type=float, default=0.0)
    p_eval.add_argument(
        "--arms",
        nargs="*",
        choices=["baseline_single_shot", "baseline_with_context", "baseline_context_repair", "agentic_closed_loop"],
        default=None,
    )
    p_eval.add_argument("--workers", type=int, default=4)
    p_eval.add_argument("--out-dir", type=Path, default=Path("results"))

    p_app = sub.add_parser(
        "approve",
        help="Human-in-the-loop sign-off on an exported draft SIEM PR bundle.",
    )
    p_app.add_argument("--bundle", type=Path, required=True)
    p_app.add_argument("--approver", required=True)

    p_ver = sub.add_parser(
        "verify",
        help="Deploy-side check that an approved bundle's gate attestation and approval verify.",
    )
    p_ver.add_argument("--bundle", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command not in ("approve", "verify"):  # signing needs no model key
        load_openai_credentials(env_file=args.env_file)

    if args.command == "run":
        _clear_stale_bundles(args.out_dir, [args.scenario])
        if args.mode == "offline":
            res = run_offline_reference(args.scenario)
        elif args.mode == "baseline":
            res = run_baseline_single_shot(args.scenario, model=args.model)
        else:
            res = run_agentic_closed_loop(args.scenario, model=args.model)

        audit_path = write_audit_jsonl([res], args.out_dir / f"audit_{args.scenario}.jsonl")
        html_path = render_html_report([res], args.out_dir / f"report_{args.scenario}.html")
        print(f"[{res.scenario_id}] mode={res.mode} gate={res.gate_verdict.status} passed={res.gate_verdict.passed}")
        if res.replay_report:
            print(
                f"  recall={res.replay_report.combined_recall:.0%} "
                f"fp_rate={res.replay_report.false_positive_rate:.0%} "
                f"unknown_fields={res.replay_report.unknown_fields} (held-out)"
            )
        if res.dev_replay_report:
            print(
                f"  dev_recall={res.dev_replay_report.combined_recall:.0%} "
                f"dev_fp_rate={res.dev_replay_report.false_positive_rate:.0%}"
            )
        if res.gate_verdict.failures:
            print(f"  failures={res.gate_verdict.failures}")
        if res.gate_verdict.passed:
            bundle_path = write_approval_bundle(
                res, args.out_dir / f"pr_bundle_{args.scenario}.json"
            )
            print(f"  draft_pr_bundle={bundle_path}")
        print(f"  audit={audit_path}")
        print(f"  report={html_path}")
        return 0 if res.gate_verdict.passed else 1

    if args.command == "demo":
        _clear_stale_bundles(args.out_dir, SCENARIOS)
        ctrl_pass, ctrl_total, ctrl_details = run_gate_controls()
        print(f"Gate Controls: {ctrl_pass}/{ctrl_total} passed")
        for line in ctrl_details:
            print(f"  {line}")

        runs = []
        for scn_id in SCENARIOS:
            res = (
                run_agentic_closed_loop(scn_id, model=args.model)
                if args.live
                else run_offline_reference(scn_id)
            )
            runs.append(res)
            rep = res.replay_report
            print(
                f"[{scn_id}] gate={res.gate_verdict.status} "
                f"recall={rep.combined_recall if rep else 0:.0%} "
                f"fp={rep.false_positive_rate if rep else 0:.0%} (held-out) "
                f"alerts={len(res.sanitization_alerts)}"
            )
            if res.gate_verdict.passed:
                write_approval_bundle(res, args.out_dir / f"pr_bundle_{scn_id}.json")

        audit_path = write_audit_jsonl(runs, args.out_dir / "audit_demo.jsonl")
        html_path = render_html_report(runs, args.out_dir / "report_demo.html")
        print(f"Audit log: {audit_path}")
        print(f"HTML report: {html_path}")
        return 0 if (ctrl_pass == ctrl_total and all(r.gate_verdict.passed for r in runs)) else 1

    if args.command == "eval":
        _clear_stale_bundles(args.out_dir, SCENARIOS)
        eval_report, all_runs, ctrl_details = run_eval_suite(
            model=args.model,
            scenario_ids=args.scenarios,
            runs=args.runs,
            temperature=args.temperature,
            arms=args.arms,
            max_workers=args.workers,
        )
        print(
            f"Gate Controls: {eval_report.gate_controls_passed}/{eval_report.gate_controls_total}"
        )
        for line in ctrl_details:
            print(f"  {line}")
        print(
            f"Benchmark ({eval_report.model}, T={eval_report.temperature}, "
            f"{eval_report.runs_per_arm} runs/arm) — held-out gate passes:"
        )
        for arm in eval_report.arms:
            passes, total = eval_report.arm_pass_total(arm)
            print(f"  {arm:24} {passes}/{total}")
        for st in eval_report.arm_stats:
            print(
                f"  {st.scenario_id} {st.arm:24} pass={st.gate_passes}/{st.runs} "
                f"recall={st.mean_recall:.0%} (min {st.min_recall:.0%}, dev {st.mean_dev_recall:.0%}) "
                f"fp={st.mean_fp_rate:.0%} (max {st.max_fp_rate:.0%}) unk={st.mean_unknown_fields:.1f} "
                f"iters={st.mean_iterations:.1f} cost=${st.total_cost_usd:.4f}"
                + (f" errors={st.errors}" if st.errors else "")
                + (
                    f" ready={st.ready_submissions}/{st.runs} nudges={st.mean_nudges:.1f}"
                    if st.arm == "agentic_closed_loop"
                    else ""
                )
            )
        print(f"Total API cost: ${sum(r.estimated_cost_usd for r in all_runs):.4f}")

        agentic_runs = [r for r in all_runs if r.mode == "agentic_closed_loop"]
        bundled: set[str] = set()
        for res in agentic_runs:
            if res.gate_verdict.passed and res.scenario_id not in bundled:
                write_approval_bundle(res, args.out_dir / f"pr_bundle_{res.scenario_id}.json")
                bundled.add(res.scenario_id)
        # Show one agentic run per scenario in the detail cards (first run; all runs are in the audit log).
        first_per_scn: dict[str, AgentRunResult] = {}
        for res in agentic_runs or all_runs:
            first_per_scn.setdefault(res.scenario_id, res)
        audit_path = write_audit_jsonl(all_runs, args.out_dir / "audit_eval.jsonl")
        html_path = render_html_report(
            list(first_per_scn.values()), args.out_dir / "report_eval.html", eval_report=eval_report
        )
        print(f"Audit log: {audit_path}")
        print(f"HTML report: {html_path}")
        return 0 if eval_report.gate_controls_passed == eval_report.gate_controls_total else 1

    if args.command == "approve":
        try:
            signed = sign_approval_bundle(args.bundle, args.approver)
        except SignatureError as exc:
            print(f"REFUSED: {exc}")
            return 2
        print(
            f"Approved {signed['scenario_id']} by {signed['approved_by']} "
            f"(sha256={signed['approval_hash_sha256']}, key_id={signed['key_id']})"
        )
        return 0

    if args.command == "verify":
        try:
            info = verify_approved_bundle(args.bundle)
        except SignatureError as exc:
            print(f"INVALID: {exc}")
            return 2
        print(
            f"VALID: {info['scenario_id']} approved by {info['approved_by']} "
            f"at {info['approved_at_utc']} (key_id={info['key_id']})"
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
