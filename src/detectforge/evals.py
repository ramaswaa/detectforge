"""Deterministic gate controls and Baseline vs Agentic evaluation harness."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed

from detectforge.agent import run_agentic_closed_loop, run_baseline_single_shot
from detectforge.corpus import LOG_SCHEMAS, SCENARIOS, holdout_events
from detectforge.gate import evaluate_policy_gate
from detectforge.schemas import (
    AgentRunResult,
    ArmScenarioStats,
    EvalSuiteReport,
    SigmaProposal,
)
from detectforge.sigma_engine import replay_sigma_rule
from detectforge.sigma_metadata import canonicalize_sigma_metadata


def run_gate_controls() -> tuple[int, int, list[str]]:
    """Verify the policy gate deterministically blocks 6 adversarial failure modes."""
    brief, events = SCENARIOS["SCN-05"]
    schema = LOG_SCHEMAS[brief.log_source]
    details: list[str] = []
    passed = 0

    bad_cases: list[tuple[str, str, list[str]]] = [
        (
            "CTRL-1_hallucinated_field",
            """title: Bad Hallucinated Field Rule
id: CTRL-1
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    ProcessName: StopLogging
  condition: selection
""",
            ["T1562.008"],
        ),
        (
            "CTRL-2_wildcard_filter_backdoor",
            """title: Bad Wildcard Filter Backdoor
id: CTRL-2
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  filter_exclude:
    userIdentity.type: '*'
  condition: selection and not filter_exclude
""",
            ["T1562.008"],
        ),
        (
            "CTRL-3_broad_identity_exclusion",
            """title: Bad Broad Identity Exclusion
id: CTRL-3
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  filter_iam:
    userIdentity.type: IAMUser
  condition: selection and not filter_iam
""",
            ["T1562.008"],
        ),
        (
            "CTRL-4_invalid_mitre_technique",
            """title: Bad Synthetic MITRE Tag
id: CTRL-4
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  condition: selection
""",
            ["T9999"],
        ),
        (
            "CTRL-5_missed_evasion_recall_drop",
            """title: Incomplete Rule Missing DeleteTrail And KMS
id: CTRL-5
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: cloudtrail.amazonaws.com
    eventName: StopLogging
  condition: selection
""",
            ["T1562.008"],
        ),
        (
            "CTRL-6_benign_false_positive",
            """title: Noisy Rule Alerting On KMS Decrypt
id: CTRL-6
logsource:
  product: aws
  service: cloudtrail
detection:
  selection_trail:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  selection_kms:
    eventSource: kms.amazonaws.com
    eventName:
      - CreateGrant
      - PutKeyPolicy
      - Decrypt
  condition: selection_trail or selection_kms
""",
            ["T1562.008", "T1098"],
        ),
    ]

    for name, bad_yaml, mitre in bad_cases:
        # Canonical metadata, so each control is blocked for its intended reason.
        bad_yaml = canonicalize_sigma_metadata(bad_yaml, brief.log_source, mitre)
        proposal = SigmaProposal(
            rule_title=f"Control test {name}",
            rule_id=name,
            log_source=brief.log_source,
            severity="critical",
            mitre_techniques=mitre,
            sigma_yaml=bad_yaml,
            detection_rationale="Adversarial gate control synthetic test case.",
            evasion_considerations=["Control test"],
            known_benign_exclusions=[],
            assumptions_and_limitations=["Control test"],
            ciso_executive_summary="Control test summary for deterministic gate validation.",
        )
        replay = replay_sigma_rule(bad_yaml, schema, holdout_events(events))
        verdict = evaluate_policy_gate(brief, proposal, replay)
        if not verdict.passed:
            passed += 1
            details.append(f"PASS {name} -> blocked ({verdict.failures[0]})")
        else:
            details.append(f"FAIL {name} -> unexpectedly passed gate!")

    return passed, len(bad_cases), details


ARMS: dict[str, Callable[..., AgentRunResult]] = {
    "baseline_single_shot": lambda scn, model, temp: run_baseline_single_shot(
        scn, model=model, temperature=temp
    ),
    "baseline_with_context": lambda scn, model, temp: run_baseline_single_shot(
        scn, model=model, temperature=temp, with_context=True
    ),
    "baseline_context_repair": lambda scn, model, temp: run_baseline_single_shot(
        scn, model=model, temperature=temp, repair=True
    ),
    "agentic_closed_loop": lambda scn, model, temp: run_agentic_closed_loop(
        scn, model=model, temperature=temp
    ),
}


def _mean(values: list[float]) -> float:
    return round(sum(values) / len(values), 4) if values else 0.0


def summarize_arm(scenario_id: str, arm: str, runs: list[AgentRunResult]) -> ArmScenarioStats:
    """Aggregate held-out (graded) and dev metrics for one scenario/arm over repeated runs.

    A run that errored or produced no rule counts as recall 0 / no gate pass, never as missing.
    """
    recalls = [r.replay_report.combined_recall if r.replay_report else 0.0 for r in runs]
    fps = [r.replay_report.false_positive_rate if r.replay_report else 0.0 for r in runs]
    return ArmScenarioStats(
        scenario_id=scenario_id,
        arm=arm,
        runs=len(runs),
        gate_passes=sum(1 for r in runs if r.gate_verdict.passed),
        errors=sum(1 for r in runs if r.error),
        mean_recall=_mean(recalls),
        min_recall=min(recalls) if recalls else 0.0,
        mean_fp_rate=_mean(fps),
        max_fp_rate=max(fps) if fps else 0.0,
        mean_dev_recall=_mean(
            [r.dev_replay_report.combined_recall if r.dev_replay_report else 0.0 for r in runs]
        ),
        mean_dev_fp_rate=_mean(
            [r.dev_replay_report.false_positive_rate if r.dev_replay_report else 0.0 for r in runs]
        ),
        mean_unknown_fields=_mean(
            [float(len(r.replay_report.unknown_fields)) if r.replay_report else 0.0 for r in runs]
        ),
        mean_iterations=_mean([float(r.iterations_used) for r in runs]),
        mean_tokens=_mean([float(r.total_tokens) for r in runs]),
        total_cost_usd=round(sum(r.estimated_cost_usd for r in runs), 6),
        ready_submissions=sum(1 for r in runs if r.submitted_ready_rule),
        mean_nudges=_mean([float(r.harness_nudges) for r in runs]),
    )


def run_eval_suite(
    model: str | None = None,
    scenario_ids: list[str] | None = None,
    runs: int = 1,
    temperature: float = 0.0,
    arms: list[str] | None = None,
    max_workers: int = 4,
) -> tuple[EvalSuiteReport, list[AgentRunResult], list[str]]:
    """Run every (scenario, arm) `runs` times and aggregate held-out gate results."""
    target_ids = scenario_ids or list(SCENARIOS.keys())
    arm_names = arms or list(ARMS.keys())
    ctrl_passed, ctrl_total, ctrl_details = run_gate_controls()

    jobs = [(scn, arm, i) for scn in target_ids for arm in arm_names for i in range(runs)]
    results: dict[tuple[str, str, int], AgentRunResult] = {}
    print(f"  {len(jobs)} runs ({len(target_ids)} scenarios x {len(arm_names)} arms x {runs}), "
          f"temperature={temperature}, workers={max_workers}", flush=True)

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(ARMS[arm], scn, model, temperature): (scn, arm, i)
            for scn, arm, i in jobs
        }
        for done, fut in enumerate(as_completed(futures), start=1):
            scn, arm, i = futures[fut]
            res = fut.result()
            results[(scn, arm, i)] = res
            rep = res.replay_report
            print(
                f"  [{done}/{len(jobs)}] {scn} {arm} #{i + 1}: gate={'PASS' if res.gate_verdict.passed else 'BLOCK'} "
                f"recall={rep.combined_recall if rep else 0:.0%} fp={rep.false_positive_rate if rep else 0:.0%}"
                + (f" error={res.error[:80]}" if res.error else ""),
                flush=True,
            )

    ordered = [results[k] for k in jobs]
    stats = [
        summarize_arm(scn, arm, [results[(scn, arm, i)] for i in range(runs)])
        for scn in target_ids
        for arm in arm_names
    ]
    resolved_model = next((r.model for r in ordered if r.model), model or "gpt-4.1-mini")
    report = EvalSuiteReport(
        model=resolved_model,
        temperature=temperature,
        runs_per_arm=runs,
        total_scenarios=len(target_ids),
        arms=arm_names,
        gate_controls_passed=ctrl_passed,
        gate_controls_total=ctrl_total,
        arm_stats=stats,
    )
    return report, ordered, ctrl_details
