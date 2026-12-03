"""Dev/held-out split: the agent can only see dev events, and the gate grades on held-out events."""

from __future__ import annotations

import json

from detectforge.agent import _execute_tool, run_offline_reference
from detectforge.corpus import LOG_SCHEMAS, SCENARIOS, dev_events, holdout_events
from detectforge.gate import evaluate_policy_gate
from detectforge.schemas import SigmaProposal
from detectforge.sigma_engine import replay_sigma_rule

MATCH_ALL_CLOUDTRAIL = """title: Match everything
id: T-ALL
detection:
  selection:
    eventSource|contains: amazonaws
  condition: selection
"""


def test_every_scenario_has_disjoint_dev_and_sizeable_holdout() -> None:
    all_ids: set[str] = set()
    for scn_id, (_, events) in SCENARIOS.items():
        dev, hold = dev_events(events), holdout_events(events)
        assert dev and hold, scn_id
        assert len(dev) + len(hold) == len(events)
        assert sum(e.kind != "benign" for e in hold) >= 3, scn_id
        assert sum(e.kind == "benign" for e in hold) >= 10, scn_id
        ids = [e.event_id for e in events]
        assert len(ids) == len(set(ids)), f"duplicate event ids in {scn_id}"
        assert not (set(ids) & all_ids)
        all_ids.update(ids)


def test_agent_tools_never_expose_holdout_events() -> None:
    for scn_id in ("SCN-01", "SCN-05"):
        brief, events = SCENARIOS[scn_id]
        hold_ids = {e.event_id for e in holdout_events(events)}
        # Pass ALL events on purpose: the tool layer itself must filter.
        benign, _ = _execute_tool("sample_benign_logs", {}, brief, events)
        replay, _ = _execute_tool(
            "run_replay_validation",
            {"sigma_yaml": MATCH_ALL_CLOUDTRAIL, "mitre_techniques": ["T1098"]},
            brief,
            events,
        )
        blob = json.dumps(benign) + json.dumps(replay)
        leaked = [i for i in hold_ids if i in blob]
        assert leaked == [], f"{scn_id} leaked held-out events to the agent: {leaked}"


def _proposal(brief, yaml_text: str) -> SigmaProposal:
    return SigmaProposal(
        rule_title="Overfit test rule",
        rule_id="OVERFIT",
        log_source=brief.log_source,
        severity="high",
        mitre_techniques=brief.expected_mitre_techniques,
        sigma_yaml=yaml_text,
        detection_rationale="Rule tuned only to the dev sample.",
        evasion_considerations=["none"],
        assumptions_and_limitations=["none"],
        ciso_executive_summary="Overfit rule used to prove the held-out gate works.",
    )


def test_rule_overfit_to_dev_passes_dev_but_is_blocked_on_holdout() -> None:
    # Only recognises the two policy shapes seen in dev (an ARN or a '*'): perfect on dev,
    # misses a held-out policy that names an external account by bare account ID.
    overfit = """title: Overfit CloudTrail/KMS rule
id: OVERFIT-5
detection:
  selection_trail:
    eventSource: cloudtrail.amazonaws.com
    eventName:
      - StopLogging
      - DeleteTrail
  selection_grant:
    eventSource: kms.amazonaws.com
    eventName: CreateGrant
  selection_policy:
    eventSource: kms.amazonaws.com
    eventName: PutKeyPolicy
    requestParameters.policy|contains:
      - 'arn:aws:iam::'
      - '*'
  filter_admin:
    userIdentity.arn|startswith: arn:aws:sts::123456789012:assumed-role/security-kms-admin/
  condition: selection_trail or ((selection_grant or selection_policy) and not filter_admin)
"""
    brief, events = SCENARIOS["SCN-05"]
    schema = LOG_SCHEMAS[brief.log_source]
    dev_rep = replay_sigma_rule(overfit, schema, dev_events(events))
    assert dev_rep.combined_recall == 1.0 and dev_rep.false_positive_rate == 0.0

    hold_rep = replay_sigma_rule(overfit, schema, holdout_events(events))
    assert hold_rep.missed_attack_ids == ["SCN05-H5-EVA-4"]  # external account by bare ID
    verdict = evaluate_policy_gate(brief, _proposal(brief, overfit), hold_rep)
    assert verdict.passed is False


def test_former_holdout_v2_is_now_dev() -> None:
    for _, events in SCENARIOS.values():
        assert all(e.split == "dev" for e in events if "-D2-" in e.event_id)
        assert all("-H5-" in e.event_id for e in holdout_events(events))


def test_offline_reference_reports_both_dev_and_holdout() -> None:
    for scn_id in SCENARIOS:
        run = run_offline_reference(scn_id)
        assert run.dev_replay_report is not None and run.replay_report is not None
        held = {r.event_id for r in run.replay_report.event_results}
        dev = {r.event_id for r in run.dev_replay_report.event_results}
        assert held and dev and not (held & dev)
        assert all("-H5-" in i for i in held)
        assert run.gate_verdict.passed, f"{scn_id}: {run.gate_verdict.failures}"
