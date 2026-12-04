"""Agent loop harness: the agent must validate before finishing, and a hidden dev slice is reported only as counts."""

from __future__ import annotations

import json
from types import SimpleNamespace

from detectforge.agent import _execute_tool, run_agentic_closed_loop, run_offline_reference
from detectforge.corpus import REFERENCE_RULES, SCENARIOS, dev_events, holdout_events, split_dev
from detectforge.schemas import SigmaProposal



def _detection(sigma_yaml: str):
    """Which rule was submitted: compare detection logic (metadata is canonicalized by the harness)."""
    import yaml

    return yaml.safe_load(sigma_yaml)["detection"]

def _tool_msg(name: str, args: dict, call_id: str):
    tc = SimpleNamespace(id=call_id, function=SimpleNamespace(name=name, arguments=json.dumps(args)))
    return SimpleNamespace(content="", tool_calls=[tc])


def _stop_msg():
    return SimpleNamespace(content="done", tool_calls=None)


class _ScriptedClient:
    """create() replays scripted assistant messages; parse() returns a proposal with a DIFFERENT yaml."""

    def __init__(self, script, final_proposal):
        self.script = list(script)
        self.create_calls: list[list[dict]] = []
        self.final_proposal = final_proposal
        self.chat = SimpleNamespace(completions=self)

    def create(self, **kwargs):
        self.create_calls.append(list(kwargs["messages"]))
        msg = self.script.pop(0) if self.script else _stop_msg()
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)

    def parse(self, **kwargs):
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(parsed=self.final_proposal))], usage=None
        )


def _proposal(yaml_text: str) -> SigmaProposal:
    return run_offline_reference("SCN-01").proposal.model_copy(update={"sigma_yaml": yaml_text})


def _overfit_scn01_rule() -> str:
    """Reference rule plus an exclusion for each hidden-check malicious event's source IP."""
    _, events = SCENARIOS["SCN-01"]
    _, check = split_dev(events)
    ips = sorted({e.payload["sourceIPAddress"] for e in check if e.kind != "benign"})
    rule = REFERENCE_RULES["SCN-01"].replace(
        "  condition: selection_lambda and not filter_approved_cicd",
        "  filter_seen:\n    sourceIPAddress:\n"
        + "".join(f"      - '{ip}'\n" for ip in ips)
        + "  condition: selection_lambda and not filter_approved_cicd and not filter_seen",
    )
    return rule


def test_split_dev_is_disjoint_stratified_and_deterministic() -> None:
    for _, events in SCENARIOS.values():
        visible, check = split_dev(events)
        assert {e.event_id for e in visible} | {e.event_id for e in check} == {e.event_id for e in dev_events(events)}
        assert not ({e.event_id for e in visible} & {e.event_id for e in check})
        assert any(e.kind != "benign" for e in check) and any(e.kind == "benign" for e in check)
        assert any(e.kind != "benign" for e in visible) and any(e.kind == "benign" for e in visible)
        assert split_dev(events) == (visible, check)


def test_tools_never_show_hidden_check_events() -> None:
    for scn_id, (brief, events) in SCENARIOS.items():
        _, check = split_dev(events)
        hidden = {e.event_id for e in check} | {e.event_id for e in holdout_events(events)}
        benign, _ = _execute_tool("sample_benign_logs", {}, brief, events)
        replay, _ = _execute_tool(
            "run_replay_validation",
            {"sigma_yaml": "title: x\ndetection:\n  sel: {eventName: nothing}\n  condition: sel\n", "mitre_techniques": []},
            brief, events,
        )
        text = json.dumps(benign) + json.dumps(replay)
        assert not [i for i in hidden if i in text], scn_id


def test_reference_rule_is_ready_and_overfit_rule_fails_hidden_check() -> None:
    brief, events = SCENARIOS["SCN-01"]
    ok, _ = _execute_tool("run_replay_validation", {"sigma_yaml": REFERENCE_RULES["SCN-01"], "mitre_techniques": ["T1648"]}, brief, events)
    assert ok["ready_to_submit"] is True and ok["hidden_check"]["passed"] is True

    bad, _ = _execute_tool("run_replay_validation", {"sigma_yaml": _overfit_scn01_rule(), "mitre_techniques": ["T1648"]}, brief, events)
    assert bad["combined_recall"] == 1.0 and bad["false_positive_rate"] == 0.0  # perfect on visible
    assert bad["hidden_check"]["passed"] is False and bad["hidden_check"]["malicious_missed"] > 0
    assert bad["ready_to_submit"] is False


def test_agent_cannot_finish_without_validating(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    ref = REFERENCE_RULES["SCN-01"]
    script = [
        _tool_msg("get_log_schema", {"log_source": "cloudtrail"}, "c1"),
        _stop_msg(),  # tries to finish without validating -> nudged
        _tool_msg("run_replay_validation", {"scenario_id": "SCN-01", "sigma_yaml": ref, "mitre_techniques": ["T1648"]}, "c2"),
        _stop_msg(),  # now allowed
    ]
    client = _ScriptedClient(script, _proposal("title: untested\ndetection:\n  s: {eventName: x}\n  condition: s\n"))
    res = run_agentic_closed_loop("SCN-01", client=client)
    assert res.harness_nudges == 1
    assert res.iterations_used == 1
    assert res.submitted_ready_rule is True
    assert _detection(res.proposal.sigma_yaml) == _detection(ref)  # untested YAML from the final step is replaced
    nudge = client.create_calls[2][-1]["content"]
    assert "not validated" in nudge
    assert res.gate_verdict.passed


def test_agent_is_nudged_when_hidden_check_fails(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    overfit, ref = _overfit_scn01_rule(), REFERENCE_RULES["SCN-01"]
    script = [
        _tool_msg("run_replay_validation", {"scenario_id": "SCN-01", "sigma_yaml": overfit, "mitre_techniques": ["T1648"]}, "c1"),
        _stop_msg(),
        _tool_msg("run_replay_validation", {"scenario_id": "SCN-01", "sigma_yaml": ref, "mitre_techniques": ["T1648"]}, "c2"),
        _stop_msg(),
    ]
    client = _ScriptedClient(script, _proposal(ref))
    res = run_agentic_closed_loop("SCN-01", client=client)
    assert res.harness_nudges == 1 and res.iterations_used == 2
    nudge = client.create_calls[2][-1]["content"]
    assert "hidden check: missed" in nudge
    _, check = split_dev(SCENARIOS["SCN-01"][1])
    assert not [e.event_id for e in check if e.event_id in nudge]


def test_agent_out_of_turns_submits_last_tested_rule(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    overfit = _overfit_scn01_rule()
    script = [_tool_msg("run_replay_validation", {"scenario_id": "SCN-01", "sigma_yaml": overfit, "mitre_techniques": ["T1648"]}, "c1")]
    client = _ScriptedClient(script, _proposal("title: other\n"))
    res = run_agentic_closed_loop("SCN-01", client=client, max_tool_turns=3)
    assert res.submitted_ready_rule is False
    assert _detection(res.proposal.sigma_yaml) == _detection(overfit)


def test_out_of_turns_submits_best_rule_not_last(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    overfit = _overfit_scn01_rule()  # clean on visible, fails hidden check
    broken = "title: broken\ndetection:\n  sel: {eventName: [unclosed\n  condition: sel\n"
    script = [
        _tool_msg("run_replay_validation", {"scenario_id": "SCN-01", "sigma_yaml": overfit, "mitre_techniques": ["T1648"]}, "c1"),
        _tool_msg("run_replay_validation", {"scenario_id": "SCN-01", "sigma_yaml": broken, "mitre_techniques": ["T1648"]}, "c2"),
    ]
    client = _ScriptedClient(script, _proposal("title: other\n"))
    res = run_agentic_closed_loop("SCN-01", client=client, max_tool_turns=2)
    assert res.iterations_used == 2
    assert _detection(res.proposal.sigma_yaml) == _detection(overfit)  # the better, earlier rule, not the broken last one
    assert res.submitted_ready_rule is False


def test_candidate_rank_orders_by_dev_signals() -> None:
    from detectforge.agent import candidate_rank

    brief, events = SCENARIOS["SCN-01"]
    def res(y):
        return _execute_tool("run_replay_validation", {"sigma_yaml": y, "mitre_techniques": ["T1648"]}, brief, events)[0]
    ref, overfit = res(REFERENCE_RULES["SCN-01"]), res(_overfit_scn01_rule())
    broken = res("title: b\ndetection:\n  condition: nope\n")
    assert candidate_rank(ref, 0) > candidate_rank(overfit, 1) > candidate_rank(broken, 2)
