"""Offline tests for the repeated-run, multi-arm eval harness (no API calls)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from detectforge import evals
from detectforge.agent import run_baseline_single_shot, run_offline_reference
from detectforge.corpus import SCENARIOS, holdout_events
from detectforge.gate import evaluate_policy_gate
from detectforge.report import render_html_report
from detectforge.schemas import AgentRunResult


class _FakeCompletions:
    def __init__(self, proposal):
        self.proposal = proposal
        self.calls: list[dict] = []

    def parse(self, **kwargs):
        self.calls.append(kwargs)
        msg = SimpleNamespace(parsed=self.proposal)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)


def _fake_client(proposal):
    completions = _FakeCompletions(proposal)
    return SimpleNamespace(chat=SimpleNamespace(completions=completions)), completions


def test_context_baseline_gets_agent_context_but_no_holdout(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    ref = run_offline_reference("SCN-01").proposal
    client, completions = _fake_client(ref)

    res = run_baseline_single_shot("SCN-01", client=client, with_context=True, temperature=0.5)
    assert res.mode == "baseline_with_context"
    call = completions.calls[0]
    assert call["temperature"] == 0.5
    prompt = json.dumps(call["messages"])
    assert "requestParameters.roleArn" in prompt  # schema present
    assert "SCN01-BEN-1" in prompt  # dev benign sample present
    assert "HELD-OUT" in prompt  # same grading note as the agent
    _, events = SCENARIOS["SCN-01"]
    leaked = [e.event_id for e in holdout_events(events) if e.event_id in prompt]
    assert leaked == []
    assert res.gate_verdict.passed  # reference rule passes held-out

    naive_client, naive_calls = _fake_client(ref)
    naive = run_baseline_single_shot("SCN-01", client=naive_client)
    assert naive.mode == "baseline_single_shot"
    assert "requestParameters.roleArn" not in json.dumps(naive_calls.calls[0]["messages"])


def test_eval_suite_aggregates_repeated_runs(monkeypatch, tmp_path: Path) -> None:
    def ok(scn, model, temp):
        return run_offline_reference(scn)

    def broken(scn, model, temp):
        brief, _ = SCENARIOS[scn]
        return AgentRunResult(
            scenario_id=scn, mode="baseline_single_shot", model="fake", iterations_used=1,
            gate_verdict=evaluate_policy_gate(brief, None, None), error="boom",
        )

    monkeypatch.setattr(evals, "ARMS", {"baseline_single_shot": broken, "agentic_closed_loop": ok})
    report, runs, _ = evals.run_eval_suite(scenario_ids=["SCN-01", "SCN-05"], runs=3, max_workers=2)

    assert len(runs) == 2 * 2 * 3
    assert report.arm_pass_total("agentic_closed_loop") == (6, 6)
    assert report.arm_pass_total("baseline_single_shot") == (0, 6)
    broken_stats = [s for s in report.arm_stats if s.arm == "baseline_single_shot"]
    assert all(s.errors == 3 and s.mean_recall == 0.0 for s in broken_stats)

    html_text = render_html_report(runs[:2], tmp_path / "r.html", eval_report=report).read_text()
    assert "Gate passes" in html_text
    assert "Closed-loop agent: <strong>6/6</strong>" in html_text
    assert "3/3" in html_text and "0/3" in html_text


class _SeqCompletions:
    """Returns the given proposals in order, one per call."""

    def __init__(self, proposals):
        self.proposals = list(proposals)
        self.calls: list[dict] = []

    def parse(self, **kwargs):
        self.calls.append({**kwargs, "messages": list(kwargs["messages"])})
        p = self.proposals[len(self.calls) - 1]
        msg = SimpleNamespace(parsed=p, content=p.model_dump_json())
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)


def test_repair_arm_retries_once_with_compiler_feedback_only(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    ref = run_offline_reference("SCN-01").proposal
    broken = ref.model_copy(
        update={"sigma_yaml": ref.sigma_yaml.replace("eventName", "eventNmae", 1)}
    )
    completions = _SeqCompletions([broken, ref])
    client = SimpleNamespace(chat=SimpleNamespace(completions=completions))

    res = run_baseline_single_shot("SCN-01", client=client, repair=True)
    assert res.mode == "baseline_context_repair"
    assert res.iterations_used == 2 and len(completions.calls) == 2
    feedback_msg = completions.calls[1]["messages"][-1]["content"]
    assert "eventNmae" in feedback_msg  # compiler feedback names the unknown field
    for leak in ("recall", "false_positive", "missed", "guardrail", "SCN01-"):
        assert leak not in feedback_msg
    assert "requestParameters.roleArn" in json.dumps(completions.calls[0]["messages"])  # has context
    assert res.gate_verdict.passed


def test_repair_arm_does_not_retry_a_rule_that_compiles(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    ref = run_offline_reference("SCN-02").proposal
    completions = _SeqCompletions([ref, ref])
    client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    res = run_baseline_single_shot("SCN-02", client=client, repair=True)
    assert res.iterations_used == 1 and len(completions.calls) == 1


def test_repair_arm_caps_at_one_retry(monkeypatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    ref = run_offline_reference("SCN-03").proposal
    broken = ref.model_copy(update={"sigma_yaml": "detection: [unclosed"})
    completions = _SeqCompletions([broken, broken, broken])
    client = SimpleNamespace(chat=SimpleNamespace(completions=completions))
    res = run_baseline_single_shot("SCN-03", client=client, repair=True)
    assert len(completions.calls) == 2
    assert not res.gate_verdict.passed


def test_compile_feedback_hides_event_ids() -> None:
    from detectforge.agent import compile_feedback

    bad = "title: x\nlogsource: {product: aws}\ndetection:\n  sel: {eventName: StopLogging}\n  condition: sel and eventName == 'x'\n"
    fb = compile_feedback(bad, "cloudtrail")
    assert fb is not None and fb["syntax_error"].startswith("Evaluation error: ")
    assert "SCN" not in json.dumps(fb)
