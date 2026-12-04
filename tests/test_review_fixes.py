"""Fixes from the 2026-12-04 review: Sigma metadata, gate reference split, pricing, stale bundles."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from detectforge.agent import model_rates, run_agentic_closed_loop, run_baseline_single_shot, run_offline_reference
from detectforge.corpus import REFERENCE_RULES, SCENARIOS
from detectforge.gate import evaluate_policy_gate
from detectforge.sigma_metadata import CANONICAL_LOGSOURCE, canonicalize_sigma_metadata, metadata_problems

MESSY = """title: x
logsource:
  product: endpoint
  service: sysmon_process
tags:
  - attack.credential_access
  - attack.t9999
detection:
  sel:
    CommandLine|contains: '.env'
  condition: sel
"""


def test_canonicalize_fixes_logsource_and_tags_only():
    out = canonicalize_sigma_metadata(MESSY, "sysmon_process", ["T1552.001", "T1027"])
    rule = yaml.safe_load(out)
    assert rule["logsource"] == CANONICAL_LOGSOURCE["sysmon_process"]
    assert rule["tags"] == ["attack.credential_access", "attack.t1552.001", "attack.t1027"]
    assert rule["detection"] == yaml.safe_load(MESSY)["detection"], "detection logic must not change"
    assert metadata_problems(out, "sysmon_process", ["T1552.001", "T1027"]) == []
    assert canonicalize_sigma_metadata(out, "sysmon_process", ["T1552.001", "T1027"]) == out, "idempotent"


def test_canonicalize_leaves_unparseable_yaml_for_the_syntax_check():
    broken = "title: x\ndetection: {sel: [unclosed\n"
    assert canonicalize_sigma_metadata(broken, "cloudtrail", ["T1648"]) == broken
    assert metadata_problems(broken, "cloudtrail", ["T1648"]) == []


@pytest.mark.parametrize("scn_id", list(SCENARIOS))
def test_reference_runs_pass_with_canonical_metadata(scn_id):
    res = run_offline_reference(scn_id)
    assert res.gate_verdict.passed
    assert "sigma_logsource_and_attack_tags_canonical" in res.gate_verdict.checks_passed
    brief, _ = SCENARIOS[scn_id]
    assert yaml.safe_load(res.proposal.sigma_yaml)["logsource"] == CANONICAL_LOGSOURCE[brief.log_source]


def test_gate_blocks_noncanonical_metadata_that_skipped_the_harness():
    res = run_offline_reference("SCN-04")
    raw = res.proposal.model_copy(update={"sigma_yaml": REFERENCE_RULES["SCN-04"]})  # untagged original
    brief, _ = SCENARIOS["SCN-04"]
    verdict = evaluate_policy_gate(brief, raw, res.replay_report)
    assert not verdict.passed
    assert any("Sigma metadata inconsistent" in f for f in verdict.failures)


def test_gate_guardrails_use_the_same_dev_events_as_the_agent(monkeypatch):
    import detectforge.gate as gate

    calls = []
    real = gate.log_source_events
    monkeypatch.setattr(gate, "log_source_events", lambda src, **kw: calls.append(kw) or real(src, **kw))
    run_offline_reference("SCN-01")
    assert calls and all(kw.get("split") == "dev" for kw in calls)


class _ExplodingClient:
    def __getattr__(self, name):
        raise AssertionError("API client used for an unpriced model")


def test_unknown_model_pricing_fails_before_any_api_call(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")
    with pytest.raises(ValueError, match="No pricing"):
        model_rates("o9-ultra")
    with pytest.raises(ValueError, match="No pricing"):
        run_baseline_single_shot("SCN-01", model="o9-ultra", client=_ExplodingClient())
    with pytest.raises(ValueError, match="No pricing"):
        run_agentic_closed_loop("SCN-01", model="o9-ultra", client=_ExplodingClient())


def test_cli_run_replaces_stale_bundle(tmp_path: Path, monkeypatch):
    from detectforge.cli import main

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-not-real")  # offline run; never read the real .env

    stale = tmp_path / "pr_bundle_SCN-01.json"
    stale.write_text(json.dumps({"scenario_id": "SCN-01", "status": "PENDING_HUMAN_APPROVAL"}))
    assert main(["run", "--scenario", "SCN-01", "--mode", "offline", "--out-dir", str(tmp_path)]) == 0
    assert "gate_attestation" in json.loads(stale.read_text()), "old unsigned bundle must be replaced"


def test_clear_stale_bundles_removes_only_named_scenarios(tmp_path: Path):
    from detectforge.cli import _clear_stale_bundles

    for scn in ("SCN-01", "SCN-02"):
        (tmp_path / f"pr_bundle_{scn}.json").write_text("{}")
    _clear_stale_bundles(tmp_path, ["SCN-01"])
    assert not (tmp_path / "pr_bundle_SCN-01.json").exists()
    assert (tmp_path / "pr_bundle_SCN-02.json").exists()
