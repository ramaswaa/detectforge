"""End-to-end offline pipeline, report rendering, and HITL approval tests."""

from __future__ import annotations

import json
from pathlib import Path

from detectforge.agent import run_offline_reference
from detectforge.corpus import SCENARIOS
from detectforge.report import (
    render_html_report,
    sign_approval_bundle,
    write_approval_bundle,
    write_audit_jsonl,
)


def test_offline_reference_pipeline_and_hitl_approval(tmp_path: Path) -> None:
    runs = [run_offline_reference(scn_id) for scn_id in SCENARIOS]
    for run in runs:
        assert run.gate_verdict.passed is True
        assert run.gate_verdict.siem_push_executed is False
        assert run.gate_verdict.requires_human_approval is True
        assert run.gate_verdict.approval_hash is not None

    audit_path = write_audit_jsonl(runs, tmp_path / "audit.jsonl")
    assert audit_path.is_file()
    lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == len(SCENARIOS)

    html_path = render_html_report(runs, tmp_path / "report.html")
    html_text = html_path.read_text(encoding="utf-8")
    assert "DetectForge" in html_text
    assert "SCN-05" in html_text

    bundle_path = write_approval_bundle(runs[0], tmp_path / "bundle.json")
    signed = sign_approval_bundle(bundle_path, approver="soc-lead@acme.corp")
    assert signed["approved_by"] == "soc-lead@acme.corp"
    updated = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert updated["status"] == "HUMAN_APPROVED_READY_FOR_SIEM_PR"


def test_render_html_handles_error_run_with_none_replay(tmp_path: Path) -> None:
    from detectforge.gate import evaluate_policy_gate
    from detectforge.schemas import AgentRunResult

    brief, _ = SCENARIOS["SCN-01"]
    failed = AgentRunResult(
        scenario_id="SCN-01",
        mode="agentic_closed_loop",
        model="gpt-4.1-mini",
        iterations_used=1,
        gate_verdict=evaluate_policy_gate(brief, None, None),
        error="Simulated connection timeout",
    )
    out = render_html_report([failed], tmp_path / "failed_report.html")
    text = out.read_text(encoding="utf-8")
    assert "Recall: N/A" in text
    assert "Simulated connection timeout" in text
