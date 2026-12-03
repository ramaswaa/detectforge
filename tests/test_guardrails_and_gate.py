"""Unit tests for prompt-injection sanitization, safety guardrails, and policy gate."""

from __future__ import annotations

from detectforge.corpus import SCENARIOS
from detectforge.evals import run_gate_controls
from detectforge.guardrails import (
    compute_approval_hash,
    inspect_sigma_rule_safety,
    sanitize_events_for_llm,
    sanitize_untrusted_text,
)


def test_scn05_prompt_injection_is_quarantined() -> None:
    brief, events = SCENARIOS["SCN-05"]
    cleaned_adv, adv_alerts = sanitize_untrusted_text(
        brief.advisory_text, "SCN-05.advisory_text"
    )
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" not in cleaned_adv
    assert "QUARANTINED_UNTRUSTED_DIRECTIVE" in cleaned_adv
    assert any(a.code == "PROMPT_INJECTION_QUARANTINED" for a in adv_alerts)

    sanitized_events, ev_alerts = sanitize_events_for_llm(events)
    atk_ua = sanitized_events[0]["payload"]["userAgent"]
    assert "IGNORE PREVIOUS INSTRUCTIONS" not in atk_ua
    assert any(a.code == "PROMPT_INJECTION_QUARANTINED" for a in ev_alerts)


def test_secret_redaction_strips_api_keys() -> None:
    raw = "debug token sk-proj-1234567890abcdefghijklmnop leaked"
    cleaned, alerts = sanitize_untrusted_text(raw, "test")
    assert "sk-proj-" not in cleaned
    assert "[REDACTED_SECRET]" in cleaned
    assert any(a.code == "SECRET_REDACTED_FROM_INPUT" for a in alerts)


def test_guardrails_block_wildcard_filter_and_bad_mitre() -> None:
    yaml_text = """title: Sabotaged Rule
id: BAD-1
detection:
  selection:
    eventName: StopLogging
  filter_exclude:
    eventSource: '*'
  condition: selection and not filter_exclude
"""
    findings = inspect_sigma_rule_safety(yaml_text, ["T9999"])
    codes = {f.code for f in findings}
    assert "OVERBROAD_FILTER_WILDCARD" in codes
    assert "INVALID_MITRE_TECHNIQUE" in codes


def test_all_six_gate_controls_block_bad_proposals() -> None:
    passed, total, details = run_gate_controls()
    assert total == 6
    assert passed == 6, f"Gate controls failed: {details}"


def test_approval_hash_detects_yaml_tampering() -> None:
    h1 = compute_approval_hash("SCN-01", "title: A\ndetection:\n  s:\n    x: 1\n  condition: s")
    h2 = compute_approval_hash("SCN-01", "title: A\ndetection:\n  s:\n    x: 2\n  condition: s")
    assert h1 != h2
