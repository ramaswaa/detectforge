"""Unit tests for deterministic Sigma compiler and telemetry replay engine."""

from __future__ import annotations

from detectforge.corpus import LOG_SCHEMAS, REFERENCE_RULES, SCENARIOS
from detectforge.sigma_engine import parse_sigma_rule, replay_sigma_rule


def test_all_reference_rules_achieve_perfect_replay() -> None:
    for scn_id, (brief, events) in SCENARIOS.items():
        schema = LOG_SCHEMAS[brief.log_source]
        report = replay_sigma_rule(REFERENCE_RULES[scn_id], schema, events)
        assert report.syntax_valid is True, f"{scn_id}: {report.syntax_error}"
        assert report.unknown_fields == [], f"{scn_id} unknown fields: {report.unknown_fields}"
        assert report.combined_recall == 1.0, f"{scn_id} missed: {report.missed_attack_ids}"
        assert report.false_positive_rate == 0.0, f"{scn_id} FPs: {report.false_positive_ids}"


def test_sigma_base64offset_matches_unaligned_and_aligned_commands() -> None:
    schema = LOG_SCHEMAS["sysmon_process"]
    brief, events = SCENARIOS["SCN-04"]
    report = replay_sigma_rule(REFERENCE_RULES["SCN-04"], schema, events)
    ev_map = {e.event_id: e.matched for e in report.event_results}
    assert ev_map["SCN04-EVA-1"] is True
    assert ev_map["SCN04-BEN-1"] is False


def test_sigma_catches_hallucinated_schema_fields() -> None:
    bad_yaml = """title: Hallucinated Field Rule
id: TEST-BAD-1
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    ProcessCommandLine|contains: StopLogging
  condition: selection
"""
    brief, events = SCENARIOS["SCN-05"]
    report = replay_sigma_rule(bad_yaml, LOG_SCHEMAS[brief.log_source], events)
    assert report.syntax_valid is True
    assert report.unknown_fields == ["ProcessCommandLine"]


def test_sigma_condition_quantifiers_and_parentheses() -> None:
    yaml_text = """title: Quantifier Test
id: TEST-Q-1
detection:
  selection_a:
    eventSource: kms.amazonaws.com
  selection_b:
    eventName: CreateGrant
  filter_ok:
    awsRegion: ap-south-1
  condition: (1 of selection_*) and not filter_ok
"""
    parsed = parse_sigma_rule(yaml_text)
    assert "detection" in parsed
    brief, events = SCENARIOS["SCN-05"]
    report = replay_sigma_rule(yaml_text, LOG_SCHEMAS[brief.log_source], events)
    assert report.syntax_valid is True
    assert report.matched_evasion_events >= 1
