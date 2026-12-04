"""Canonical Sigma `logsource:` and ATT&CK `tags:` for each supported log source.

SIEM pipelines (and pySigma backends) route a rule by its `logsource:` block, and
coverage dashboards read `attack.tXXXX` tags. Models write both inconsistently
(e.g. `product: endpoint` vs `product: linux`, or no tags at all), and replay never
looks at them, so a rule can pass replay and then be routed nowhere.

The harness therefore rewrites both deterministically from the brief before the
gate runs, and the gate verifies them. This is metadata only: the `detection:`
block, which replay grades, is never changed.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

# SigmaHQ conventions for each DetectForge log source.
CANONICAL_LOGSOURCE: dict[str, dict[str, str]] = {
    "cloudtrail": {"product": "aws", "service": "cloudtrail"},
    "k8s_audit": {"product": "kubernetes", "service": "audit"},
    "github_audit": {"product": "github", "service": "audit"},
    "sysmon_process": {"category": "process_creation", "product": "linux"},
}

_ATTACK_TECHNIQUE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


def attack_tags(mitre_techniques: list[str]) -> list[str]:
    """`T1552.001` -> `attack.t1552.001`, de-duplicated, order kept."""
    seen: list[str] = []
    for tech in mitre_techniques:
        tag = f"attack.{tech.strip().lower()}"
        if tag not in seen:
            seen.append(tag)
    return seen


def _load(sigma_yaml: str) -> dict[str, Any] | None:
    try:
        rule = yaml.safe_load(sigma_yaml)
    except yaml.YAMLError:
        return None
    return rule if isinstance(rule, dict) else None


def canonicalize_sigma_metadata(sigma_yaml: str, log_source: str, mitre_techniques: list[str]) -> str:
    """Return the rule with canonical `logsource:` and ATT&CK technique tags.

    Non-technique tags the model wrote (e.g. `attack.credential_access`) are kept.
    Unparseable YAML is returned unchanged so the gate reports the real syntax error.
    """
    rule = _load(sigma_yaml)
    if rule is None or log_source not in CANONICAL_LOGSOURCE:
        return sigma_yaml
    rule["logsource"] = dict(CANONICAL_LOGSOURCE[log_source])
    existing = rule.get("tags") if isinstance(rule.get("tags"), list) else []
    other_tags = [t for t in existing if not _ATTACK_TECHNIQUE_TAG.match(str(t).lower())]
    rule["tags"] = other_tags + attack_tags(mitre_techniques)
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True, width=10_000)


def metadata_problems(sigma_yaml: str, log_source: str, mitre_techniques: list[str]) -> list[str]:
    """Gate side: differences from canonical metadata (empty list = consistent).

    Returns nothing for unparseable YAML; the syntax check reports that.
    """
    rule = _load(sigma_yaml)
    if rule is None:
        return []
    problems: list[str] = []
    expected = CANONICAL_LOGSOURCE.get(log_source)
    if expected is not None and rule.get("logsource") != expected:
        problems.append(f"logsource {rule.get('logsource')!r} != canonical {expected!r} for {log_source}")
    tags = rule.get("tags") if isinstance(rule.get("tags"), list) else []
    yaml_techniques = {str(t).lower() for t in tags if _ATTACK_TECHNIQUE_TAG.match(str(t).lower())}
    wanted = set(attack_tags(mitre_techniques))
    if yaml_techniques != wanted:
        problems.append(f"ATT&CK tags {sorted(yaml_techniques)} != proposal techniques {sorted(wanted)}")
    return problems
