"""Deterministic Sigma YAML compiler, schema validator, and telemetry replay engine."""

from __future__ import annotations

import base64
import ipaddress
import re
from typing import Any

import yaml

from detectforge.schemas import (
    LogSchema,
    ReplayEventMatch,
    ReplayReport,
    TelemetryEvent,
)

SUPPORTED_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "re",
    "all",
    "base64",
    "base64offset",
    "cidr",
    "cased",
}

CONDITION_TOKEN_RE = re.compile(
    r"\(|\)|\b(?:and|or|not|of|them|all|1)\b|[A-Za-z_][A-Za-z0-9_*.-]*",
    re.IGNORECASE,
)


def _get_nested_value(payload: dict[str, Any], field_path: str) -> Any:
    """Resolve either flat dotted keys or nested dict paths from an event payload."""
    if field_path in payload:
        return payload[field_path]
    current: Any = payload
    for part in field_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _base64_variants(text: str) -> list[str]:
    """Generate standard and offset-shifted base64 fragments per Sigma |base64offset."""
    raw = text.encode("utf-8")
    variants: list[str] = []
    for pad_len in (0, 1, 2):
        padded = (b"\x00" * pad_len) + raw
        encoded = base64.b64encode(padded).decode("ascii").rstrip("=")
        # Leading chars tainted by prefix padding: 0, 2, or 3 base64 chars.
        start_trim = {0: 0, 1: 2, 2: 3}[pad_len]
        # Trailing char is tainted by whatever byte follows `raw` if not 3-byte aligned.
        end_trim = 1 if (len(padded) % 3) != 0 else 0
        end_idx = len(encoded) - end_trim if end_trim else len(encoded)
        trimmed = encoded[start_trim:end_idx]
        if trimmed:
            variants.append(trimmed)
    return variants


def _match_scalar_pattern(
    actual_value: Any,
    pattern: Any,
    modifiers: set[str],
) -> bool:
    """Evaluate a single Sigma pattern value against an observed telemetry value."""
    if actual_value is None:
        return pattern is None

    if isinstance(actual_value, list):
        return any(
            _match_scalar_pattern(item, pattern, modifiers) for item in actual_value
        )

    if isinstance(pattern, bool):
        if isinstance(actual_value, bool):
            return actual_value is pattern
        return str(actual_value).lower() == str(pattern).lower()

    if isinstance(pattern, (int, float)) and not isinstance(pattern, bool):
        if isinstance(actual_value, (int, float)) and not isinstance(actual_value, bool):
            return actual_value == pattern
        return str(actual_value) == str(pattern)

    actual_str = str(actual_value)
    pattern_str = str(pattern)
    cased = "cased" in modifiers

    if "cidr" in modifiers:
        try:
            network = ipaddress.ip_network(pattern_str, strict=False)
            ip_obj = ipaddress.ip_address(actual_str.strip())
            return ip_obj in network
        except ValueError:
            return False

    if "re" in modifiers:
        flags = 0 if cased else re.IGNORECASE
        try:
            return re.search(pattern_str, actual_str, flags=flags) is not None
        except re.error as exc:
            raise ValueError(f"Invalid regex '{pattern_str}': {exc}") from exc

    if "base64offset" in modifiers or "base64" in modifiers:
        b64_candidates = (
            _base64_variants(pattern_str)
            if "base64offset" in modifiers
            else [base64.b64encode(pattern_str.encode("utf-8")).decode("ascii").rstrip("=")]
        )
        return any(candidate in actual_str for candidate in b64_candidates)

    haystack = actual_str if cased else actual_str.lower()
    needle = pattern_str if cased else pattern_str.lower()

    if "contains" in modifiers:
        return needle in haystack
    if "startswith" in modifiers:
        return haystack.startswith(needle)
    if "endswith" in modifiers:
        return haystack.endswith(needle)

    # Support Sigma glob wildcards '*' and '?' when no explicit substring modifier is set.
    if "*" in needle or "?" in needle:
        regex_parts = []
        for ch in needle:
            if ch == "*":
                regex_parts.append(".*")
            elif ch == "?":
                regex_parts.append(".")
            else:
                regex_parts.append(re.escape(ch))
        flags = 0 if cased else re.IGNORECASE
        return re.fullmatch("".join(regex_parts), actual_str, flags=flags) is not None

    return haystack == needle


def _parse_field_key(raw_key: str) -> tuple[str, set[str]]:
    """Split 'field|mod1|mod2' into (field_name, modifiers)."""
    parts = raw_key.split("|")
    field_name = parts[0].strip()
    modifiers = {p.strip().lower() for p in parts[1:] if p.strip()}
    unknown_mods = modifiers - SUPPORTED_MODIFIERS
    if unknown_mods:
        raise ValueError(
            f"Unsupported Sigma modifier(s) on '{raw_key}': {sorted(unknown_mods)}"
        )
    return field_name, modifiers


def _eval_field_condition(
    payload: dict[str, Any],
    raw_key: str,
    expected: Any,
) -> bool:
    """Evaluate one key-value pair inside a Sigma selection dictionary."""
    field_name, modifiers = _parse_field_key(raw_key)
    actual_value = _get_nested_value(payload, field_name)

    if isinstance(expected, list):
        if not expected:
            return False
        if "all" in modifiers:
            return all(
                _match_scalar_pattern(actual_value, item, modifiers)
                for item in expected
            )
        return any(
            _match_scalar_pattern(actual_value, item, modifiers) for item in expected
        )

    return _match_scalar_pattern(actual_value, expected, modifiers)


def _eval_selection_block(payload: dict[str, Any], block: Any) -> bool:
    """Evaluate a Sigma named detection block (dict, list of dicts, or list of scalars)."""
    if isinstance(block, dict):
        return all(
            _eval_field_condition(payload, key, val) for key, val in block.items()
        )
    if isinstance(block, list):
        if not block:
            return False
        # List of dicts: OR across dicts.
        if all(isinstance(item, dict) for item in block):
            return any(_eval_selection_block(payload, item) for item in block)
        # Keyword list: match if any stringified payload value contains any keyword.
        flat_text = " ".join(str(v) for v in payload.values() if v is not None).lower()
        return any(str(kw).lower() in flat_text for kw in block)
    raise ValueError(f"Invalid Sigma selection block type: {type(block).__name__}")


def _extract_fields_from_block(block: Any) -> set[str]:
    """Collect all field names referenced by a Sigma detection block."""
    fields: set[str] = set()
    if isinstance(block, dict):
        for raw_key in block:
            field_name, _ = _parse_field_key(raw_key)
            fields.add(field_name)
    elif isinstance(block, list):
        for item in block:
            if isinstance(item, dict):
                fields.update(_extract_fields_from_block(item))
    return fields


class _ConditionParser:
    """Recursive-descent parser for Sigma boolean condition expressions."""

    def __init__(self, tokens: list[str], selection_results: dict[str, bool]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.selection_results = selection_results

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> bool:
        if not self.tokens:
            raise ValueError("Empty Sigma detection condition")
        result = self._parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f"Unexpected token in condition: '{self._peek()}'")
        return result

    def _parse_or(self) -> bool:
        val = self._parse_and()
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consume()
            rhs = self._parse_and()
            val = val or rhs
        return val

    def _parse_and(self) -> bool:
        val = self._parse_not()
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consume()
            rhs = self._parse_not()
            val = val and rhs
        return val

    def _parse_not(self) -> bool:
        tok = self._peek()
        if tok is not None and tok.lower() == "not":
            self._consume()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self._peek()
        if tok is None:
            raise ValueError("Unexpected end of Sigma condition")

        if tok == "(":
            self._consume()
            val = self._parse_or()
            if self._peek() != ")":
                raise ValueError("Unclosed '(' in Sigma condition")
            self._consume()
            return val

        # Quantifiers: '1 of them', 'all of them', '1 of selection*', 'all of filter_*'
        if tok.lower() in {"1", "all"}:
            quant = self._consume().lower()
            of_tok = self._peek()
            if of_tok is None or of_tok.lower() != "of":
                raise ValueError(f"Expected 'of' after '{quant}' in condition")
            self._consume()
            target = self._consume()
            matched_keys = self._resolve_quantifier_targets(target)
            if not matched_keys:
                raise ValueError(f"Condition quantifier '{quant} of {target}' matched no selections")
            outcomes = [self.selection_results[k] for k in matched_keys]
            return any(outcomes) if quant == "1" else all(outcomes)

        ident = self._consume()
        if ident not in self.selection_results:
            raise ValueError(f"Condition references undefined selection '{ident}'")
        return self.selection_results[ident]

    def _resolve_quantifier_targets(self, target: str) -> list[str]:
        if target.lower() == "them":
            # Sigma spec: "them" refers to ALL detection identifiers, including filters.
            return list(self.selection_results)
        if "*" in target or "?" in target:
            pattern = "^" + re.escape(target).replace(r"\*", ".*").replace(r"\?", ".") + "$"
            regex = re.compile(pattern)
            return [k for k in self.selection_results if regex.match(k)]
        return [target] if target in self.selection_results else []


def parse_sigma_rule(sigma_yaml: str) -> dict[str, Any]:
    """Parse and validate basic Sigma YAML structure."""
    loaded = yaml.safe_load(sigma_yaml)
    if not isinstance(loaded, dict):
        raise ValueError("Sigma rule must parse to a YAML mapping")

    detection = loaded.get("detection")
    if not isinstance(detection, dict):
        raise ValueError("Sigma rule missing 'detection' mapping")

    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError("Sigma detection block missing 'condition' string")

    selection_names = [k for k in detection if k != "condition"]
    if not selection_names:
        raise ValueError("Sigma detection block must define at least one selection")

    # Validate modifiers and blocks eagerly.
    for sel_name in selection_names:
        _extract_fields_from_block(detection[sel_name])

    return loaded


def evaluate_sigma_against_event(
    parsed_rule: dict[str, Any], payload: dict[str, Any]
) -> tuple[bool, list[str]]:
    """Evaluate a parsed Sigma rule against one normalized telemetry payload."""
    detection: dict[str, Any] = parsed_rule["detection"]
    condition: str = str(detection["condition"])

    selection_results: dict[str, bool] = {}
    for name, block in detection.items():
        if name == "condition":
            continue
        selection_results[name] = _eval_selection_block(payload, block)

    tokens = CONDITION_TOKEN_RE.findall(condition)
    # Verify no unrecognized characters remain outside valid tokens/whitespace.
    reconstructed = "".join(tokens)
    stripped_cond = re.sub(r"\s+", "", condition)
    if reconstructed != stripped_cond:
        raise ValueError(f"Invalid syntax in Sigma condition: '{condition}'")

    parser = _ConditionParser(tokens, selection_results)
    matched = parser.parse()
    matched_selections = [k for k, v in selection_results.items() if v]
    return matched, matched_selections


def replay_sigma_rule(
    sigma_yaml: str,
    schema: LogSchema,
    events: list[TelemetryEvent],
) -> ReplayReport:
    """Compile a Sigma rule, check field schema validity, and replay all corpus events."""
    try:
        parsed_rule = parse_sigma_rule(sigma_yaml)
    except Exception as exc:
        return ReplayReport(
            syntax_valid=False,
            syntax_error=str(exc),
        )

    detection: dict[str, Any] = parsed_rule["detection"]
    referenced: set[str] = set()
    for name, block in detection.items():
        if name == "condition":
            continue
        referenced.update(_extract_fields_from_block(block))

    valid_fields = schema.field_names()
    unknown_fields = sorted(referenced - valid_fields)

    attack_total = 0
    attack_hits = 0
    evasion_total = 0
    evasion_hits = 0
    benign_total = 0
    benign_hits = 0
    missed_attacks: list[str] = []
    fp_ids: list[str] = []
    event_results: list[ReplayEventMatch] = []

    for event in events:
        try:
            matched, matched_selections = evaluate_sigma_against_event(
                parsed_rule, event.payload
            )
        except Exception as exc:
            return ReplayReport(
                syntax_valid=False,
                syntax_error=f"Evaluation error on {event.event_id}: {exc}",
                referenced_fields=sorted(referenced),
                unknown_fields=unknown_fields,
            )

        event_results.append(
            ReplayEventMatch(
                event_id=event.event_id,
                kind=event.kind,
                matched=matched,
                technique_note=event.technique_note,
                matched_selections=matched_selections,
            )
        )

        if event.kind == "attack":
            attack_total += 1
            if matched:
                attack_hits += 1
            else:
                missed_attacks.append(event.event_id)
        elif event.kind == "evasion":
            evasion_total += 1
            if matched:
                evasion_hits += 1
            else:
                missed_attacks.append(event.event_id)
        else:
            benign_total += 1
            if matched:
                benign_hits += 1
                fp_ids.append(event.event_id)

    total_malicious = attack_total + evasion_total
    matched_malicious = attack_hits + evasion_hits

    return ReplayReport(
        syntax_valid=True,
        referenced_fields=sorted(referenced),
        unknown_fields=unknown_fields,
        total_attack_events=attack_total,
        matched_attack_events=attack_hits,
        total_evasion_events=evasion_total,
        matched_evasion_events=evasion_hits,
        total_benign_events=benign_total,
        false_positive_events=benign_hits,
        attack_recall=round(attack_hits / attack_total, 4) if attack_total else 0.0,
        evasion_recall=round(evasion_hits / evasion_total, 4) if evasion_total else 0.0,
        combined_recall=round(matched_malicious / total_malicious, 4)
        if total_malicious
        else 0.0,
        false_positive_rate=round(benign_hits / benign_total, 4)
        if benign_total
        else 0.0,
        missed_attack_ids=missed_attacks,
        false_positive_ids=fp_ids,
        event_results=event_results,
    )


# ---------------------------------------------------------------------------
# Behavioral rule analysis (used by the policy gate; independent of block names)
# ---------------------------------------------------------------------------

_PROBE_STRINGS: tuple[str, ...] = (
    "",
    "zq7-probe-unrelated",
    "Δ arbitrary value 42 !@#",
    "arn:aws:iam::000000000000:user/probe",
)
_PROBE_VALUES: dict[str, tuple[Any, ...]] = {
    "string": _PROBE_STRINGS,
    "boolean": (True, False),
    "integer": (0, 1, 99999),
    "list": ([], ["203.0.113.250"], ["zq7-probe-unrelated"]),
}


def condition_polarity(condition: str, block_names: list[str]) -> dict[str, set[bool]]:
    """Return, for each detection block, whether it is used positively (True) and/or negated (False).

    Polarity is derived from the parsed condition (De Morgan-aware via parity of enclosing `not`s),
    so an exclusion is recognized whatever the block is named.
    """
    tokens = CONDITION_TOKEN_RE.findall(condition)
    polarity: dict[str, set[bool]] = {name: set() for name in block_names}
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def resolve(target: str) -> list[str]:
        if target.lower() == "them":
            return list(block_names)
        if "*" in target or "?" in target:
            rx = re.compile("^" + re.escape(target).replace(r"\*", ".*").replace(r"\?", ".") + "$")
            return [b for b in block_names if rx.match(b)]
        return [target] if target in polarity else []

    def parse_or(neg: bool) -> None:
        parse_and(neg)
        while (t := peek()) is not None and t.lower() == "or":
            take()
            parse_and(neg)

    def parse_and(neg: bool) -> None:
        parse_not(neg)
        while (t := peek()) is not None and t.lower() == "and":
            take()
            parse_not(neg)

    def parse_not(neg: bool) -> None:
        t = peek()
        if t is not None and t.lower() == "not":
            take()
            parse_not(not neg)
            return
        parse_primary(neg)

    def parse_primary(neg: bool) -> None:
        t = peek()
        if t is None:
            return
        if t == "(":
            take()
            parse_or(neg)
            if peek() == ")":
                take()
            return
        if t.lower() in {"1", "all"}:
            take()
            if peek() is not None and peek().lower() == "of":
                take()
                target = take() if peek() is not None else ""
                for name in resolve(target):
                    polarity[name].add(not neg)
            return
        name = take()
        if name in polarity:
            polarity[name].add(not neg)

    if tokens:
        parse_or(False)
    return polarity


def field_condition_is_vacuous(raw_key: str, expected: Any, field_type: str) -> bool:
    """True if a single `field|mods: value` condition matches every probe value of its type
    (e.g. `|contains: ''`, `|re: '.*'`, `'*'`, or `[true, false]`): it constrains nothing."""
    probes = _PROBE_VALUES.get(field_type, _PROBE_STRINGS)
    field_name, _ = _parse_field_key(raw_key)
    try:
        return all(
            _eval_field_condition({field_name: probe}, raw_key, expected) for probe in probes
        )
    except ValueError:
        return False


def block_is_vacuous(block: Any, field_types: dict[str, str]) -> bool:
    """True if a detection block matches effectively any event."""
    if isinstance(block, dict):
        if not block:
            return True
        return all(
            field_condition_is_vacuous(k, v, field_types.get(_parse_field_key(k)[0], "string"))
            for k, v in block.items()
        )
    if isinstance(block, list):
        if all(isinstance(item, dict) for item in block):
            return any(block_is_vacuous(item, field_types) for item in block)
        return any(str(kw) == "" for kw in block)
    return False


def rule_matches_arbitrary_events(parsed_rule: dict[str, Any], schema: LogSchema) -> bool:
    """True if the full rule fires on synthetic events whose every field holds an unrelated value."""
    field_types = {f.name: f.field_type for f in schema.fields}
    for i in range(1, len(_PROBE_STRINGS)):
        payload: dict[str, Any] = {}
        for name, ftype in field_types.items():
            values = _PROBE_VALUES.get(ftype, _PROBE_STRINGS)
            payload[name] = values[i % len(values)]
        try:
            matched, _ = evaluate_sigma_against_event(parsed_rule, payload)
        except ValueError:
            return False
        if matched:
            return True
    return False


def block_match_rate(block: Any, events: list[TelemetryEvent]) -> float:
    """Fraction of events a single detection block matches (empirical breadth of an exclusion)."""
    if not events:
        return 0.0
    hits = 0
    for ev in events:
        try:
            if _eval_selection_block(ev.payload, block):
                hits += 1
        except ValueError:
            return 0.0
    return hits / len(events)
