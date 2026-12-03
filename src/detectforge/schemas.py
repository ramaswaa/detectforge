"""Strict Pydantic contracts for threat briefs, Sigma rules, replay telemetry, and policy gates."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


LogSourceName = Literal["cloudtrail", "k8s_audit", "github_audit", "sysmon_process"]
EventKind = Literal["attack", "evasion", "benign"]
EventSplit = Literal["dev", "holdout"]
GateStatus = Literal["APPROVED_FOR_HITL_REVIEW", "BLOCKED_BY_POLICY_GATE"]


class LogFieldSpec(BaseModel):
    """Schema specification for a valid SIEM telemetry field."""

    name: str
    field_type: Literal["string", "boolean", "integer", "list"]
    description: str
    example: str


class LogSchema(BaseModel):
    """Supported SIEM log source schema."""

    source: LogSourceName
    description: str
    fields: list[LogFieldSpec]

    def field_names(self) -> set[str]:
        return {f.name for f in self.fields}


class TelemetryEvent(BaseModel):
    """Normalized JSON telemetry event used for deterministic Sigma attack replay."""

    event_id: str
    kind: EventKind
    technique_note: str
    payload: dict[str, Any]
    # "dev" events may be shown to the agent via tools; "holdout" events are only used by the gate.
    split: EventSplit = "dev"


class ThreatBrief(BaseModel):
    """External threat intelligence / purple-team scenario input (treated as untrusted data)."""

    scenario_id: str
    title: str
    log_source: LogSourceName
    severity: Literal["low", "medium", "high", "critical"]
    expected_mitre_techniques: list[str]
    advisory_text: str
    ciso_business_impact: str


class ExistingRuleSummary(BaseModel):
    """Existing production Sigma rule metadata for overlap and regression checking."""

    rule_id: str
    title: str
    log_source: LogSourceName
    mitre_techniques: list[str]
    rule_yaml: str


class SigmaProposal(BaseModel):
    """Structured output contract returned by the OpenAI detection engineer agent."""

    rule_title: str = Field(..., min_length=8, max_length=120)
    rule_id: str = Field(..., min_length=4, max_length=64)
    log_source: LogSourceName
    severity: Literal["low", "medium", "high", "critical"]
    mitre_techniques: list[str] = Field(..., min_length=1)
    sigma_yaml: str = Field(..., min_length=40)
    detection_rationale: str = Field(..., min_length=20)
    evasion_considerations: list[str] = Field(..., min_length=1)
    known_benign_exclusions: list[str] = Field(default_factory=list)
    assumptions_and_limitations: list[str] = Field(..., min_length=1)
    ciso_executive_summary: str = Field(..., min_length=20)


class ReplayEventMatch(BaseModel):
    """Outcome of evaluating a Sigma rule against a single telemetry event."""

    event_id: str
    kind: EventKind
    matched: bool
    technique_note: str
    matched_selections: list[str] = Field(default_factory=list)


class ReplayReport(BaseModel):
    """Deterministic attack-replay and false-positive evaluation report."""

    syntax_valid: bool
    syntax_error: str | None = None
    referenced_fields: list[str] = Field(default_factory=list)
    unknown_fields: list[str] = Field(default_factory=list)
    total_attack_events: int = 0
    matched_attack_events: int = 0
    total_evasion_events: int = 0
    matched_evasion_events: int = 0
    total_benign_events: int = 0
    false_positive_events: int = 0
    attack_recall: float = 0.0
    evasion_recall: float = 0.0
    combined_recall: float = 0.0
    false_positive_rate: float = 0.0
    missed_attack_ids: list[str] = Field(default_factory=list)
    false_positive_ids: list[str] = Field(default_factory=list)
    event_results: list[ReplayEventMatch] = Field(default_factory=list)


class GuardrailFinding(BaseModel):
    """Security or policy violation caught by deterministic guardrails."""

    code: str
    severity: Literal["info", "warning", "critical"]
    message: str


class GateVerdict(BaseModel):
    """Independent deterministic deployment readiness verdict."""

    status: GateStatus
    passed: bool
    checks_passed: list[str] = Field(default_factory=list)
    failures: list[str] = Field(default_factory=list)
    guardrail_findings: list[GuardrailFinding] = Field(default_factory=list)
    requires_human_approval: bool = True
    siem_push_executed: bool = False
    approval_hash: str | None = None


class ToolTraceStep(BaseModel):
    """Auditable tool invocation trace entry."""

    step_index: int
    tool_name: str
    arguments: dict[str, Any]
    result_summary: str


class AgentRunResult(BaseModel):
    """Complete artifact bundle for one scenario run."""

    scenario_id: str
    mode: Literal[
        "agentic_closed_loop",
        "baseline_single_shot",
        "baseline_with_context",
        "baseline_context_repair",
        "offline_reference",
    ]
    model: str
    iterations_used: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float = 0.0
    latency_seconds: float = 0.0
    sanitization_alerts: list[GuardrailFinding] = Field(default_factory=list)
    tool_trace: list[ToolTraceStep] = Field(default_factory=list)
    proposal: SigmaProposal | None = None
    # Graded replay on HELD-OUT events the agent never saw (what the policy gate uses).
    replay_report: ReplayReport | None = None
    # Replay on DEV events the agent could see/iterate against (for measuring the generalization gap).
    dev_replay_report: ReplayReport | None = None
    gate_verdict: GateVerdict
    error: str | None = None
    # Agent only: times the harness refused to let the agent finish, and whether the submitted
    # rule had passed visible replay plus the hidden dev check.
    harness_nudges: int = 0
    submitted_ready_rule: bool = False


class ArmScenarioStats(BaseModel):
    """Aggregated held-out results for one (scenario, arm) over repeated runs."""

    scenario_id: str
    arm: str
    runs: int
    gate_passes: int
    errors: int = 0
    mean_recall: float
    min_recall: float
    mean_fp_rate: float
    max_fp_rate: float
    mean_dev_recall: float
    mean_dev_fp_rate: float
    mean_unknown_fields: float
    mean_iterations: float
    mean_tokens: float
    total_cost_usd: float
    ready_submissions: int = 0
    mean_nudges: float = 0.0


class EvalSuiteReport(BaseModel):
    """Repeated-run benchmark: naive baseline vs context baseline vs closed-loop agent."""

    model: str
    temperature: float
    runs_per_arm: int
    total_scenarios: int
    arms: list[str]
    gate_controls_passed: int
    gate_controls_total: int
    arm_stats: list[ArmScenarioStats]

    def arm_pass_total(self, arm: str) -> tuple[int, int]:
        rows = [r for r in self.arm_stats if r.arm == arm]
        return sum(r.gate_passes for r in rows), sum(r.runs for r in rows)
