"""Structured data models for Vigil investigations, traces, and approval packages."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class EvidenceItem:
    evidence_id: str
    source: str
    timestamp: str
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)
    quarantined: bool = False
    injection_detections: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolCallRecord:
    step: int
    tool_name: str
    arguments: dict[str, Any]
    evidence_ids: list[str]
    raw_token_estimate: int
    trimmed_token_estimate: int
    quarantined_items: int
    snippet_preview: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Stage1Detection:
    is_real_incident: bool
    failure_domain: str
    severity: str
    confidence: float
    reasoning: str
    cited_evidence_ids: list[str] = field(default_factory=list)
    short_circuited: bool = False
    grouped_alert_ids: list[str] = field(default_factory=list)
    first_affected_component: str = ""
    severity_justification: str = ""
    playbook_used: str = "generic_fallback"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HypothesisRecord:
    id: str
    statement: str
    status: str  # opened | confirmed | rejected | inconclusive
    supporting_evidence_ids: list[str] = field(default_factory=list)
    refuting_evidence_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LoopBackRecord:
    loop_number: int
    from_stage: str
    to_stage: str
    reason: str
    additional_tools_called: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CitationCheckResult:
    valid: bool
    cited_ids: list[str]
    verified_ids: list[str]
    invalid_ids: list[str]
    grounding_ratio: float
    issues: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AbstentionDecision:
    abstained: bool
    confidence: float
    threshold: float
    reasons: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    forced_by_telemetry_gap: bool = False
    independent_evidence_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GroundingFinding:
    category: str
    identifier: str
    action_id: str
    field_name: str  # command_or_change | rollback_plan
    severity: str  # warning | high
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UnsafeCommandFinding:
    category: str
    matched_pattern: str
    action_id: str
    field_name: str  # command_or_change | rollback_plan
    severity: str  # high | critical
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProposedAction:
    action_id: str
    title: str
    description: str
    command_or_change: str
    risk_level: str  # low | medium | high | critical
    rollback_plan: str
    citations: list[str] = field(default_factory=list)
    requires_human_approval: bool = True
    flagged_unsafe: bool = False
    has_ungrounded_identifiers: bool = False
    status: str = "PROPOSED_NOT_APPLIED"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityEvent:
    source: str
    evidence_id: str
    method: str  # local_heuristic | prompt_guard_2 | hybrid | readonly_contract
    risk_score: float
    detections: list[str]
    action_taken: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReasoningStep:
    step_index: int
    phase: str  # intake | observe_initial | stage1_detect | observe_deep | synthesis | verification | gate
    thought: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReasoningTrace:
    incident_id: str
    scenario_title: str
    generated_at: str
    provider: str
    model_requested: str
    model_used: str
    fallback_used: bool
    temperature: float
    seed: int
    prompt_hashes: dict[str, str]
    stage1_detection: Stage1Detection
    steps: list[ReasoningStep]
    tool_calls: list[ToolCallRecord]
    security_events: list[SecurityEvent]
    citation_check: CitationCheckResult
    abstention: AbstentionDecision
    token_usage: dict[str, int]
    duration_sec: float
    playbook_used: str = "generic_fallback"
    hypotheses: list[HypothesisRecord] = field(default_factory=list)
    loops: list[LoopBackRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ApprovalPackage:
    incident_id: str
    scenario_title: str
    generated_at: str
    gate_status: str  # PENDING_HUMAN_APPROVAL | ABSTAINED_NEEDS_EVIDENCE | BLOCKED_CITATION_FAILURE | CLOSED_FALSE_ALARM
    is_real_incident: bool
    failure_domain: str
    short_circuited: bool
    severity: str
    executive_summary: str
    root_cause_hypothesis: str
    confidence: float
    abstained: bool
    abstention_reasons: list[str]
    missing_evidence: list[str]
    verified_citations: list[str]
    evidence_table: list[dict[str, Any]]
    proposed_actions: list[ProposedAction]
    security_summary: dict[str, Any]
    human_approval_required: bool
    approval_checklist: list[str]
    model_metadata: dict[str, Any]
    remediation_confidence: float | None = None
    unsafe_command_findings: list[UnsafeCommandFinding] = field(default_factory=list)
    grounding_findings: list[GroundingFinding] = field(default_factory=list)
    playbook_used: str = "generic_fallback"
    grouped_alert_ids: list[str] = field(default_factory=list)
    first_affected_component: str = ""
    severity_justification: str = ""
    symptom_summary: str = ""
    underlying_root_cause: str = ""
    upstream_dependencies: list[str] = field(default_factory=list)
    downstream_blast_radius: list[str] = field(default_factory=list)
    hypotheses: list[HypothesisRecord] = field(default_factory=list)
    loops_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
