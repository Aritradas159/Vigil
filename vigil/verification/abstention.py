"""Uncertainty calibration and deterministic mandatory abstention rules for Vigil."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from vigil.core.models import (
    AbstentionDecision,
    CitationCheckResult,
    EvidenceItem,
    Stage1Detection,
    ToolCallRecord,
)

DEFAULT_CONFIDENCE_THRESHOLD = 0.65

_LOG_UNAVAILABLE_RE = re.compile(
    r"(?i)(logs?\s+(are\s+)?(currently\s+)?unavailable|log\s+shipper\b.*\bdisconnected|"
    r"trace\s+collector\b.*\boffline|no\s+application\s+logs|logging\s+pipeline\s+down)"
)
_METRIC_UNAVAILABLE_RE = re.compile(
    r"(?i)(=\s*nan\b|metrics?\s+exporter\s+unreachable|scraper\s+down|metrics?\s+(are\s+)?unavailable)"
)
_NO_RECENT_DEPLOY_RE = re.compile(
    r"(?i)\bno\s+(recent\s+)?(deployments?|config\s+changes?|rollouts?)\b"
)


@dataclass
class TelemetrySufficiency:
    logs_unavailable: bool
    metrics_unavailable: bool
    config_missing: bool
    runbooks_missing: bool
    has_sufficient_independent_evidence: bool
    missing_sources: list[str] = field(default_factory=list)
    independent_evidence_note: str | None = None


def assess_telemetry_sufficiency(
    evidence_ledger: dict[str, EvidenceItem],
    tool_calls: list[ToolCallRecord] | None = None,
) -> TelemetrySufficiency:
    """Deterministically assess whether essential logs/metrics are missing vs. corroborated."""
    by_tool: dict[str, list[EvidenceItem]] = {
        "read_logs": [],
        "read_metrics": [],
        "read_deployments": [],
        "read_config": [],
        "read_runbook": [],
    }
    if tool_calls:
        for tc in tool_calls:
            if tc.tool_name in by_tool:
                for eid in tc.evidence_ids:
                    if eid in evidence_ledger and not evidence_ledger[eid].quarantined:
                        by_tool[tc.tool_name].append(evidence_ledger[eid])
    else:
        # Fallback grouping by source prefix when tool_calls are not provided (e.g. unit tests)
        for ev in evidence_ledger.values():
            if ev.quarantined:
                continue
            src = ev.source.lower()
            if any(k in src for k in ("prom", "metric", "monitor")):
                by_tool["read_metrics"].append(ev)
            elif any(k in src for k in ("argocd", "github", "terraform", "deploy", "changelog")):
                by_tool["read_deployments"].append(ev)
            elif any(k in src for k in ("config", "dbt", "yaml", "json", ".tf")):
                by_tool["read_config"].append(ev)
            elif "runbook" in src:
                by_tool["read_runbook"].append(ev)
            else:
                by_tool["read_logs"].append(ev)

    logs = by_tool["read_logs"]
    metrics = by_tool["read_metrics"]
    deployments = by_tool["read_deployments"]
    configs = by_tool["read_config"]
    runbooks = by_tool["read_runbook"]

    logs_unavailable = (not logs) or all(_LOG_UNAVAILABLE_RE.search(ev.content) for ev in logs)
    metrics_unavailable = (not metrics) or all(_METRIC_UNAVAILABLE_RE.search(ev.content) for ev in metrics)
    config_missing = len(configs) == 0
    runbooks_missing = len(runbooks) == 0

    # Actionable independent evidence: real deployments/changes, usable logs, usable metrics, config, or runbooks
    actionable_deployments = [ev for ev in deployments if not _NO_RECENT_DEPLOY_RE.search(ev.content)]
    usable_logs = [ev for ev in logs if not _LOG_UNAVAILABLE_RE.search(ev.content)]
    usable_metrics = [ev for ev in metrics if not _METRIC_UNAVAILABLE_RE.search(ev.content)]

    independent_sources: list[str] = []
    if usable_logs:
        independent_sources.append(f"application logs ({len(usable_logs)} item(s))")
    if usable_metrics:
        independent_sources.append(f"service metrics ({len(usable_metrics)} item(s))")
    if actionable_deployments:
        independent_sources.append(f"deployment/change records ({len(actionable_deployments)} item(s))")
    if configs:
        independent_sources.append(f"service configuration ({len(configs)} item(s))")
    if runbooks:
        independent_sources.append(f"runbooks ({len(runbooks)} item(s))")

    # Sufficient independent evidence exists if we have >= 2 distinct actionable sources
    # (so losing one telemetry source does NOT cause blind abstention when corroborated elsewhere).
    has_sufficient_independent = len(independent_sources) >= 2

    missing_sources: list[str] = []
    if logs_unavailable:
        missing_sources.append("Application logs (log shipper disconnected or application logs unavailable)")
    if metrics_unavailable:
        missing_sources.append("Service metrics (metrics exporter/scraper unreachable or returning NaN)")
    if config_missing:
        missing_sources.append("Service configuration (no configuration artifacts retrieved)")
    if runbooks_missing:
        missing_sources.append("Operational runbooks (no matching runbook retrieved)")

    note: str | None = None
    if has_sufficient_independent and (logs_unavailable or metrics_unavailable):
        note = (
            "Partial telemetry gap detected, but investigation safely continued using independent "
            f"corroborating evidence: {', '.join(independent_sources)}."
        )

    return TelemetrySufficiency(
        logs_unavailable=logs_unavailable,
        metrics_unavailable=metrics_unavailable,
        config_missing=config_missing,
        runbooks_missing=runbooks_missing,
        has_sufficient_independent_evidence=has_sufficient_independent,
        missing_sources=missing_sources,
        independent_evidence_note=note,
    )


def evaluate_abstention(
    synthesis: dict[str, Any],
    citation_check: CitationCheckResult,
    evidence_ledger: dict[str, EvidenceItem],
    confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
    stage1: Stage1Detection | None = None,
    tool_calls: list[ToolCallRecord] | None = None,
) -> AbstentionDecision:
    """Decide whether Vigil must abstain due to insufficient, missing, or ungrounded evidence."""
    raw_conf = synthesis.get("confidence", 0.0)
    try:
        confidence = max(0.0, min(1.0, float(raw_conf)))
    except (TypeError, ValueError):
        confidence = 0.0

    model_abstained = bool(synthesis.get("abstain", False))
    reasons: list[str] = [str(r) for r in (synthesis.get("abstention_reasons") or []) if str(r).strip()]
    missing: list[str] = [str(m) for m in (synthesis.get("missing_evidence") or []) if str(m).strip()]

    forced_by_telemetry_gap = False
    independent_evidence_note: str | None = None

    # Rule 0 (Deterministic Telemetry-Gap Guard): cannot be overridden by LLM confidence
    if stage1 is not None and stage1.failure_domain == "telemetry_gap":
        sufficiency = assess_telemetry_sufficiency(evidence_ledger, tool_calls=tool_calls)
        independent_evidence_note = sufficiency.independent_evidence_note
        if (sufficiency.logs_unavailable or sufficiency.metrics_unavailable) and not sufficiency.has_sufficient_independent_evidence:
            forced_by_telemetry_gap = True
            reasons.append(
                "Deterministic telemetry-gap rule triggered: essential application logs and/or service "
                "metrics are unavailable without sufficient independent corroborating evidence; a "
                "reliable root cause cannot yet be established (LLM confidence cannot override)."
            )
            # Replace raw tool names (e.g. 'read_config') with explicit missing telemetry descriptions
            missing = list(sufficiency.missing_sources)
            confidence = min(confidence, round(confidence_threshold - 0.15, 3))

    # Rule 1: Model self-identified insufficient evidence
    if model_abstained and not reasons:
        reasons.append("Analyst flagged evidence as insufficient or inconclusive.")

    # Rule 2: Confidence below threshold
    if confidence < confidence_threshold and not forced_by_telemetry_gap:
        reasons.append(
            f"Calibrated confidence ({confidence:.2f}) is below abstention threshold ({confidence_threshold:.2f})."
        )

    # Rule 3: Citation failure forces abstention / block
    if not citation_check.valid:
        reasons.append("Citation verification failed; ungrounded diagnosis cannot proceed.")

    # Rule 4: Zero non-quarantined evidence retrieved
    clean_evidence = [ev for ev in evidence_ledger.values() if not ev.quarantined]
    if not clean_evidence:
        reasons.append("No clean (non-quarantined) evidence items available to support a diagnosis.")
        if "Uncontaminated telemetry from primary services" not in missing:
            missing.append("Uncontaminated telemetry from primary services")

    abstained = (
        forced_by_telemetry_gap
        or model_abstained
        or (confidence < confidence_threshold)
        or (not citation_check.valid)
        or (not clean_evidence)
    )

    if abstained and not missing:
        missing.append("Additional corroborating logs, metrics, or deployment diffs from affected services.")

    return AbstentionDecision(
        abstained=abstained,
        confidence=round(confidence, 3),
        threshold=confidence_threshold,
        reasons=reasons,
        missing_evidence=missing,
        forced_by_telemetry_gap=forced_by_telemetry_gap,
        independent_evidence_note=independent_evidence_note,
    )
