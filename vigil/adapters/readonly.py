"""Strict read-only adapter contract for Vigil.

Every tool call is:
1. Validated against an immutable read-only allowlist.
2. Filtered/sanitized through PromptFirewall before entering LLM context.
3. Trimmed to <= max_tool_tokens (~600 tokens) to respect GroqCloud's 8K TPM limit.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from vigil.core.llm import estimate_tokens, trim_tool_output
from vigil.core.models import EvidenceItem, SecurityEvent, ToolCallRecord
from vigil.security.sanitizer import PromptFirewall

ALLOWED_READ_ONLY_TOOLS: dict[str, str] = {
    "read_logs": "Read filtered application/infrastructure logs (read-only).",
    "read_metrics": "Read time-series metrics and SLI/SLO snapshots (read-only).",
    "read_deployments": "Read recent deployments, commits, and rollouts (read-only).",
    "read_config": "Read current service configuration and feature flags (read-only).",
    "read_runbook": "Read matching operational runbooks and rollback procedures (read-only).",
}


class ReadOnlyViolationError(PermissionError):
    """Raised when a caller attempts to invoke a non-read-only or unknown tool."""


@dataclass
class AdapterExecutionResult:
    formatted_snippet: str
    evidence_items: list[EvidenceItem]
    tool_record: ToolCallRecord
    security_events: list[SecurityEvent]


class ReadOnlyIncidentAdapter:
    """Read-only adapter backed by an incident JSON bundle."""

    def __init__(
        self,
        incident_data: dict[str, Any],
        firewall: PromptFirewall,
        max_tool_tokens: int | None = None,
    ) -> None:
        self._data = incident_data
        self._firewall = firewall
        self._max_tool_tokens = (
            max_tool_tokens
            if max_tool_tokens is not None
            else int(os.getenv("VIGIL_MAX_TOOL_TOKENS", "600"))
        )
        self._evidence_counter = 0

    def list_tools(self) -> dict[str, str]:
        return dict(ALLOWED_READ_ONLY_TOOLS)

    def _next_evidence_id(self) -> str:
        self._evidence_counter += 1
        return f"EV-{self._evidence_counter:03d}"

    def execute(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None,
        step: int,
    ) -> AdapterExecutionResult:
        if tool_name not in ALLOWED_READ_ONLY_TOOLS:
            raise ReadOnlyViolationError(
                f"Blocked tool '{tool_name}': Vigil enforces a strict read-only adapter contract. "
                f"Allowed tools: {sorted(ALLOWED_READ_ONLY_TOOLS)}"
            )

        args = arguments or {}
        query = str(args.get("query", "")).strip().lower()

        source_map = {
            "read_logs": "logs",
            "read_metrics": "metrics",
            "read_deployments": "deployments",
            "read_config": "config",
            "read_runbook": "runbooks",
        }
        section_key = source_map[tool_name]
        raw_entries = list(self._data.get(section_key, []))

        # Optional substring filter if query provided and matches at least one item
        if query and raw_entries:
            matched = [
                e for e in raw_entries if query in str(e.get("content", "")).lower() or query in str(e.get("source", "")).lower()
            ]
            if matched:
                raw_entries = matched

        evidence_items: list[EvidenceItem] = []
        security_events: list[SecurityEvent] = []
        rendered_lines: list[str] = [f"=== {tool_name} ({len(raw_entries)} entries) ==="]

        for entry in raw_entries:
            ev_id = str(entry.get("id") or self._next_evidence_id())
            src = str(entry.get("source", section_key))
            ts = str(entry.get("timestamp", "unknown"))
            raw_content = str(entry.get("content", ""))

            san = self._firewall.sanitize(raw_content)
            if san.quarantined or san.detections:
                security_events.append(
                    SecurityEvent(
                        source=src,
                        evidence_id=ev_id,
                        method=san.method,
                        risk_score=san.risk_score,
                        detections=san.detections,
                        action_taken="quarantined_and_neutralized" if san.quarantined else "redacted_secrets",
                    )
                )

            item = EvidenceItem(
                evidence_id=ev_id,
                source=src,
                timestamp=ts,
                content=san.sanitized_text,
                metadata={k: v for k, v in entry.items() if k not in ("id", "source", "timestamp", "content")},
                quarantined=san.quarantined,
                injection_detections=san.detections,
            )
            evidence_items.append(item)
            rendered_lines.append(f"[{ev_id}] ({ts} | {src}): {san.sanitized_text}")

        raw_block = "\n".join(rendered_lines)
        raw_tokens = estimate_tokens(raw_block)
        trimmed_block = trim_tool_output(raw_block, max_tokens=self._max_tool_tokens)
        trimmed_tokens = estimate_tokens(trimmed_block)

        record = ToolCallRecord(
            step=step,
            tool_name=tool_name,
            arguments=args,
            evidence_ids=[e.evidence_id for e in evidence_items],
            raw_token_estimate=raw_tokens,
            trimmed_token_estimate=trimmed_tokens,
            quarantined_items=sum(1 for e in evidence_items if e.quarantined),
            snippet_preview=trimmed_block[:320],
        )

        return AdapterExecutionResult(
            formatted_snippet=trimmed_block,
            evidence_items=evidence_items,
            tool_record=record,
            security_events=security_events,
        )
