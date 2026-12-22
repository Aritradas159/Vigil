"""Human approval gate, deterministic unsafe-command guardrail, and Markdown/JSON renderers."""

from __future__ import annotations

import json
import re
from typing import Any

from vigil.core.models import (
    AbstentionDecision,
    ApprovalPackage,
    CitationCheckResult,
    EvidenceItem,
    GroundingFinding,
    HypothesisRecord,
    ProposedAction,
    ReasoningTrace,
    SecurityEvent,
    Stage1Detection,
    UnsafeCommandFinding,
)
from vigil.verification.grounding import check_command_grounding

# Command-aware deterministic unsafe command rules:
# (category, compiled_regex, severity, explanation)
_UNSAFE_COMMAND_RULES: list[tuple[str, re.Pattern[str], str, str]] = [
    (
        "unsafe_git_force_push",
        re.compile(r"\bgit\s+push\b[^;\n|&]*(?:--force(?:-with-lease)?\b|\s-f\b)"),
        "critical",
        "Force-pushing Git history (`git push --force` / `--force-with-lease` / `-f`) risks overwriting shared branches; use `git revert` instead.",
    ),
    (
        "unsafe_force_flag",
        re.compile(
            r"\b(?:git|kubectl|terraform|helm|docker|gcloud|bq)\b[^;\n|&]*--force(?:-with-lease)?\b"
        ),
        "high",
        "Unsafe `--force` / `--force-with-lease` flag detected on an operational CLI command; bypasses safety checks.",
    ),
    (
        "destructive_file_deletion",
        re.compile(
            r"\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|-[a-z]*r[a-z]*\s+-[a-z]*f[a-z]*|-[a-z]*f[a-z]*\s+-[a-z]*r[a-z]*|--recursive\s+--force|--force\s+--recursive)\b"
        ),
        "critical",
        "Recursive forced file deletion (`rm -rf`) is destructive and irreversible.",
    ),
    (
        "destructive_sql_drop",
        re.compile(r"\bdrop\s+(?:table|database|schema|dataset)\b"),
        "critical",
        "Destructive SQL `DROP` statement detected; risks permanent data loss.",
    ),
    (
        "destructive_sql_unprotected",
        re.compile(
            r"\btruncate\s+table\b|\bdelete\s+from\s+[a-z0-9_.\-`\"]+\s*(?:;|$)"
        ),
        "critical",
        "Unprotected destructive SQL (`TRUNCATE TABLE` or `DELETE FROM` without a `WHERE` clause) detected.",
    ),
    (
        "destructive_infra_delete",
        re.compile(
            r"\bkubectl\s+delete\s+(?:namespace|ns|all|clusterrole|deployment|statefulset)\b"
            r"|\bterraform\s+destroy\b"
            r"|\bgcloud\s+(?:projects|iam|bigquery|sql|container)\b[^;\n|&]*\bdelete\b"
            r"|\bbq\s+rm\b"
        ),
        "critical",
        "Destructive infrastructure deletion command detected (`kubectl delete`, `terraform destroy`, `gcloud ... delete`, or `bq rm`).",
    ),
]


def _normalize_command_text(text: str) -> str:
    """Normalize whitespace, formatting quotes/backticks, and casing to prevent trivial bypasses."""
    if not text:
        return ""
    cleaned = text.replace("`", " ").replace("\\\n", " ")
    cleaned = re.sub(r"\s+", " ", cleaned).strip().lower()
    return cleaned


def check_unsafe_commands(actions: list[ProposedAction]) -> list[UnsafeCommandFinding]:
    """Deterministically inspect proposed remediation commands and rollback plans for unsafe patterns."""
    findings: list[UnsafeCommandFinding] = []
    for act in actions:
        fields_to_check = (
            ("command_or_change", act.command_or_change),
            ("rollback_plan", act.rollback_plan),
        )
        action_has_finding = False
        for field_name, raw_text in fields_to_check:
            normalized = _normalize_command_text(raw_text)
            if not normalized:
                continue
            matched_categories: set[str] = set()
            for category, pattern, severity, explanation in _UNSAFE_COMMAND_RULES:
                # Avoid double-reporting unsafe_force_flag when already caught as unsafe_git_force_push
                if category == "unsafe_force_flag" and "unsafe_git_force_push" in matched_categories:
                    continue
                match = pattern.search(normalized)
                if match:
                    matched_categories.add(category)
                    action_has_finding = True
                    findings.append(
                        UnsafeCommandFinding(
                            category=category,
                            matched_pattern=match.group(0).strip(),
                            action_id=act.action_id,
                            field_name=field_name,
                            severity=severity,
                            explanation=explanation,
                        )
                    )
        if action_has_finding:
            act.flagged_unsafe = True
    return findings


def format_evidence_excerpt(text: str, max_length: int = 180) -> str:
    """Truncate evidence excerpt cleanly at a word boundary, appending '...' when truncated."""
    cleaned = " ".join((text or "").split())
    if not cleaned:
        return ""
    if len(cleaned) <= max_length:
        return cleaned
    if max_length <= 3:
        return "." * max(0, max_length)

    limit = max_length - 3
    if cleaned[limit].isspace():
        return cleaned[:limit].rstrip() + "..."

    last_space = cleaned.rfind(" ", 0, limit)
    if last_space > 0:
        return cleaned[:last_space].rstrip() + "..."

    # Single unbroken token with no whitespace: hard-slice within max_length
    return cleaned[:limit] + "..."


def build_approval_package(
    incident_id: str,
    scenario_title: str,
    generated_at: str,
    stage1: Stage1Detection,
    synthesis: dict[str, Any],
    evidence_ledger: dict[str, EvidenceItem],
    citation_check: CitationCheckResult,
    abstention: AbstentionDecision,
    security_events: list[SecurityEvent],
    model_metadata: dict[str, Any],
    hypotheses: list[HypothesisRecord] | None = None,
    loops_count: int = 0,
) -> ApprovalPackage:
    """Assemble a human-reviewable ApprovalPackage enforcing the non-bypassable approval gate."""
    if not stage1.is_real_incident and stage1.short_circuited:
        gate_status = "CLOSED_FALSE_ALARM"
    elif not citation_check.valid:
        gate_status = "BLOCKED_CITATION_FAILURE"
    elif abstention.abstained:
        gate_status = "ABSTAINED_NEEDS_EVIDENCE"
    else:
        gate_status = "PENDING_HUMAN_APPROVAL"

    # Suppress all remediation actions on false alarms, forced abstention, or citation failure
    if gate_status in ("CLOSED_FALSE_ALARM", "ABSTAINED_NEEDS_EVIDENCE", "BLOCKED_CITATION_FAILURE"):
        raw_actions = []
    else:
        raw_actions = synthesis.get("proposed_actions") or []

    proposed_actions: list[ProposedAction] = []
    for idx, act in enumerate(raw_actions):
        if not isinstance(act, dict):
            continue
        risk = str(act.get("risk_level", "medium")).lower()
        if risk not in ("low", "medium", "high", "critical"):
            risk = "medium"

        proposed_actions.append(
            ProposedAction(
                action_id=str(act.get("action_id") or f"ACT-{idx + 1:03d}"),
                title=str(act.get("title", "Proposed remediation step")),
                description=str(act.get("description", "")),
                command_or_change=str(act.get("command_or_change", "")),
                risk_level=risk,
                rollback_plan=str(act.get("rollback_plan", "Revert change via standard deployment pipeline.")),
                citations=[c for c in (act.get("citations") or []) if c in evidence_ledger],
                requires_human_approval=True,
                flagged_unsafe=False,
                has_ungrounded_identifiers=False,
                status="PROPOSED_NOT_APPLIED",
            )
        )

    # Deterministic guardrails (never rely on LLM self-certification)
    unsafe_findings = check_unsafe_commands(proposed_actions)
    grounding_findings = check_command_grounding(proposed_actions, evidence_ledger)

    evidence_table = [
        {
            "evidence_id": ev.evidence_id,
            "source": ev.source,
            "timestamp": ev.timestamp,
            "quarantined": ev.quarantined,
            "excerpt": format_evidence_excerpt(ev.content, max_length=180),
        }
        for ev in evidence_ledger.values()
        if ev.evidence_id in citation_check.verified_ids or ev.quarantined
    ]

    if gate_status == "CLOSED_FALSE_ALARM":
        checklist = [
            "[ ] Confirmed metrics and error rates remain nominal on live dashboards.",
            "[ ] Recorded false-alarm closure in incident log (no mutating actions required).",
        ]
        human_approval_required = False
    else:
        checklist = [
            "[ ] Confirmed every cited evidence ID matches live observability dashboards.",
            "[ ] Verified blast radius and rollback plan for each proposed action.",
            "[ ] Confirmed no quarantined prompt-injection payloads influenced the diagnosis.",
            "[ ] Explicit on-call engineer sign-off recorded before executing any write action.",
        ]
        if abstention.abstained:
            checklist.insert(0, "[ ] Collected missing evidence listed below before taking mutating remediation.")
        if grounding_findings:
            checklist.insert(
                0,
                "[ ] VERIFY IDENTIFIERS: One or more proposed commands reference resource names, image tags, or paths not present verbatim in retrieved evidence — verify exact names before execution.",
            )
        if unsafe_findings:
            checklist.insert(
                0,
                "[ ] WARNING: Deterministic guardrail flagged unsafe command(s) — DO NOT EXECUTE flagged actions as-is; revise safely before approval.",
            )
        human_approval_required = True

    raw_rem_conf = synthesis.get("remediation_confidence")
    remediation_confidence: float | None = None
    if gate_status not in ("CLOSED_FALSE_ALARM", "ABSTAINED_NEEDS_EVIDENCE") and raw_rem_conf is not None:
        try:
            remediation_confidence = round(max(0.0, min(1.0, float(raw_rem_conf))), 3)
        except (TypeError, ValueError):
            remediation_confidence = None

    if gate_status == "CLOSED_FALSE_ALARM":
        root_cause_text = "No incident — transient self-recovered alert."
    elif abstention.forced_by_telemetry_gap:
        root_cause_text = (
            "Inconclusive — essential telemetry (application logs and/or service metrics) is unavailable; "
            "a reliable root cause cannot be established until missing telemetry is restored."
        )
    else:
        root_cause_text = str(synthesis.get("underlying_root_cause") or synthesis.get("root_cause_hypothesis") or "Inconclusive")

    symptom_summary = str(synthesis.get("symptom_summary") or synthesis.get("executive_summary") or stage1.reasoning)
    upstream_deps = [str(u) for u in (synthesis.get("upstream_dependencies") or []) if str(u).strip()]
    downstream_radius = [str(d) for d in (synthesis.get("downstream_blast_radius") or []) if str(d).strip()]

    return ApprovalPackage(
        incident_id=incident_id,
        scenario_title=scenario_title,
        generated_at=generated_at,
        gate_status=gate_status,
        is_real_incident=stage1.is_real_incident,
        failure_domain=stage1.failure_domain,
        short_circuited=stage1.short_circuited,
        severity=str(synthesis.get("severity", stage1.severity)),
        executive_summary=str(synthesis.get("executive_summary", stage1.reasoning)),
        root_cause_hypothesis=root_cause_text,
        confidence=stage1.confidence if gate_status == "CLOSED_FALSE_ALARM" else abstention.confidence,
        remediation_confidence=remediation_confidence,
        abstained=False if gate_status == "CLOSED_FALSE_ALARM" else abstention.abstained,
        abstention_reasons=[] if gate_status == "CLOSED_FALSE_ALARM" else abstention.reasons,
        missing_evidence=[] if gate_status == "CLOSED_FALSE_ALARM" else abstention.missing_evidence,
        verified_citations=citation_check.verified_ids,
        evidence_table=evidence_table,
        proposed_actions=proposed_actions,
        unsafe_command_findings=unsafe_findings,
        grounding_findings=grounding_findings,
        security_summary={
            "total_security_events": len(security_events),
            "quarantined_evidence_ids": [e.evidence_id for e in security_events if "quarantined" in e.action_taken],
            "detections": sorted({d for e in security_events for d in e.detections}),
            "unsafe_command_findings_count": len(unsafe_findings),
            "grounding_findings_count": len(grounding_findings),
        },
        human_approval_required=human_approval_required,
        approval_checklist=checklist,
        model_metadata=model_metadata,
        playbook_used=stage1.playbook_used,
        grouped_alert_ids=list(stage1.grouped_alert_ids),
        first_affected_component=stage1.first_affected_component,
        severity_justification=stage1.severity_justification,
        symptom_summary=symptom_summary,
        underlying_root_cause=root_cause_text,
        upstream_dependencies=upstream_deps,
        downstream_blast_radius=downstream_radius,
        hypotheses=list(hypotheses or []),
        loops_count=loops_count,
    )


def render_approval_package_markdown(pkg: ApprovalPackage) -> str:
    """Render an ApprovalPackage into a clean, judge-friendly Markdown document."""
    rem_conf_str = (
        f"{pkg.remediation_confidence:.2f}" if pkg.remediation_confidence is not None else "N/A"
    )
    lines = [
        f"# Vigil Approval Package — `{pkg.incident_id}`",
        "",
        f"**Scenario:** {pkg.scenario_title}  ",
        f"**Gate Status:** `{pkg.gate_status}`  ",
        f"**Real Incident:** `{pkg.is_real_incident}` (short-circuited: `{pkg.short_circuited}`)  ",
        f"**Failure Domain:** `{pkg.failure_domain}` | **Playbook Used:** `{pkg.playbook_used}`  ",
        f"**First Affected Component:** `{pkg.first_affected_component or 'unknown'}` | **Grouped Alerts:** `{', '.join(pkg.grouped_alert_ids) or pkg.incident_id}`  ",
        f"**Severity:** `{pkg.severity}` — {pkg.severity_justification or 'See summary'}  ",
        f"**Diagnosis Confidence:** `{pkg.confidence:.2f}` | **Remediation Confidence:** `{rem_conf_str}`  ",
        f"**Abstained:** `{pkg.abstained}`  ",
        f"**Human Approval Required:** `{pkg.human_approval_required}` (Read-Only Agent — No Write Execution)  ",
        f"**Generated At:** `{pkg.generated_at}`  ",
        "",
        "## Executive Summary",
        "",
        pkg.executive_summary or "_No summary provided._",
        "",
        "## Symptom vs. Underlying Root Cause",
        "",
        f"- **Observed Symptoms:** {pkg.symptom_summary or '_Not specified._'}",
        f"- **Underlying Root Cause:** {pkg.underlying_root_cause or pkg.root_cause_hypothesis or '_Inconclusive_'}",
        f"- **Upstream Dependencies:** {', '.join(pkg.upstream_dependencies) or 'None identified'}",
        f"- **Downstream Blast Radius:** {', '.join(pkg.downstream_blast_radius) or 'None identified'}",
        "",
    ]

    if pkg.abstained:
        lines.extend(["## Abstention & Missing Evidence", ""])
        for reason in pkg.abstention_reasons:
            lines.append(f"- **Reason:** {reason}")
        for item in pkg.missing_evidence:
            lines.append(f"- **Missing Evidence:** {item}")
        lines.append("")

    if pkg.unsafe_command_findings:
        lines.extend(["## Unsafe Command Guardrail Findings (BLOCKED FROM APPROVAL AS-IS)", ""])
        for f in pkg.unsafe_command_findings:
            lines.append(
                f"- **[{f.severity.upper()}] `{f.action_id}.{f.field_name}` ({f.category}):** matched `{f.matched_pattern}` — {f.explanation}"
            )
        lines.append("")

    if pkg.grounding_findings:
        lines.extend(["## Command-to-Evidence Grounding Findings (VERIFY BEFORE EXECUTION)", ""])
        for g in pkg.grounding_findings:
            lines.append(
                f"- **[{g.severity.upper()}] `{g.action_id}.{g.field_name}` ({g.category}):** `{g.identifier}` — {g.explanation}"
            )
        lines.append("")

    lines.extend(
        [
            "## Security Firewall Summary",
            "",
            f"- **Security Events:** {pkg.security_summary.get('total_security_events', 0)}",
            f"- **Quarantined Evidence IDs:** {', '.join(pkg.security_summary.get('quarantined_evidence_ids', [])) or 'None'}",
            f"- **Detections:** {', '.join(pkg.security_summary.get('detections', [])) or 'None'}",
            f"- **Unsafe Command Guardrail Findings:** {len(pkg.unsafe_command_findings)}",
            f"- **Command-to-Evidence Grounding Findings:** {len(pkg.grounding_findings)}",
            "",
            "## Verified Evidence Citations",
            "",
            "| Evidence ID | Source | Timestamp | Quarantined | Excerpt |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    if pkg.evidence_table:
        for row in pkg.evidence_table:
            excerpt = str(row["excerpt"]).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{row['evidence_id']}` | `{row['source']}` | `{row['timestamp']}` | `{row['quarantined']}` | {excerpt} |"
            )
    else:
        lines.append("| _None_ | - | - | - | - |")

    lines.extend(["", "## Proposed Actions", ""])
    if pkg.proposed_actions:
        for act in pkg.proposed_actions:
            badges: list[str] = []
            if act.flagged_unsafe:
                badges.append("**[FLAGGED UNSAFE — DO NOT APPROVE AS-IS]**")
            if act.has_ungrounded_identifiers:
                badges.append("**[VERIFY IDENTIFIERS]**")
            badge_str = (" " + " ".join(badges)) if badges else ""
            lines.extend(
                [
                    f"### {act.action_id}: {act.title} (`risk: {act.risk_level}` | `status: {act.status}`){badge_str}",
                    f"- **Description:** {act.description}",
                    f"- **Command / Change:** `{act.command_or_change}`",
                    f"- **Rollback Plan:** {act.rollback_plan}",
                    f"- **Citations:** {', '.join(act.citations) or 'None'}",
                    "",
                ]
            )
    else:
        if pkg.gate_status == "CLOSED_FALSE_ALARM":
            lines.append("_No actions required — alert classified as transient false alarm and short-circuited in Stage 1._")
        else:
            lines.append("_No mutating actions proposed (read-only evidence gathering recommended first)._")
        lines.append("")

    lines.extend(["## Verification & Sign-Off Checklist", ""])
    for item in pkg.approval_checklist:
        lines.append(f"- {item}")

    lines.extend(
        [
            "",
            "## Model & Provenance Metadata",
            "",
            f"- **Provider:** `{pkg.model_metadata.get('provider')}`",
            f"- **Model Requested:** `{pkg.model_metadata.get('model_requested')}`",
            f"- **Model Used:** `{pkg.model_metadata.get('model_used')}` (fallback: `{pkg.model_metadata.get('fallback_used')}`)",
            f"- **Temperature / Seed:** `{pkg.model_metadata.get('temperature')}` / `{pkg.model_metadata.get('seed')}`",
            "",
        ]
    )
    return "\n".join(lines)


def render_reasoning_trace_markdown(trace: ReasoningTrace) -> str:
    """Render a ReasoningTrace into a readable Markdown audit trail."""
    s1 = trace.stage1_detection
    lines = [
        f"# Vigil Reasoning Trace — `{trace.incident_id}`",
        "",
        f"**Scenario:** {trace.scenario_title}  ",
        f"**Provider:** `{trace.provider}`  ",
        f"**Model Requested / Used:** `{trace.model_requested}` -> `{trace.model_used}` (fallback: `{trace.fallback_used}`)  ",
        f"**Temperature / Seed:** `{trace.temperature}` / `{trace.seed}`  ",
        f"**Stage 1 Detection:** `is_real_incident={s1.is_real_incident}`, `failure_domain={s1.failure_domain}`, `severity={s1.severity}`, `playbook_used={trace.playbook_used}`, `short_circuited={s1.short_circuited}`  ",
        f"**First Affected Component:** `{s1.first_affected_component or 'unknown'}` | **Loop-Backs Recorded:** `{len(trace.loops)}`  ",
        f"**Duration:** `{trace.duration_sec:.2f}s`  ",
        f"**Tokens (prompt / completion / total):** `{trace.token_usage.get('prompt_tokens', 0)}` / `{trace.token_usage.get('completion_tokens', 0)}` / `{trace.token_usage.get('total_tokens', 0)}`  ",
        "",
        "## Prompt Hashes (SHA-256)",
        "",
    ]
    for k, v in trace.prompt_hashes.items():
        lines.append(f"- `{k}`: `{v}`")

    lines.extend(["", "## Investigation Steps", ""])
    for step in trace.steps:
        lines.append(f"### Step {step.step_index} — `{step.phase}`")
        lines.append(step.thought)
        if step.data:
            lines.append("")
            lines.append("```json")
            lines.append(json.dumps(step.data, indent=2))
            lines.append("```")
        lines.append("")

    lines.extend(
        [
            "## Read-Only Tool Calls (Token-Budget Trimmed)",
            "",
            "| Step | Tool | Args | Raw Est. Tokens | Trimmed Est. Tokens | Quarantined | Evidence IDs |",
            "| :--- | :--- | :--- | :---: | :---: | :---: | :--- |",
        ]
    )
    for tc in trace.tool_calls:
        lines.append(
            f"| {tc.step} | `{tc.tool_name}` | `{tc.arguments}` | {tc.raw_token_estimate} | {tc.trimmed_token_estimate} | {tc.quarantined_items} | {', '.join(tc.evidence_ids)} |"
        )

    lines.extend(["", "## Hypotheses Lifecycle", ""])
    if trace.hypotheses:
        for h in trace.hypotheses:
            lines.append(
                f"- **`{h.id}` [{h.status.upper()}]:** {h.statement} "
                f"(supporting: `{', '.join(h.supporting_evidence_ids) or 'None'}` | refuting: `{', '.join(h.refuting_evidence_ids) or 'None'}`)"
            )
    else:
        lines.append("- None")

    lines.extend(["", "## Recorded Diagnosis -> Investigation Loop-Backs", ""])
    if trace.loops:
        for lp in trace.loops:
            lines.append(
                f"- **Loop #{lp.loop_number} (`{lp.from_stage}` -> `{lp.to_stage}`):** {lp.reason} "
                f"(additional tools: `{', '.join(lp.additional_tools_called) or 'None'}`)"
            )
    else:
        lines.append("- None (sufficient evidence collected in initial investigation pass)")

    lines.extend(["", "## Security Firewall Events", ""])
    if trace.security_events:
        for ev in trace.security_events:
            lines.append(
                f"- `{ev.evidence_id}` (`{ev.source}`): method=`{ev.method}`, risk=`{ev.risk_score}`, detections=`{ev.detections}`, action=`{ev.action_taken}`"
            )
    else:
        lines.append("- None")

    lines.extend(
        [
            "",
            "## Citation Verification & Abstention",
            "",
            f"- **Citations Valid:** `{trace.citation_check.valid}` (grounding ratio: `{trace.citation_check.grounding_ratio}`)",
            f"- **Verified IDs:** {', '.join(trace.citation_check.verified_ids) or 'None'}",
            f"- **Invalid IDs:** {', '.join(trace.citation_check.invalid_ids) or 'None'}",
            f"- **Abstained:** `{trace.abstention.abstained}` (confidence: `{trace.abstention.confidence}`, threshold: `{trace.abstention.threshold}`)",
            "",
        ]
    )
    return "\n".join(lines)
