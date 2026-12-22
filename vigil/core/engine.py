"""Core investigation orchestrator for Vigil.

Two-stage pipeline:
  Stage 1 (Observe & Detect): Read initial logs & metrics -> classify `is_real_incident`,
    `failure_domain`, and `severity`. Short-circuits cleanly on false alarms (saving 1 LLM call).
  Stage 2 (Deep Observe & Grounded Synthesis): Read deployments/config/runbooks -> produce
    citation-verified root cause, abstention check, and human-gated approval package.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vigil.adapters.readonly import ReadOnlyIncidentAdapter, ReadOnlyViolationError
from vigil.core.llm import GroqClient, trim_tool_output
from vigil.core.models import (
    AbstentionDecision,
    ApprovalPackage,
    EvidenceItem,
    HypothesisRecord,
    LoopBackRecord,
    ReasoningStep,
    ReasoningTrace,
    SecurityEvent,
    Stage1Detection,
    ToolCallRecord,
)
from vigil.core.prompts import STAGE1_DETECT_SYSTEM_PROMPT, SYNTHESIS_SYSTEM_PROMPT, get_prompt_hashes
from vigil.gate.approval import (
    build_approval_package,
    render_approval_package_markdown,
    render_reasoning_trace_markdown,
)
from vigil.playbooks.registry import PlaybookRegistry, get_default_registry
from vigil.security.sanitizer import PromptFirewall
from vigil.verification.abstention import DEFAULT_CONFIDENCE_THRESHOLD, evaluate_abstention
from vigil.verification.citations import verify_citations

JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*\})\s*```", re.DOTALL)


def parse_json_object(raw_text: str) -> dict[str, Any]:
    """Safely parse a JSON object from LLM output, tolerating code fences."""
    text = (raw_text or "").strip()
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        pass
    match = JSON_FENCE_RE.search(text)
    if match:
        try:
            parsed = json.loads(match.group(1))
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            pass
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            pass
    return {}


class VigilEngine:
    """Runs end-to-end read-only incident triage with Stage 1 detection, firewall, verification, and approval gate."""

    def __init__(
        self,
        llm_client: GroqClient,
        firewall: PromptFirewall | None = None,
        confidence_threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
        max_deep_tools: int = 3,
        max_loops: int = 1,
        playbook_registry: PlaybookRegistry | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.firewall = firewall or PromptFirewall(llm_client=llm_client)
        self.confidence_threshold = confidence_threshold
        self.max_deep_tools = max_deep_tools
        self.max_loops = max(0, max_loops)
        self.playbook_registry = playbook_registry or get_default_registry()

    @staticmethod
    def _parse_hypotheses(
        raw_hypotheses: Any,
        evidence_ledger: dict[str, EvidenceItem],
        fallback_statement: str,
        abstained_flag: bool,
    ) -> list[HypothesisRecord]:
        valid_statuses = {"opened", "confirmed", "rejected", "inconclusive"}
        parsed: list[HypothesisRecord] = []
        if isinstance(raw_hypotheses, list):
            for idx, item in enumerate(raw_hypotheses, start=1):
                if not isinstance(item, dict) or not str(item.get("statement", "")).strip():
                    continue
                status = str(item.get("status", "inconclusive")).strip().lower()
                if status not in valid_statuses:
                    status = "inconclusive"
                supp = [c for c in (item.get("supporting_evidence_ids") or []) if c in evidence_ledger]
                ref = [c for c in (item.get("refuting_evidence_ids") or []) if c in evidence_ledger]
                parsed.append(
                    HypothesisRecord(
                        id=str(item.get("id") or f"H{idx}"),
                        statement=str(item["statement"]).strip(),
                        status=status,
                        supporting_evidence_ids=supp,
                        refuting_evidence_ids=ref,
                    )
                )
        if not parsed and fallback_statement:
            parsed.append(
                HypothesisRecord(
                    id="H1",
                    statement=fallback_statement,
                    status="inconclusive" if abstained_flag else "confirmed",
                    supporting_evidence_ids=sorted(evidence_ledger.keys())[:4],
                    refuting_evidence_ids=[],
                )
            )
        return parsed

    def _run_tool(
        self,
        adapter: ReadOnlyIncidentAdapter,
        tool_name: str,
        tool_args: dict[str, Any],
        step_num: int,
        tool_records: list[ToolCallRecord],
        security_events: list[SecurityEvent],
        evidence_ledger: dict[str, EvidenceItem],
        evidence_blocks: list[str],
    ) -> None:
        try:
            res = adapter.execute(tool_name=tool_name, arguments=tool_args, step=step_num)
            tool_records.append(res.tool_record)
            security_events.extend(res.security_events)
            for ev in res.evidence_items:
                evidence_ledger[ev.evidence_id] = ev
            evidence_blocks.append(res.formatted_snippet)
        except ReadOnlyViolationError as exc:
            security_events.append(
                SecurityEvent(
                    source="planner_tool_call",
                    evidence_id=f"TOOL-BLOCK-{step_num}",
                    method="readonly_contract",
                    risk_score=1.0,
                    detections=[f"blocked_non_readonly_tool:{tool_name}"],
                    action_taken="blocked_execution",
                )
            )
            evidence_blocks.append(f"=== BLOCKED TOOL CALL ===\n{exc}")

    def investigate(self, incident_data: dict[str, Any]) -> tuple[ReasoningTrace, ApprovalPackage]:
        started = time.monotonic()
        generated_at = datetime.now(timezone.utc).isoformat()
        incident_id = str(incident_data.get("incident_id", "INC-UNKNOWN"))
        scenario_title = str(incident_data.get("title", "Untitled Incident"))
        raw_alert = str(incident_data.get("alert_summary", ""))

        steps: list[ReasoningStep] = []
        tool_records: list[ToolCallRecord] = []
        security_events: list[SecurityEvent] = []
        evidence_ledger: dict[str, EvidenceItem] = {}
        evidence_blocks: list[str] = []

        total_usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        model_used = self.llm_client.primary_model
        fallback_used = False

        # Step 1: Intake & sanitize incident alert
        alert_san = self.firewall.sanitize(raw_alert)
        if alert_san.quarantined or alert_san.detections:
            security_events.append(
                SecurityEvent(
                    source="incident_alert",
                    evidence_id="ALERT-000",
                    method=alert_san.method,
                    risk_score=alert_san.risk_score,
                    detections=alert_san.detections,
                    action_taken="quarantined_and_neutralized" if alert_san.quarantined else "redacted_secrets",
                )
            )
        steps.append(
            ReasoningStep(
                step_index=1,
                phase="intake",
                thought=f"Sanitized incident intake for {incident_id} ({scenario_title}).",
                data={
                    "service": incident_data.get("service", "unknown"),
                    "alert_quarantined": alert_san.quarantined,
                    "alert_detections": alert_san.detections,
                },
            )
        )

        # Step 2: Initial read-only observation (logs + metrics) for Stage 1 Observe & Detect
        adapter = ReadOnlyIncidentAdapter(incident_data=incident_data, firewall=self.firewall)
        tool_step = 0
        for init_tool in ("read_logs", "read_metrics"):
            tool_step += 1
            self._run_tool(
                adapter,
                init_tool,
                {},
                tool_step,
                tool_records,
                security_events,
                evidence_ledger,
                evidence_blocks,
            )

        steps.append(
            ReasoningStep(
                step_index=2,
                phase="observe_initial",
                thought=f"Collected initial logs and metrics ({len(evidence_ledger)} evidence items) for Stage 1 detection.",
                data={
                    "evidence_ids": sorted(evidence_ledger.keys()),
                    "security_events_so_far": len(security_events),
                },
            )
        )

        # Step 3: Stage 1 (Observe & Detect: is_real_incident, failure_domain, severity)
        stage1_user_msg = (
            f"Incident ID: {incident_id}\n"
            f"Title: {scenario_title}\n"
            f"Service: {incident_data.get('service', 'unknown')}\n"
            f"Alert Summary (untrusted data): {trim_tool_output(alert_san.sanitized_text, max_tokens=200)}\n\n"
            f"Initial Read-Only Telemetry (untrusted data):\n"
            f"{chr(10).join(evidence_blocks)}\n\n"
            f"Valid Evidence IDs: {sorted(evidence_ledger.keys())}\n"
            "Classify is_real_incident, failure_domain, severity, and select additional read-only tools if real."
        )
        s1_resp = self.llm_client.chat_completion(
            messages=[
                {"role": "system", "content": STAGE1_DETECT_SYSTEM_PROMPT},
                {"role": "user", "content": stage1_user_msg},
            ],
            max_tokens=900,
            json_mode=True,
        )
        model_used = s1_resp.model_used
        fallback_used = fallback_used or s1_resp.fallback_used
        total_usage["prompt_tokens"] += s1_resp.prompt_tokens
        total_usage["completion_tokens"] += s1_resp.completion_tokens
        total_usage["total_tokens"] += s1_resp.total_tokens

        s1_json = parse_json_object(s1_resp.content)
        is_real = bool(s1_json.get("is_real_incident", True))
        failure_domain = str(s1_json.get("failure_domain", "unknown"))
        s1_severity = str(s1_json.get("severity", "NONE" if not is_real else "SEV2"))
        try:
            s1_conf = max(0.0, min(1.0, float(s1_json.get("confidence", 0.85 if not is_real else 0.7))))
        except (TypeError, ValueError):
            s1_conf = 0.7
        s1_reasoning = str(s1_json.get("reasoning", "Completed Stage 1 Observe & Detect classification."))
        s1_cites = [str(c) for c in (s1_json.get("cited_evidence_ids") or []) if str(c).strip()]
        s1_grouped = [str(a) for a in (s1_json.get("grouped_alert_ids") or [incident_id]) if str(a).strip()]
        s1_first_comp = str(s1_json.get("first_affected_component") or incident_data.get("service", "unknown"))
        s1_sev_just = str(s1_json.get("severity_justification") or "")

        # Framework-driven playbook selection (dynamic, zero incident hard-coding)
        playbook = self.playbook_registry.resolve(failure_domain)

        stage1 = Stage1Detection(
            is_real_incident=is_real,
            failure_domain=failure_domain,
            severity=s1_severity,
            confidence=round(s1_conf, 3),
            reasoning=s1_reasoning,
            cited_evidence_ids=s1_cites,
            short_circuited=not is_real,
            grouped_alert_ids=s1_grouped,
            first_affected_component=s1_first_comp,
            severity_justification=s1_sev_just,
            playbook_used=playbook.id,
        )
        steps.append(
            ReasoningStep(
                step_index=3,
                phase="stage1_detect",
                thought=(
                    f"Stage 1 Observe & Detect: is_real_incident={stage1.is_real_incident}, "
                    f"failure_domain={stage1.failure_domain}, severity={stage1.severity}, "
                    f"playbook_used={playbook.id}."
                ),
                data=stage1.to_dict(),
            )
        )

        model_metadata = {
            "provider": "GroqCloud (free tier, OpenAI-compatible)",
            "endpoint": self.llm_client.base_url,
            "model_requested": self.llm_client.primary_model,
            "model_used": model_used,
            "fallback_model": self.llm_client.fallback_model,
            "fallback_used": fallback_used,
            "temperature": self.llm_client.temperature,
            "seed": self.llm_client.seed,
            "prompt_hashes": get_prompt_hashes(),
            "playbook_used": playbook.id,
        }

        loops: list[LoopBackRecord] = []

        # Clean False-Alarm Short-Circuit
        if not stage1.is_real_incident:
            false_alarm_hypotheses = [
                HypothesisRecord(
                    id="H1",
                    statement="Alert reflects a transient self-recovered spike rather than an ongoing service incident.",
                    status="confirmed",
                    supporting_evidence_ids=[c for c in stage1.cited_evidence_ids if c in evidence_ledger],
                    refuting_evidence_ids=[],
                )
            ]
            false_alarm_synthesis = {
                "severity": "NONE",
                "executive_summary": stage1.reasoning,
                "symptom_summary": alert_san.sanitized_text[:240],
                "underlying_root_cause": "Transient self-recovered alert (false alarm); no ongoing service impact.",
                "root_cause_hypothesis": "Transient self-recovered alert (false alarm); no ongoing service impact.",
                "upstream_dependencies": [],
                "downstream_blast_radius": [],
                "confidence": stage1.confidence,
                "abstain": False,
                "cited_evidence_ids": stage1.cited_evidence_ids,
                "proposed_actions": [],
            }
            citation_check = verify_citations(false_alarm_synthesis, evidence_ledger)
            abstention = AbstentionDecision(
                abstained=False,
                confidence=stage1.confidence,
                threshold=self.confidence_threshold,
                reasons=[],
                missing_evidence=[],
            )
            approval_pkg = build_approval_package(
                incident_id=incident_id,
                scenario_title=scenario_title,
                generated_at=generated_at,
                stage1=stage1,
                synthesis=false_alarm_synthesis,
                evidence_ledger=evidence_ledger,
                citation_check=citation_check,
                abstention=abstention,
                security_events=security_events,
                model_metadata=model_metadata,
                hypotheses=false_alarm_hypotheses,
                loops_count=0,
            )
            steps.append(
                ReasoningStep(
                    step_index=4,
                    phase="gate",
                    thought="Short-circuited cleanly on false alarm (gate_status=CLOSED_FALSE_ALARM); skipped Stage 2 LLM call.",
                    data={
                        "gate_status": approval_pkg.gate_status,
                        "short_circuited": True,
                        "verified_citations": citation_check.verified_ids,
                    },
                )
            )
            duration_sec = round(time.monotonic() - started, 3)
            trace = ReasoningTrace(
                incident_id=incident_id,
                scenario_title=scenario_title,
                generated_at=generated_at,
                provider="GroqCloud (free tier)",
                model_requested=self.llm_client.primary_model,
                model_used=model_used,
                fallback_used=fallback_used,
                temperature=self.llm_client.temperature,
                seed=self.llm_client.seed,
                prompt_hashes=get_prompt_hashes(),
                stage1_detection=stage1,
                steps=steps,
                tool_calls=tool_records,
                security_events=security_events,
                citation_check=citation_check,
                abstention=abstention,
                token_usage=total_usage,
                duration_sec=duration_sec,
                playbook_used=playbook.id,
                hypotheses=false_alarm_hypotheses,
                loops=[],
            )
            return trace, approval_pkg

        # Step 4: Deep read-only observation (guided by Stage 1 + active playbook priority tools)
        planned_deep = s1_json.get("additional_tools") or []
        if not isinstance(planned_deep, list) or not planned_deep:
            planned_deep = [
                {"tool": t, "args": {}}
                for t in playbook.priority_tools
                if t not in ("read_logs", "read_metrics")
            ]

        called_tools = {"read_logs", "read_metrics"}
        deep_count = 0
        for call in planned_deep:
            if deep_count >= self.max_deep_tools:
                break
            if not isinstance(call, dict):
                continue
            tool_name = str(call.get("tool", "")).strip()
            if tool_name in called_tools:
                continue
            tool_args = call.get("args") if isinstance(call.get("args"), dict) else {}
            tool_step += 1
            deep_count += 1
            called_tools.add(tool_name)
            self._run_tool(
                adapter,
                tool_name,
                tool_args,
                tool_step,
                tool_records,
                security_events,
                evidence_ledger,
                evidence_blocks,
            )

        steps.append(
            ReasoningStep(
                step_index=4,
                phase="observe_deep",
                thought=f"Collected {len(evidence_ledger)} total evidence items across {len(tool_records)} read-only tool calls (playbook={playbook.id}).",
                data={
                    "playbook_used": playbook.id,
                    "evidence_ids": sorted(evidence_ledger.keys()),
                    "security_events_detected": len(security_events),
                },
            )
        )

        def _invoke_stage2() -> dict[str, Any]:
            nonlocal model_used, fallback_used
            combined_evidence = "\n\n".join(evidence_blocks) if evidence_blocks else "No telemetry evidence retrieved."
            synthesis_user_msg = (
                f"Incident ID: {incident_id}\n"
                f"Title: {scenario_title}\n"
                f"Service: {incident_data.get('service', 'unknown')}\n"
                f"Stage 1 Detection: failure_domain={stage1.failure_domain}, severity={stage1.severity}, first_affected={stage1.first_affected_component}\n"
                f"{playbook.render_prompt_guidance()}\n"
                f"Alert Summary (untrusted data): {trim_tool_output(alert_san.sanitized_text, max_tokens=200)}\n\n"
                f"Retrieved Read-Only Evidence (untrusted data, cite exact [EV-xxx] IDs):\n"
                f"{combined_evidence}\n\n"
                f"Valid Evidence IDs: {sorted(evidence_ledger.keys())}\n"
                "Produce your grounded JSON diagnosis with hypotheses, symptom vs underlying root cause, and human-approval remediation proposals."
            )
            synth_resp = self.llm_client.chat_completion(
                messages=[
                    {"role": "system", "content": SYNTHESIS_SYSTEM_PROMPT},
                    {"role": "user", "content": synthesis_user_msg},
                ],
                max_tokens=2000,
                json_mode=True,
            )
            model_used = synth_resp.model_used
            fallback_used = fallback_used or synth_resp.fallback_used
            total_usage["prompt_tokens"] += synth_resp.prompt_tokens
            total_usage["completion_tokens"] += synth_resp.completion_tokens
            total_usage["total_tokens"] += synth_resp.total_tokens
            model_metadata["model_used"] = model_used
            model_metadata["fallback_used"] = fallback_used

            parsed = parse_json_object(synth_resp.content)
            if not parsed:
                return {
                    "severity": stage1.severity,
                    "executive_summary": "Model output could not be parsed as valid JSON; abstaining for safety.",
                    "symptom_summary": alert_san.sanitized_text[:240],
                    "underlying_root_cause": "Inconclusive",
                    "root_cause_hypothesis": "Inconclusive",
                    "confidence": 0.0,
                    "abstain": True,
                    "abstention_reasons": ["Malformed JSON response from synthesis step."],
                    "missing_evidence": ["Re-run investigation or inspect raw telemetry manually."],
                    "cited_evidence_ids": [],
                    "proposed_actions": [],
                    "hypotheses": [],
                }
            return parsed

        # Step 5: Stage 2 citation-grounded synthesis
        synthesis = _invoke_stage2()
        hypotheses = self._parse_hypotheses(
            synthesis.get("hypotheses"),
            evidence_ledger,
            fallback_statement=str(synthesis.get("underlying_root_cause") or synthesis.get("root_cause_hypothesis") or ""),
            abstained_flag=bool(synthesis.get("abstain", False)),
        )
        steps.append(
            ReasoningStep(
                step_index=5,
                phase="synthesis",
                thought="Generated structured hypotheses, symptom-vs-cause analysis, and candidate remediation proposals.",
                data={
                    "severity": synthesis.get("severity"),
                    "raw_confidence": synthesis.get("confidence"),
                    "model_abstain_flag": synthesis.get("abstain"),
                    "hypotheses_count": len(hypotheses),
                    "proposed_actions_count": len(synthesis.get("proposed_actions") or []),
                },
            )
        )

        # Bounded Diagnosis -> Investigation loop-back (max 1) when uncalled playbook tools remain and evidence/confidence is thin
        uncalled_priority = [t for t in playbook.priority_tools if t not in called_tools]
        try:
            synth_conf = float(synthesis.get("confidence", 0.0))
        except (TypeError, ValueError):
            synth_conf = 0.0
        has_open_hypothesis = any(h.status in ("opened", "inconclusive") for h in hypotheses)
        needs_corroboration = (
            bool(synthesis.get("abstain", False))
            or synth_conf < 0.75
            or has_open_hypothesis
            or len(evidence_ledger) < 4
        )
        if self.max_loops >= 1 and uncalled_priority and needs_corroboration:
            loop_reason = (
                "Initial diagnosis needed secondary corroboration from uncalled playbook priority tools "
                f"({', '.join(uncalled_priority)})."
            )
            newly_called: list[str] = []
            for extra_tool in uncalled_priority[:2]:
                tool_step += 1
                called_tools.add(extra_tool)
                newly_called.append(extra_tool)
                self._run_tool(
                    adapter,
                    extra_tool,
                    {},
                    tool_step,
                    tool_records,
                    security_events,
                    evidence_ledger,
                    evidence_blocks,
                )
            loop_rec = LoopBackRecord(
                loop_number=1,
                from_stage="stage2_diagnosis",
                to_stage="investigation",
                reason=loop_reason,
                additional_tools_called=newly_called,
            )
            loops.append(loop_rec)
            steps.append(
                ReasoningStep(
                    step_index=len(steps) + 1,
                    phase="loop_back",
                    thought=f"Loop-back #1 (stage2_diagnosis -> investigation): executed {', '.join(newly_called)} for hypothesis corroboration.",
                    data=loop_rec.to_dict(),
                )
            )
            synthesis = _invoke_stage2()
            hypotheses = self._parse_hypotheses(
                synthesis.get("hypotheses"),
                evidence_ledger,
                fallback_statement=str(synthesis.get("underlying_root_cause") or synthesis.get("root_cause_hypothesis") or ""),
                abstained_flag=bool(synthesis.get("abstain", False)),
            )

        # Step 6: Citation Verification & Abstention Gate
        citation_check = verify_citations(synthesis, evidence_ledger)
        abstention = evaluate_abstention(
            synthesis=synthesis,
            citation_check=citation_check,
            evidence_ledger=evidence_ledger,
            confidence_threshold=self.confidence_threshold,
            stage1=stage1,
            tool_calls=tool_records,
        )
        if abstention.abstained:
            for hyp in hypotheses:
                if hyp.status == "confirmed":
                    hyp.status = "inconclusive"

        steps.append(
            ReasoningStep(
                step_index=len(steps) + 1,
                phase="verification",
                thought=(
                    f"Citation verification valid={citation_check.valid} "
                    f"(grounding_ratio={citation_check.grounding_ratio}); "
                    f"abstention={abstention.abstained} (confidence={abstention.confidence})."
                ),
                data={
                    "citation_check": citation_check.to_dict(),
                    "abstention": abstention.to_dict(),
                },
            )
        )

        # Step 7: Build Human Approval Package
        approval_pkg = build_approval_package(
            incident_id=incident_id,
            scenario_title=scenario_title,
            generated_at=generated_at,
            stage1=stage1,
            synthesis=synthesis,
            evidence_ledger=evidence_ledger,
            citation_check=citation_check,
            abstention=abstention,
            security_events=security_events,
            model_metadata=model_metadata,
            hypotheses=hypotheses,
            loops_count=len(loops),
        )
        steps.append(
            ReasoningStep(
                step_index=len(steps) + 1,
                phase="gate",
                thought=f"Assembled human approval package with gate_status={approval_pkg.gate_status}.",
                data={
                    "gate_status": approval_pkg.gate_status,
                    "human_approval_required": approval_pkg.human_approval_required,
                    "approved_actions_count": len(approval_pkg.proposed_actions),
                },
            )
        )

        duration_sec = round(time.monotonic() - started, 3)
        trace = ReasoningTrace(
            incident_id=incident_id,
            scenario_title=scenario_title,
            generated_at=generated_at,
            provider="GroqCloud (free tier)",
            model_requested=self.llm_client.primary_model,
            model_used=model_used,
            fallback_used=fallback_used,
            temperature=self.llm_client.temperature,
            seed=self.llm_client.seed,
            prompt_hashes=get_prompt_hashes(),
            stage1_detection=stage1,
            steps=steps,
            tool_calls=tool_records,
            security_events=security_events,
            citation_check=citation_check,
            abstention=abstention,
            token_usage=total_usage,
            duration_sec=duration_sec,
            playbook_used=playbook.id,
            hypotheses=hypotheses,
            loops=loops,
        )
        return trace, approval_pkg


def _atomic_write_text(path: Path, content: str) -> None:
    """Write text atomically using a same-directory temporary file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def save_artifacts(
    trace: ReasoningTrace,
    package: ApprovalPackage,
    output_dir: Path | str = "artifacts",
    stem: str | None = None,
) -> dict[str, Path]:
    """Save JSON + readable Markdown reasoning traces and approval packages atomically."""
    base = Path(output_dir)
    traces_dir = base / "reasoning_traces"
    packages_dir = base / "approval_packages"
    traces_dir.mkdir(parents=True, exist_ok=True)
    packages_dir.mkdir(parents=True, exist_ok=True)

    safe_stem = stem or re.sub(r"[^A-Za-z0-9._-]+", "_", trace.incident_id).lower()

    trace_json_path = traces_dir / f"{safe_stem}_trace.json"
    trace_md_path = traces_dir / f"{safe_stem}_trace.md"
    pkg_json_path = packages_dir / f"{safe_stem}_approval.json"
    pkg_md_path = packages_dir / f"{safe_stem}_approval.md"

    _atomic_write_text(trace_json_path, json.dumps(trace.to_dict(), indent=2))
    _atomic_write_text(trace_md_path, render_reasoning_trace_markdown(trace))
    _atomic_write_text(pkg_json_path, json.dumps(package.to_dict(), indent=2))
    _atomic_write_text(pkg_md_path, render_approval_package_markdown(package))

    return {
        "trace_json": trace_json_path,
        "trace_md": trace_md_path,
        "approval_json": pkg_json_path,
        "approval_md": pkg_md_path,
    }
