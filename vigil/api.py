"""FastAPI backend for Vigil SRE Mission Control Web UI.

Hardened, strictly advisor-only backend:
- Path containment checks on all artifact and scenario reads/writes
- Upload size, nesting-depth, and schema validation with server-generated custom stems
- Atomic artifact and approval-history writes with per-scenario concurrency locks
- Mandatory gate enforcement (blocks APPROVE on abstained, citation-blocked, or unsafe packages)
- Optional VIGIL_APPROVAL_TOKEN header auth for approval decisions
- Sanitized error responses (never leaks secrets or internal paths)
"""

from __future__ import annotations

import hmac
import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field

from vigil.core.engine import VigilEngine, _atomic_write_text, save_artifacts
from vigil.core.llm import GroqClient, GroqClientError
from vigil.security.sanitizer import PromptFirewall

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_INDEX_PATH = Path(__file__).resolve().parent / "web" / "index.html"
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,96}$")

MAX_UPLOAD_BYTES = 256 * 1024  # 256 KB
MAX_JSON_DEPTH = 12
ALLOWED_TELEMETRY_SECTIONS = ("logs", "metrics", "deployments", "config", "runbooks")

DECISION_TO_GATE_STATE: dict[str, str] = {
    "APPROVE": "HUMAN_APPROVED_ADVISORY",
    "REJECT": "HUMAN_REJECTED",
    "SEND_BACK": "SENT_BACK_FOR_INVESTIGATION",
}

_SECRET_LEAK_RE = re.compile(r"(?i)\b(gsk_[A-Za-z0-9]+|sk-[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._-]+)\b")
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\[^\s'\"]+")


class InvestigateRequest(BaseModel):
    scenario_id: str | None = None
    incident_data: dict[str, Any] | None = None
    prompt_guard: bool = False


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT", "SEND_BACK"]
    comment: str = Field(default="", max_length=2000)
    engineer: str = Field(default="on-call-sre", min_length=1, max_length=120)


def _validate_scenario_id(scenario_id: str) -> str:
    clean = (scenario_id or "").strip()
    if (
        not clean
        or ".." in clean
        or "/" in clean
        or "\\" in clean
        or not SAFE_ID_RE.match(clean)
    ):
        raise HTTPException(status_code=400, detail="Invalid scenario_id format.")
    return clean


def _safe_resolve_under(base_dir: Path, filename: str) -> Path:
    """Resolve a filename strictly inside base_dir, rejecting any traversal or symlink escape."""
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / filename).resolve()
    try:
        candidate.relative_to(base_resolved)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Path outside permitted artifact directory.") from exc
    return candidate


def _check_json_depth(obj: Any, max_depth: int = MAX_JSON_DEPTH, _depth: int = 0) -> None:
    if _depth > max_depth:
        raise HTTPException(status_code=400, detail=f"Uploaded JSON exceeds maximum nesting depth ({max_depth}).")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_json_depth(v, max_depth, _depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_depth(item, max_depth, _depth + 1)


def _validate_uploaded_incident(data: dict[str, Any]) -> dict[str, Any]:
    """Validate uploaded custom incident JSON against expected size, depth, and schema."""
    if not isinstance(data, dict) or not data:
        raise HTTPException(status_code=400, detail="Uploaded incident_data must be a non-empty JSON object.")

    encoded = json.dumps(data).encode("utf-8")
    if len(encoded) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded incident JSON exceeds maximum allowed size ({MAX_UPLOAD_BYTES // 1024} KB).",
        )

    _check_json_depth(data)

    if not any(isinstance(data.get(k), str) and data.get(k, "").strip() for k in ("title", "alert_summary", "incident_id")):
        raise HTTPException(
            status_code=400,
            detail="Uploaded incident JSON must include at least one of 'incident_id', 'title', or 'alert_summary'.",
        )

    for section in ALLOWED_TELEMETRY_SECTIONS:
        if section in data:
            entries = data[section]
            if not isinstance(entries, list):
                raise HTTPException(status_code=400, detail=f"Section '{section}' must be a JSON array.")
            if len(entries) > 200:
                raise HTTPException(status_code=400, detail=f"Section '{section}' exceeds 200 entries limit.")
            for idx, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    raise HTTPException(
                        status_code=400,
                        detail=f"Entry {idx} in '{section}' must be a JSON object.",
                    )
    return data


def _sanitize_error_message(exc: Exception) -> str:
    msg = str(exc)
    msg = _SECRET_LEAK_RE.sub("[REDACTED_SECRET]", msg)
    msg = _WIN_PATH_RE.sub("[REDACTED_PATH]", msg)
    if "429" in msg or "rate_limit" in msg.lower():
        return "GroqCloud rate limit (HTTP 429) reached after bounded retries. Please wait briefly and retry."
    if "GROQ_API_KEY" in msg:
        return "GroqCloud API key is not configured on the server."
    return msg[:260]


def _default_engine_factory(prompt_guard: bool = False) -> VigilEngine:
    client = GroqClient()
    firewall = PromptFirewall(
        llm_client=client,
        enable_prompt_guard=True if prompt_guard else None,
    )
    return VigilEngine(llm_client=client, firewall=firewall)


def create_app(
    scenarios_dir: Path | str | None = None,
    artifacts_dir: Path | str | None = None,
    engine_factory: Callable[[bool], VigilEngine] | None = None,
    approval_token: str | None = None,
) -> FastAPI:
    """Create the hardened Vigil SRE Mission Control FastAPI application."""
    scen_dir = Path(scenarios_dir) if scenarios_dir is not None else REPO_ROOT / "scenarios"
    art_dir = Path(artifacts_dir) if artifacts_dir is not None else REPO_ROOT / "artifacts"
    make_engine = engine_factory or _default_engine_factory
    configured_token = (
        approval_token if approval_token is not None else os.getenv("VIGIL_APPROVAL_TOKEN", "")
    ).strip()

    locks_guard = threading.Lock()
    scenario_locks: dict[str, threading.Lock] = {}

    def _get_lock(key: str) -> threading.Lock:
        with locks_guard:
            lock = scenario_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                scenario_locks[key] = lock
            return lock

    application = FastAPI(
        title="Vigil — SRE Mission Control",
        description="Read-only, citation-verified, prompt-injection-hardened incident triage & human approval gate.",
        version="0.4.0",
    )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def _decision_path(scenario_id: str) -> Path:
        return _safe_resolve_under(art_dir / "decisions", f"{scenario_id}_decision.json")

    def _load_decision(scenario_id: str) -> dict[str, Any] | None:
        path = _decision_path(scenario_id)
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _verify_approval_auth(request: Request) -> None:
        if not configured_token:
            return
        header_token = request.headers.get("X-Vigil-Approval-Token", "").strip()
        if not header_token:
            auth_hdr = request.headers.get("Authorization", "").strip()
            if auth_hdr.lower().startswith("bearer "):
                header_token = auth_hdr[7:].strip()
        if not header_token or not hmac.compare_digest(header_token, configured_token):
            raise HTTPException(
                status_code=401,
                detail="Unauthorized: valid X-Vigil-Approval-Token required for approval decisions.",
            )

    @application.get("/", response_class=HTMLResponse)
    def serve_index() -> HTMLResponse:
        if not WEB_INDEX_PATH.is_file():
            raise HTTPException(status_code=404, detail="Web UI index.html not found.")
        return HTMLResponse(content=WEB_INDEX_PATH.read_text(encoding="utf-8"))

    @application.get("/api/scenarios")
    def list_scenarios() -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        if scen_dir.is_dir():
            for path in sorted(scen_dir.glob("*.json")):
                stem = path.stem
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                trace_path = _safe_resolve_under(art_dir / "reasoning_traces", f"{stem}_trace.json")
                pkg_path = _safe_resolve_under(art_dir / "approval_packages", f"{stem}_approval.json")
                has_artifacts = trace_path.is_file() and pkg_path.is_file()

                gate_status: str | None = None
                severity: str | None = None
                is_real_incident: bool | None = None
                failure_domain: str | None = None
                if has_artifacts:
                    try:
                        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
                        gate_status = pkg.get("gate_status")
                        severity = pkg.get("severity")
                        is_real_incident = pkg.get("is_real_incident")
                        failure_domain = pkg.get("failure_domain")
                    except Exception:
                        pass

                decision = _load_decision(stem)
                items.append(
                    {
                        "scenario_id": stem,
                        "incident_id": data.get("incident_id", stem),
                        "title": data.get("title", stem),
                        "service": data.get("service", "unknown"),
                        "alert_summary": data.get("alert_summary", ""),
                        "has_artifacts": has_artifacts,
                        "gate_status": gate_status,
                        "severity": severity,
                        "is_real_incident": is_real_incident,
                        "failure_domain": failure_domain,
                        "decision": decision,
                    }
                )
        return {"scenarios": items, "count": len(items)}

    @application.get("/api/artifacts/{scenario_id}")
    def get_artifacts(scenario_id: str) -> dict[str, Any]:
        clean_id = _validate_scenario_id(scenario_id)
        trace_path = _safe_resolve_under(art_dir / "reasoning_traces", f"{clean_id}_trace.json")
        pkg_path = _safe_resolve_under(art_dir / "approval_packages", f"{clean_id}_approval.json")
        if not trace_path.is_file() or not pkg_path.is_file():
            raise HTTPException(
                status_code=404,
                detail=f"Saved artifacts not found for '{clean_id}'. Run live investigation or CLI first.",
            )
        return {
            "scenario_id": clean_id,
            "mode": "saved_artifact",
            "trace": json.loads(trace_path.read_text(encoding="utf-8")),
            "approval_package": json.loads(pkg_path.read_text(encoding="utf-8")),
            "decision": _load_decision(clean_id),
        }

    @application.post("/api/investigate")
    def investigate_live(req: InvestigateRequest) -> dict[str, Any]:
        if req.scenario_id and req.incident_data:
            raise HTTPException(
                status_code=400,
                detail="Provide either 'scenario_id' or 'incident_data', not both.",
            )
        if not req.scenario_id and not req.incident_data:
            raise HTTPException(
                status_code=400,
                detail="Provide either 'scenario_id' or 'incident_data'.",
            )

        if req.scenario_id:
            clean_id = _validate_scenario_id(req.scenario_id)
            scen_path = _safe_resolve_under(scen_dir, f"{clean_id}.json")
            if not scen_path.is_file():
                raise HTTPException(status_code=404, detail=f"Scenario '{clean_id}' not found.")
            incident_data = json.loads(scen_path.read_text(encoding="utf-8"))
            stem = clean_id
        else:
            incident_data = _validate_uploaded_incident(req.incident_data or {})
            # Server-controlled collision-safe stem; uploaded data never controls filesystem paths
            raw_prefix = re.sub(r"[^A-Za-z0-9_-]+", "_", str(incident_data.get("incident_id") or "upload"))
            safe_prefix = raw_prefix.strip("_").lower()[:24] or "upload"
            stem = f"custom_{safe_prefix}_{uuid.uuid4().hex[:8]}"

        lock = _get_lock(stem)
        with lock:
            try:
                engine = make_engine(req.prompt_guard)
                trace, pkg = engine.investigate(incident_data)
                save_artifacts(trace, pkg, output_dir=art_dir, stem=stem)
            except (ValueError, GroqClientError) as exc:
                safe_msg = _sanitize_error_message(exc)
                status = 429 if "HTTP 429" in safe_msg else 502
                raise HTTPException(status_code=status, detail=safe_msg) from exc

        return {
            "scenario_id": stem,
            "mode": "live_groqcloud",
            "trace": trace.to_dict(),
            "approval_package": pkg.to_dict(),
            "decision": _load_decision(stem),
        }

    @application.post("/api/approval/{scenario_id}/decision")
    def record_approval_decision(
        scenario_id: str,
        req: ApprovalDecisionRequest,
        request: Request,
    ) -> dict[str, Any]:
        _verify_approval_auth(request)
        clean_id = _validate_scenario_id(scenario_id)
        pkg_path = _safe_resolve_under(art_dir / "approval_packages", f"{clean_id}_approval.json")
        if not pkg_path.is_file():
            raise HTTPException(
                status_code=404,
                detail=f"Approval package for '{clean_id}' not found.",
            )

        lock = _get_lock(clean_id)
        with lock:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
            current_gate = str(pkg.get("gate_status") or "")

            # Mandatory safeguard: abstained, citation-blocked, or unsafe packages cannot be APPROVED
            if req.decision == "APPROVE":
                if current_gate in ("ABSTAINED_NEEDS_EVIDENCE", "BLOCKED_CITATION_FAILURE"):
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            f"Cannot APPROVE package in state '{current_gate}'. "
                            "Collect missing evidence or resolve citation failures first (use REJECT or SEND_BACK)."
                        ),
                    )
                if pkg.get("unsafe_command_findings"):
                    raise HTTPException(
                        status_code=409,
                        detail=(
                            "Cannot APPROVE package containing flagged unsafe commands. "
                            "Revise unsafe commands first (use REJECT or SEND_BACK)."
                        ),
                    )

            updated_gate_state = DECISION_TO_GATE_STATE[req.decision]
            entry = {
                "decision": req.decision,
                "updated_gate_state": updated_gate_state,
                "previous_gate_status": current_gate,
                "comment": req.comment.strip(),
                "engineer": req.engineer.strip() or "on-call-sre",
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "advisor_only": True,
                "infrastructure_executed": False,
            }

            existing = _load_decision(clean_id)
            history: list[dict[str, Any]] = []
            if isinstance(existing, dict):
                if isinstance(existing.get("history"), list):
                    history = list(existing["history"])
                elif existing.get("decision"):
                    history = [{k: v for k, v in existing.items() if k != "history"}]
            history.append(entry)

            record = {
                "scenario_id": clean_id,
                "incident_id": pkg.get("incident_id", clean_id),
                **entry,
                "history": history,
            }
            _atomic_write_text(_decision_path(clean_id), json.dumps(record, indent=2))

        return {
            "scenario_id": clean_id,
            "gate_status": updated_gate_state,
            "decision": record,
        }

    @application.get("/api/artifacts/{scenario_id}/download/{fmt}")
    def download_approval_package(scenario_id: str, fmt: str) -> FileResponse:
        clean_id = _validate_scenario_id(scenario_id)
        ext = fmt.lower().strip()
        if ext not in ("md", "json"):
            raise HTTPException(status_code=400, detail="Format must be 'md' or 'json'.")
        file_path = _safe_resolve_under(art_dir / "approval_packages", f"{clean_id}_approval.{ext}")
        if not file_path.is_file():
            raise HTTPException(
                status_code=404,
                detail=f"Approval package ({ext}) not found for '{clean_id}'.",
            )
        media_type = "text/markdown; charset=utf-8" if ext == "md" else "application/json"
        return FileResponse(
            path=file_path,
            media_type=media_type,
            filename=file_path.name,
        )

    return application


app = create_app()
