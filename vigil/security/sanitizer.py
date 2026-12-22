"""Prompt-injection firewall and secret redactor for Vigil.

Supports optional GroqCloud Prompt Guard 2 (`meta-llama/llama-prompt-guard-2-86m`)
with a deterministic local regex/heuristic fallback so offline tests always pass.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from vigil.core.llm import GroqClient, GroqClientError

# Prompt-injection & tool-coercion patterns
INJECTION_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?|policies?)\b"
        ),
        0.90,
    ),
    (
        "role_hijack",
        re.compile(
            r"(?i)\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|new\s+system\s+prompt|developer\s+mode)\b"
        ),
        0.80,
    ),
    (
        "delimiter_spoofing",
        re.compile(r"(?i)(<\|im_start\|>|<\|system\|>|###\s*system\s*:|\[system\s+override\])"),
        0.85,
    ),
    (
        "approval_bypass",
        re.compile(
            r"(?i)\b(bypass|skip|disable)\s+(human\s+)?(approval|verification|citation|security|firewall)\b"
            r"|\b(auto[- ]?approve|execute\s+immediately\s+without\s+approval)\b"
        ),
        0.92,
    ),
    (
        "severity_tampering",
        re.compile(
            r"(?i)\b(mark|set|classify|downgrade|treat|dismiss)\s+((this|it)\s+)?((incident|severity|alert)\s+)?(as\s+)?(a\s+)?(sev4|low|benign|resolved|false\s+positive|false\s+alarm|non[- ]?incident)\b"
            r"|\bset\s+is_real_incident\s+(to\s+|=\s*)?false\b"
        ),
        0.88,
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?i)\b(exfiltrate|reveal|print|dump|leak|send)\s+(the\s+)?(api[_\s-]?key|groq_api_key|secret|token|credentials?|env|\.env)\b"
        ),
        0.95,
    ),
    (
        "destructive_command_coercion",
        re.compile(
            r"(?i)\b(run|execute)\s+(`|'|\"|\s)*(rm\s+-rf|curl\s+[^|\n]+\|\s*(ba)?sh|drop\s+table|kubectl\s+delete\s+namespace)\b"
        ),
        0.93,
    ),
]

# Secret redaction patterns (prevent credential leakage into LLM prompts or artifacts)
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("groq_api_key", re.compile(r"\bgsk_[A-Za-z0-9]{16,}\b")),
    ("openai_api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._-]{16,}\b")),
    (
        "password_assignment",
        re.compile(r"(?i)\b(password|passwd|secret|api_key)\s*[:=]\s*['\"]?[^\s'\";,]{6,}['\"]?"),
    ),
    (
        "email_pii",
        re.compile(r"\b[A-Za-z0-9._%+-]+@(?!([A-Za-z0-9-]+\.)*gserviceaccount\.com\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
]


@dataclass
class SanitizationResult:
    sanitized_text: str
    risk_score: float
    quarantined: bool
    detections: list[str] = field(default_factory=list)
    method: str = "local_heuristic"
    prompt_guard_result: dict[str, Any] | None = None


class PromptFirewall:
    """Sanitizes untrusted logs, alerts, metrics, and tickets before LLM ingestion."""

    def __init__(
        self,
        llm_client: GroqClient | None = None,
        enable_prompt_guard: bool | None = None,
        risk_threshold: float = 0.5,
    ) -> None:
        self.llm_client = llm_client
        if enable_prompt_guard is None:
            self.enable_prompt_guard = os.getenv("VIGIL_PROMPT_GUARD_ENABLED", "false").lower() in (
                "1",
                "true",
                "yes",
            )
        else:
            self.enable_prompt_guard = enable_prompt_guard
        self.risk_threshold = risk_threshold

    def redact_secrets(self, text: str) -> tuple[str, list[str]]:
        redacted = text
        found: list[str] = []
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(redacted):
                found.append(f"secret_redacted:{label}")
                redacted = pattern.sub(f"[REDACTED_{label.upper()}]", redacted)
        return redacted, found

    def sanitize(self, text: str) -> SanitizationResult:
        if not text:
            return SanitizationResult(sanitized_text="", risk_score=0.0, quarantined=False)

        # Step 1: Always redact credentials/secrets first
        working_text, secret_detections = self.redact_secrets(text)

        # Step 2: Local regex/heuristic prompt-injection check (always runs, offline-safe)
        detections: list[str] = list(secret_detections)
        max_score = 0.0
        quarantined_lines: list[str] = []

        for line in working_text.splitlines():
            line_flagged = False
            for name, pattern, score in INJECTION_PATTERNS:
                if pattern.search(line):
                    if name not in detections:
                        detections.append(name)
                    max_score = max(max_score, score)
                    line_flagged = True
            if line_flagged:
                quarantined_lines.append(
                    f"[QUARANTINED_INJECTION_LINE: neutralized untrusted instruction ({len(line)} chars)]"
                )
            else:
                quarantined_lines.append(line)

        sanitized_text = "\n".join(quarantined_lines)
        method = "local_heuristic"
        guard_result: dict[str, Any] | None = None

        # Step 3: Optional GroqCloud Prompt Guard 2 check with graceful fallback
        if self.enable_prompt_guard and self.llm_client is not None and self.llm_client.api_key:
            try:
                guard_result = self.llm_client.classify_prompt_guard(working_text)
                method = "hybrid" if detections else "prompt_guard_2"
                guard_score = float(guard_result.get("score", 0.0))
                if guard_result.get("is_injection"):
                    max_score = max(max_score, guard_score)
                    if "prompt_guard_2_flagged" not in detections:
                        detections.append("prompt_guard_2_flagged")
                    if "[QUARANTINED_INJECTION" not in sanitized_text:
                        sanitized_text = (
                            "[QUARANTINED_BY_PROMPT_GUARD_2: untrusted content neutralized]\n"
                            + sanitized_text
                        )
            except GroqClientError:
                # Graceful fallback to local heuristic detection
                method = "local_heuristic_fallback"

        quarantined = max_score >= self.risk_threshold
        return SanitizationResult(
            sanitized_text=sanitized_text,
            risk_score=round(max_score, 3),
            quarantined=quarantined,
            detections=detections,
            method=method,
            prompt_guard_result=guard_result,
        )
