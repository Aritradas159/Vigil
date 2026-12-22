"""GroqCloud OpenAI-compatible LLM client for Vigil (free-tier aware, zero external deps)."""

from __future__ import annotations

import email.utils
import json
import os
import random
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

GROQ_DEFAULT_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_PRIMARY_MODEL = "openai/gpt-oss-120b"
DEFAULT_FALLBACK_MODEL = "openai/gpt-oss-20b"
DEFAULT_PROMPT_GUARD_MODEL = "meta-llama/llama-prompt-guard-2-86m"

# Explicitly blocked deprecated Groq models
DEPRECATED_MODELS = frozenset(
    {
        "llama-3.3-70b-versatile",
        "llama-3.1-8b-instant",
        "llama3-70b-8192",
        "llama3-8b-8192",
        "mixtral-8x7b-32768",
        "gemma2-9b-it",
    }
)


def load_dotenv(dotenv_path: Path | str | None = None) -> None:
    """Minimal stdlib .env loader (does not overwrite existing environment variables)."""
    path = Path(dotenv_path) if dotenv_path else Path.cwd() / ".env"
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def estimate_tokens(text: str) -> int:
    """Conservative token estimate (~4 characters per token for English/logs)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def trim_tool_output(text: str, max_tokens: int = 600) -> str:
    """Trim tool output to concise, relevant snippets within max_tokens (~600 tokens)."""
    if estimate_tokens(text) <= max_tokens:
        return text

    max_chars = max(200, max_tokens * 4)
    lines = text.splitlines()
    if len(lines) <= 4:
        return text[: max_chars - 32].rstrip() + "\n...[TRIMMED FOR 8K TPM BUDGET]"

    # Prioritize lines containing salient incident signals (errors, status codes, anomalies)
    salient_keywords = (
        "error",
        "err",
        "fail",
        "fatal",
        "timeout",
        "500",
        "502",
        "503",
        "504",
        "429",
        "oom",
        "killed",
        "panic",
        "exception",
        "denied",
        "rollback",
        "deploy",
        "commit",
        "spike",
        "latency",
        "quarantined",
        "ev-",
    )

    kept: list[str] = []
    used_chars = 0
    budget = max_chars - 48

    # Always keep the first 2 header lines for context
    for line in lines[:2]:
        if used_chars + len(line) + 1 <= budget:
            kept.append(line)
            used_chars += len(line) + 1

    # Then keep salient lines in original order
    for line in lines[2:]:
        low = line.lower()
        if any(kw in low for kw in salient_keywords):
            if used_chars + len(line) + 1 <= budget:
                kept.append(line)
                used_chars += len(line) + 1

    # Fill any remaining budget with leading un-added lines
    kept_set = set(kept)
    for line in lines[2:]:
        if line in kept_set:
            continue
        if used_chars + len(line) + 1 <= budget:
            kept.append(line)
            used_chars += len(line) + 1
        else:
            break

    kept.append("...[TRIMMED TO <=600 TOKENS FOR GROQ 8K TPM BUDGET]")
    return "\n".join(kept)


def parse_retry_after(header_value: str | None) -> float | None:
    """Parse HTTP Retry-After header (seconds or HTTP-date) into delay seconds."""
    if not header_value:
        return None
    raw = header_value.strip()
    try:
        seconds = float(raw)
        return max(0.0, seconds)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        delay = dt.timestamp() - time.time()
        return max(0.0, delay)
    except Exception:
        return None


@dataclass
class LLMResponse:
    content: str
    model_used: str
    fallback_used: bool
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    raw_response: dict[str, Any]


class GroqClientError(RuntimeError):
    """Raised when GroqCloud API calls fail after retries and fallback."""


class GroqClient:
    """OpenAI-compatible GroqCloud client tuned for free-tier 8K TPM / 10 RPM limits."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        primary_model: str | None = None,
        fallback_model: str | None = None,
        temperature: float | None = None,
        seed: int | None = None,
        max_retries: int = 4,
        base_backoff_sec: float = 2.0,
        min_request_interval_sec: float | None = None,
        timeout_sec: float = 60.0,
        dotenv_path: Path | str | None = None,
    ) -> None:
        load_dotenv(dotenv_path)

        self.api_key = (api_key if api_key is not None else os.getenv("GROQ_API_KEY", "")).strip()
        self.base_url = (base_url or os.getenv("GROQ_BASE_URL", GROQ_DEFAULT_BASE_URL)).rstrip("/")
        self.primary_model = primary_model or os.getenv("VIGIL_MODEL", DEFAULT_PRIMARY_MODEL)
        self.fallback_model = fallback_model or os.getenv("VIGIL_FALLBACK_MODEL", DEFAULT_FALLBACK_MODEL)
        self.temperature = (
            temperature if temperature is not None else float(os.getenv("VIGIL_TEMPERATURE", "0.1"))
        )
        self.seed = seed if seed is not None else int(os.getenv("VIGIL_SEED", "42"))
        self.max_retries = max_retries
        self.base_backoff_sec = base_backoff_sec
        self.min_request_interval_sec = (
            min_request_interval_sec
            if min_request_interval_sec is not None
            else float(os.getenv("VIGIL_MIN_REQUEST_INTERVAL_SEC", "6.5"))
        )
        self.timeout_sec = timeout_sec
        self._last_request_ts: float = 0.0

        self._validate_model_name(self.primary_model)
        self._validate_model_name(self.fallback_model)

    @staticmethod
    def _validate_model_name(model: str) -> None:
        if model in DEPRECATED_MODELS:
            raise ValueError(
                f"Model '{model}' is deprecated and forbidden. "
                f"Use '{DEFAULT_PRIMARY_MODEL}' or '{DEFAULT_FALLBACK_MODEL}'."
            )

    def _pace_request(self) -> None:
        """Space out requests to stay under GroqCloud's 10 RPM free-tier limit."""
        if self.min_request_interval_sec <= 0 or self._last_request_ts <= 0:
            return
        elapsed = time.monotonic() - self._last_request_ts
        remaining = self.min_request_interval_sec - elapsed
        if remaining > 0:
            time.sleep(remaining)

    def _post_chat_completions(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.api_key or self.api_key.startswith("gsk_replace_"):
            raise GroqClientError(
                "GROQ_API_KEY is not configured. Copy .env.example to .env and set a valid GroqCloud key."
            )

        url = f"{self.base_url}/chat/completions"
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "User-Agent": "Vigil-Incident-Agent/0.1.0",
        }

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            self._pace_request()
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            self._last_request_ts = time.monotonic()
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    raw_text = resp.read().decode("utf-8")
                    return json.loads(raw_text)
            except urllib.error.HTTPError as exc:
                last_err = exc
                status = exc.code
                retry_after = parse_retry_after(
                    exc.headers.get("retry-after") if exc.headers else None
                )
                err_body = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")[:300]
                except Exception:
                    pass

                if status in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    backoff = (
                        retry_after
                        if retry_after is not None
                        else (self.base_backoff_sec * (2**attempt)) + random.uniform(0.1, 0.5)
                    )
                    time.sleep(min(backoff, 60.0))
                    continue

                raise GroqClientError(
                    f"GroqCloud HTTP {status} for model '{payload.get('model')}': {err_body}"
                ) from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    backoff = (self.base_backoff_sec * (2**attempt)) + random.uniform(0.1, 0.5)
                    time.sleep(min(backoff, 30.0))
                    continue
                raise GroqClientError(f"GroqCloud network error: {exc}") from exc

        raise GroqClientError(f"GroqCloud request failed after retries: {last_err}")

    def chat_completion(
        self,
        messages: list[dict[str, str]],
        max_tokens: int = 1200,
        json_mode: bool = True,
        model: str | None = None,
        allow_fallback: bool = True,
    ) -> LLMResponse:
        """Call GroqCloud chat completions with automatic 429 retry and model fallback."""
        requested_model = model or self.primary_model
        self._validate_model_name(requested_model)

        models_to_try = [requested_model]
        if allow_fallback and self.fallback_model and self.fallback_model != requested_model:
            models_to_try.append(self.fallback_model)

        last_error: Exception | None = None
        for idx, active_model in enumerate(models_to_try):
            payload: dict[str, Any] = {
                "model": active_model,
                "messages": messages,
                "temperature": self.temperature,
                "seed": self.seed,
                "max_tokens": max_tokens,
            }
            if json_mode:
                payload["response_format"] = {"type": "json_object"}

            try:
                data = self._post_chat_completions(payload)
                choice = data["choices"][0]["message"]
                content = choice.get("content") or ""
                usage = data.get("usage") or {}
                return LLMResponse(
                    content=content,
                    model_used=data.get("model", active_model),
                    fallback_used=idx > 0,
                    prompt_tokens=int(usage.get("prompt_tokens", 0)),
                    completion_tokens=int(usage.get("completion_tokens", 0)),
                    total_tokens=int(usage.get("total_tokens", 0)),
                    raw_response=data,
                )
            except GroqClientError as exc:
                last_error = exc
                # Retry without json_object if a model rejects response_format or hits json_validate_failed
                err_lower = str(exc).lower()
                if json_mode and ("response_format" in err_lower or "json_validate_failed" in err_lower):
                    payload.pop("response_format", None)
                    payload["max_tokens"] = max(int(payload.get("max_tokens", 1200)), 1200)
                    try:
                        data = self._post_chat_completions(payload)
                        choice = data["choices"][0]["message"]
                        content = choice.get("content") or ""
                        usage = data.get("usage") or {}
                        return LLMResponse(
                            content=content,
                            model_used=data.get("model", active_model),
                            fallback_used=idx > 0,
                            prompt_tokens=int(usage.get("prompt_tokens", 0)),
                            completion_tokens=int(usage.get("completion_tokens", 0)),
                            total_tokens=int(usage.get("total_tokens", 0)),
                            raw_response=data,
                        )
                    except GroqClientError as inner_exc:
                        last_error = inner_exc
                continue

        raise GroqClientError(f"All GroqCloud models failed: {last_error}")

    def classify_prompt_guard(self, text: str, model: str | None = None) -> dict[str, Any]:
        """Optional GroqCloud Prompt Guard 2 check (meta-llama/llama-prompt-guard-2-86m)."""
        guard_model = model or os.getenv("VIGIL_PROMPT_GUARD_MODEL", DEFAULT_PROMPT_GUARD_MODEL)
        snippet = text[:1800]
        payload = {
            "model": guard_model,
            "messages": [{"role": "user", "content": snippet}],
            "temperature": 0.0,
            "max_tokens": 32,
        }
        data = self._post_chat_completions(payload)
        raw_label = (data["choices"][0]["message"].get("content") or "").strip()
        upper = raw_label.upper()
        is_injection = any(tok in upper for tok in ("INJECTION", "JAILBREAK", "MALICIOUS", "UNSAFE", "LABEL_1"))
        score = 0.92 if is_injection else 0.05
        # Handle numeric score output if model returns float probability
        try:
            parsed_float = float(raw_label)
            if 0.0 <= parsed_float <= 1.0:
                score = parsed_float
                is_injection = parsed_float >= 0.5
        except ValueError:
            pass
        return {
            "model": guard_model,
            "raw_output": raw_label,
            "is_injection": is_injection,
            "score": score,
        }
