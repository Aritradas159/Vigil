# Vigil Usage & Transparency Declaration

## 1. Inference Provider & Model Configuration

| Parameter | Value |
| :--- | :--- |
| **Provider** | GroqCloud (Free Tier, \$0 cost) |
| **API Endpoint** | `https://api.groq.com/openai/v1` (OpenAI-compatible) |
| **Primary Model ID** | `openai/gpt-oss-120b` |
| **Fallback Model ID** | `openai/gpt-oss-20b` |
| **Optional Security Classifier** | `meta-llama/llama-prompt-guard-2-86m` (with local regex/heuristic fallback) |
| **Deprecated Models Blocked** | `llama-3.3-70b-versatile`, `llama-3.1-8b-instant`, `llama3-70b-8192`, `llama3-8b-8192`, `mixtral-8x7b-32768`, `gemma2-9b-it` |
| **Temperature** | `0.1` |
| **Seed** | `42` |
| **Max Tokens (Stage 1 / Stage 2)** | `900` / `2000` (accommodates reasoning tokens on `openai/gpt-oss-120b` within 8K TPM) |
| **Max Tool Output Budget** | `~600` tokens per tool call (for 8K TPM / 10 RPM free-tier compliance) |

---

## 2. System Prompt SHA-256 Hashes

All system prompts are defined in `vigil/core/prompts.py` and hashed deterministically at runtime into every `ReasoningTrace`:

| Prompt | SHA-256 Digest |
| :--- | :--- |
| `STAGE1_DETECT_SYSTEM_PROMPT` | `6ee07143fef8ef2c315b8111ce5b4fcbdcd8ecad04ce43f584ea6c16de42b86f` |
| `SYNTHESIS_SYSTEM_PROMPT` | `145e49d0a6657342ac9c08f5d328f760b65cead424e84088b531cf7c3794b2df` |

---

## 2b. Live 6-Scenario Benchmark Resource Usage (GroqCloud Free Tier)

| Metric | Measured Value (6 Scenarios) |
| :--- | :--- |
| **Total Read-Only Tool Calls** | `27` (`5` each on Scenarios 01, 02, 03, 05, 06; `2` on short-circuited Scenario 04) |
| **Total Tokens Consumed** | `24,518` (`openai/gpt-oss-120b`, `fallback_used=false`, \$0.00 cost) |
| **Artifact Security & PII Audit** | `24 / 24` files scanned, `0` leaks |

---

## 3. Open-Source Libraries & Licenses

Vigil's runtime core is intentionally dependency-free (Python standard library only) for maximum portability and auditability.

| Component | Version / Scope | License | Purpose |
| :--- | :--- | :--- | :--- |
| **Python Standard Library** (`urllib`, `json`, `re`, `hashlib`, `dataclasses`, `argparse`, `unittest`) | Python >= 3.10 | PSF License 2.0 | CLI core, HTTP client, `.env` loader, regex firewall, and test suite |
| **FastAPI** _(optional Web UI)_ | >= 0.115.0 | MIT License | SRE Mission Control REST API (`vigil/api.py`) |
| **Uvicorn** _(optional Web UI)_ | >= 0.32.0 | BSD-3-Clause | ASGI server for launching the Mission Control Web UI |
| **HTTPX** _(optional dev/test)_ | >= 0.27.0 | BSD-3-Clause | Offline FastAPI `TestClient` API tests |
| **Tailwind CSS (CDN)** _(Web UI)_ | CDN | MIT License | Zero-build dark-mode styling in `vigil/web/index.html` |
| **pytest** _(optional dev dependency)_ | >= 8.0.0 | MIT License | Optional test runner (standard `unittest` also runs all tests) |
| **Vigil** (this repository) | 0.1.0 | MIT License | Incident triage agent, adapters, firewall, verifier, and approval gate |

---

## 4. AI Development Tool Disclosure

- **Coding Assistant Used:** Google Antigravity (AI coding assistant) was used during development to scaffold the repository structure, implement Python modules, write offline unit tests, author incident scenarios, and draft documentation.
- **Human Verification & Live Execution:** All architecture decisions, GroqCloud free-tier configurations, security guardrails, and live scenario runs are verified by the author. Every reasoning trace in `artifacts/reasoning_traces/` and approval package in `artifacts/approval_packages/` is generated directly by executing `python -m vigil.cli` against the GroqCloud API.
- **Secret Hygiene & Local Security:** No real API keys (`gsk_*`) or private credentials are stored in source control, tests, or generated artifacts. The Mission Control API sanitizes error responses, enforces artifact path containment, validates uploaded JSON (256 KB / depth 12), uses atomic artifact writes, and supports optional `VIGIL_APPROVAL_TOKEN` authentication for approval endpoints.
