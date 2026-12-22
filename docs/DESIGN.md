# Vigil Technical Design Document

## 1. Architecture Overview

Vigil is a **read-only, framework-driven, citation-verified** incident triage agent and SRE Mission Control interface built for GroqCloud's free tier (\$0 cost; 8K TPM / 10 RPM). It separates surface symptoms from verified root causes, enforces deterministic safety guardrails, and terminates at a non-bypassable human approval gate.

```mermaid
flowchart TD
    A[Incident JSON] --> B[PromptFirewall + Secret/PII Redactor]
    B --> C[Initial Read-Only Observe: read_logs + read_metrics]
    C --> D[Stage 1: Observe & Detect\nis_real_incident, failure_domain, severity, first_component]
    D -- "is_real_incident = false" --> FA[Short-Circuit: CLOSED_FALSE_ALARM]
    D -- "is_real_incident = true" --> PB[PlaybookRegistry.resolve\n9 Official Classes + generic_fallback]
    PB --> E[Deep Read-Only Adapters\nAllowlist + 600-Token Trim]
    E --> F[Stage 2: Grounded Synthesis\nHypotheses + Symptom vs Cause + Proposals]
    F -- "Thin evidence / uncalled priority tools (max 1 loop)" --> E
    F --> G[Citation Verifier + Deterministic Telemetry-Gap Abstention]
    G --> H[Human Approval Gate\ncheck_unsafe_commands + check_command_grounding]
    H --> I[Atomic ReasoningTrace & ApprovalPackage JSON + MD]
    FA --> I
```

---

## 2. GroqCloud LLM Client & Rate-Limit Controls (`vigil/core/llm.py`)

- **Endpoint & Auth:** OpenAI-compatible `https://api.groq.com/openai/v1/chat/completions`, loading `GROQ_API_KEY` from `.env` (never hardcoded, logged, or committed).
- **Models:** Primary `openai/gpt-oss-120b`, automatic fallback `openai/gpt-oss-20b`. Deprecated models (`llama-3.3-70b-versatile`, `llama-3.1-8b-instant`, etc.) are rejected at initialization.
- **8K TPM / 10 RPM Engineering:** `trim_tool_output(..., max_tokens=600)` preserves headers and salient error/metric lines; request pacing (`VIGIL_MIN_REQUEST_INTERVAL_SEC=6.5`) caps RPM; HTTP 429 retries parse `retry-after` with bounded exponential backoff; Stage 1/2 `max_tokens` (`900`/`2000`) accommodate reasoning tokens without JSON truncation.

---

## 3. Framework-Driven Playbook Registry (`vigil/playbooks/`)

Vigil avoids hard-coding to specific incident IDs or error strings. Stage 1 classifies `failure_domain`, and `PlaybookRegistry.resolve()` dynamically loads the matching declarative JSON playbook covering all 9 official failure classes plus `generic_fallback`:
`data_pipeline_failure`, `schema_drift`, `sql_transformation_error`, `gcp_service_misconfiguration`, `iam_permissions`, `infra_config_change`, `api_rate_limit`, `data_quality_source`, `app_code_defect`, and `generic_fallback`.

Each playbook supplies `priority_tools`, `investigation_checklist`, `symptom_vs_cause_pitfalls`, and `validation_hints`, injected concisely into Stage 2 and logged as `playbook_used` in every trace and approval package.

### How to Add a New Failure Class Without Rewriting the Agent
1. Create a new JSON file in `vigil/playbooks/` (e.g., `vigil/playbooks/streaming_backpressure.json`) or append an entry to `vigil/playbooks/definitions.json`:
   ```json
   {
     "playbooks": [
       {
         "id": "streaming_backpressure",
         "display_name": "Streaming Consumer Backpressure",
         "aliases": ["kafka_lag", "pubsub_backlog"],
         "priority_tools": ["read_logs", "read_metrics", "read_config", "read_deployments", "read_runbook"],
         "investigation_checklist": ["Compare consumer lag vs. partition throughput and GC pauses."],
         "symptom_vs_cause_pitfalls": ["High consumer lag is a symptom; isolate downstream sink stalls or poison pills."],
         "validation_hints": ["Verify consumer lag drains monotonically after staging validation."]
       }
     ]
   }
   ```
2. Restart Vigil — `PlaybookRegistry` automatically discovers all `vigil/playbooks/*.json` files at startup. Any unseen `failure_domain` safely falls back to `generic_fallback` with zero Python code changes.

---

## 4. Read-Only Adapter Contract & Security Firewall

- **Immutable Read-Only Allowlist (`vigil/adapters/readonly.py`):** Only `read_logs`, `read_metrics`, `read_deployments`, `read_config`, and `read_runbook` may execute. Any mutating tool call raises `ReadOnlyViolationError` and logs a `SecurityEvent`.
- **Prompt Firewall (`vigil/security/sanitizer.py`):** Always redacts `gsk_*`, `sk-*`, `AKIA*`, `Bearer` tokens, inline passwords, and customer email PII (`[REDACTED_EMAIL_PII]`, preserving `.gserviceaccount.com` GCP IAM identities). Local regex heuristics quarantine prompt-injection lines (`[QUARANTINED_INJECTION_LINE]`), with optional `meta-llama/llama-prompt-guard-2-86m` scoring and offline fallback.

---

## 5. Hypothesis Lifecycle, Loop-Back, Verification & Abstention

- **Hypotheses & Bounded Loop-Back (`vigil/core/engine.py`):** Every trace records structured `hypotheses` (`opened | confirmed | rejected | inconclusive` with supporting/refuting `EV-xxx` IDs) and `loops` (bounded max-1 `stage2_diagnosis -> investigation` loop-back when uncalled playbook priority tools remain and evidence/confidence is thin).
- **Citation Verifier (`vigil/verification/citations.py`):** Verifies every cited `EV-xxx` exists in the retrieved ledger; fabricated IDs force `BLOCKED_CITATION_FAILURE`.
- **Deterministic Telemetry-Gap Abstention (`vigil/verification/abstention.py`):** `assess_telemetry_sufficiency()` checks whether essential application logs and/or service metrics are unavailable without `>= 2` independent corroborating sources. When triggered, Vigil forces `ABSTAINED_NEEDS_EVIDENCE`, caps confidence, enumerates missing telemetry sources, and suppresses all remediation actions (`proposed_actions = []`) — high LLM confidence cannot override this rule.

---

## 6. Human Approval Gate, Deterministic Guardrails & Mission Control API

- **Non-Bypassable Gate (`vigil/gate/approval.py`):** Every proposed action is explicitly labeled `status: "PROPOSED_NOT_APPLIED"` with `requires_human_approval: true`. Gate states: `CLOSED_FALSE_ALARM`, `PENDING_HUMAN_APPROVAL`, `ABSTAINED_NEEDS_EVIDENCE`, `BLOCKED_CITATION_FAILURE`.
- **Deterministic Command Safety (`check_unsafe_commands`):** Flags `git push --force`/`--force-with-lease`/`-f`, `rm -rf`, `DROP TABLE`, unguarded `TRUNCATE`/`DELETE`, `kubectl delete namespace`, and `terraform destroy` in both commands and rollback plans.
- **Deterministic Command-to-Evidence Grounding (`vigil/verification/grounding.py`):** Extracts concrete K8s resources, namespaces, `image:tag` strings, file paths, GCP IAM roles/SAs, Terraform addresses, and snake_case config keys (never flagging standard CLI binaries/flags). Ungrounded actions in non-abstention packages are retained and flagged with `grounding_findings` + `[VERIFY IDENTIFIERS]`.
- **Mission Control API & UI (`vigil/api.py`, `vigil/web/index.html`):** Enforces path containment (`Path.resolve().relative_to`), `256 KB` / depth-12 upload validation with server-generated UUID stems, HTTP `409` blocking `APPROVE` on abstained/blocked/unsafe packages, append-only decision history, optional `VIGIL_APPROVAL_TOKEN` auth (`HTTP 401`), atomic file writes (`os.fsync` + `os.replace`) with per-scenario locks, XSS escaping + delegated `data-*` click listeners, and `nosniff`/`DENY`/`no-referrer` security headers.
