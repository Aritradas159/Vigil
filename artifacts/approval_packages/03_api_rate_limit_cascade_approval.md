# Vigil Approval Package — `INC-FEDEX-003`

**Scenario:** External Customs API Rate-Limit Retry Storm Cascading Across Services  
**Gate Status:** `PENDING_HUMAN_APPROVAL`  
**Real Incident:** `True` (short-circuited: `False`)  
**Failure Domain:** `api_rate_limit` | **Playbook Used:** `api_rate_limit`  
**First Affected Component:** `customs-enrichment-svc` | **Grouped Alerts:** `INC-FEDEX-003`  
**Severity:** `SEV2` — High latency (p99 14.2s) and 38% 504 errors downstream indicate SLA breach and cascading impact on dispatch-router [EV-001,EV-002,EV-003]  
**Diagnosis Confidence:** `0.88` | **Remediation Confidence:** `0.85`  
**Abstained:** `False`  
**Human Approval Required:** `True` (Read-Only Agent — No Write Execution)  
**Generated At:** `2026-12-22T16:14:37.963255+00:00`  

## Executive Summary

The customs-enrichment-svc deployment v3.8.0 introduced a zero‑backoff, high‑retry HTTP client configuration that ignored Retry‑After headers, causing an immediate retry storm on 429 responses and exceeding the partner quota (500 rps) [EV-004][EV-005][EV-003]. This storm saturated the service thread pool, produced 504 timeouts in dispatch‑router, and drove p99 latency to 14.2 s [EV-001][EV-002][EV-003].

## Symptom vs. Underlying Root Cause

- **Observed Symptoms:** High p99 latency (14.2 s) in customs‑enrichment‑svc, outbound RPS 4800 > 500 quota, 429 ratio 0.89, downstream 504 ratio 0.38, thread‑pool exhaustion (200/200 threads) in dispatch‑router [EV-001][EV-002][EV-003]
- **Underlying Root Cause:** Misconfigured HTTP client in v3.8.0 (max_retries=10, retry_backoff_ms=0, respect_retry_after=false, circuit_breaker_enabled=false) caused immediate retries on 429 responses, breaching partner rate limits and cascading timeouts downstream [EV-004][EV-005][EV-001][EV-003]
- **Upstream Dependencies:** external customs partner API
- **Downstream Blast Radius:** dispatch-router service, downstream callers of dispatch-router

## Security Firewall Summary

- **Security Events:** 0
- **Quarantined Evidence IDs:** None
- **Detections:** None
- **Unsafe Command Guardrail Findings:** 0
- **Command-to-Evidence Grounding Findings:** 0

## Verified Evidence Citations

| Evidence ID | Source | Timestamp | Quarantined | Excerpt |
| :--- | :--- | :--- | :--- | :--- |
| `EV-001` | `app/customs-enrichment-svc` | `2026-12-19T16:22:10Z` | `False` | WARN External API `https://api.customs-partner.example/v2/classify` returned HTTP 429 Too Many Requests (Retry-After: 30s). Retrying immediately (attempt 5/10, backoff=0ms). |
| `EV-002` | `app/dispatch-router` | `2026-12-19T16:22:18Z` | `False` | ERROR Upstream timeout calling customs-enrichment-svc after 10000ms; worker thread pool exhausted (200/200 threads blocked waiting on enrichment). |
| `EV-003` | `prometheus/customs-enrichment-svc` | `2026-12-19T16:23:00Z` | `False` | outbound_customs_api_rps=4800 (partner quota: 500 rps); outbound_429_ratio=0.89; downstream_dispatch_504_ratio=0.38; p99_latency_ms=14200. |
| `EV-004` | `argocd/customs-enrichment-svc` | `2026-12-19T16:10:00Z` | `False` | Deploy v3.8.0 (commit c71d0e3): increased max_retries from 2 to 10 and accidentally set retry_backoff_ms=0 while migrating HTTP client. |
| `EV-005` | `config/customs-enrichment.yaml` | `2026-12-19T16:10:00Z` | `False` | http_client: { max_retries: 10, retry_backoff_ms: 0, respect_retry_after: false, circuit_breaker_enabled: false } |
| `EV-006` | `runbook/external-api-rate-limit.md` | `2026-10-12T08:00:00Z` | `False` | Mitigation: rollback v3.8.0 or enable exponential backoff + circuit breaker (`respect_retry_after: true`, `max_retries: 2`) to shed retry storm and restore partner RPS below 500. |

## Proposed Actions

### ACT-001: Rollback to previous stable version (`risk: medium` | `status: PROPOSED_NOT_APPLIED`)
- **Description:** Revert customs‑enrichment‑svc to the pre‑v3.8.0 release (e.g., v3.7.x) which has safe retry settings, eliminating the zero‑backoff storm and restoring outbound RPS below the partner quota as recommended in the rate‑limit runbook [EV-006]
- **Command / Change:** `argocd app set customs-enrichment-svc --revision <previous‑commit‑hash>`
- **Rollback Plan:** If the rollback introduces regressions, redeploy v3.8.0 with corrected config (see ACT-002). Verify post‑rollback metrics: outbound RPS <500, 429 ratio <0.1, downstream 504 ratio <0.05, p99 latency <2 s [EV-003]
- **Citations:** EV-006

### ACT-002: Apply safe HTTP client configuration (`risk: low` | `status: PROPOSED_NOT_APPLIED`)
- **Description:** Update config/customs-enrichment.yaml to enable exponential backoff, respect Retry‑After, limit retries to 2, and enable circuit breaker as per runbook guidance, then redeploy v3.8.0. This mitigates the retry storm without full rollback [EV-006]
- **Command / Change:** `sed -i 's/max_retries: 10/max_retries: 2/' config/customs-enrichment.yaml && sed -i 's/retry_backoff_ms: 0/retry_backoff_ms: 1000/' config/customs-enrichment.yaml && sed -i 's/respect_retry_after: false/respect_retry_after: true/' config/customs-enrichment.yaml && sed -i 's/circuit_breaker_enabled: false/circuit_breaker_enabled: true/' config/customs-enrichment.yaml`
- **Rollback Plan:** If issues arise, revert the config file to its prior state using version control and redeploy. Monitor the same metrics as in ACT-001 to confirm recovery [EV-003]
- **Citations:** EV-006

## Verification & Sign-Off Checklist

- [ ] Confirmed every cited evidence ID matches live observability dashboards.
- [ ] Verified blast radius and rollback plan for each proposed action.
- [ ] Confirmed no quarantined prompt-injection payloads influenced the diagnosis.
- [ ] Explicit on-call engineer sign-off recorded before executing any write action.

## Model & Provenance Metadata

- **Provider:** `GroqCloud (free tier, OpenAI-compatible)`
- **Model Requested:** `openai/gpt-oss-120b`
- **Model Used:** `openai/gpt-oss-120b` (fallback: `False`)
- **Temperature / Seed:** `0.1` / `42`
