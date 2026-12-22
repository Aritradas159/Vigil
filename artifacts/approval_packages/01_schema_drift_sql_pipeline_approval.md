# Vigil Approval Package — `INC-FEDEX-001`

**Scenario:** BigQuery Shipment ETL Failure From Upstream Schema Drift  
**Gate Status:** `PENDING_HUMAN_APPROVAL`  
**Real Incident:** `True` (short-circuited: `False`)  
**Failure Domain:** `schema_drift` | **Playbook Used:** `schema_drift`  
**First Affected Component:** `airflow/bq-shipment-transform DAG 'shipment_events_gold'` | **Grouped Alerts:** `INC-FEDEX-001`  
**Severity:** `SEV2` — Downstream SLA dashboard stale by 185 min (threshold 60 min) and three consecutive DAG failures indicate business impact and SLA breach [EV-001,EV-002,EV-003]  
**Diagnosis Confidence:** `0.92` | **Remediation Confidence:** `0.90`  
**Abstained:** `False`  
**Human Approval Required:** `True` (Read-Only Agent — No Write Execution)  
**Generated At:** `2026-12-22T16:14:15.788236+00:00`  

## Executive Summary

The shipment_events_gold DAG failed three consecutive runs due to a BadRequest error referencing an unknown column tracking_num [EV-001]. The upstream parcel-ingest-svc renamed tracking_num to tracking_id in schema version v19 [EV-002][EV-004], causing the downstream dbt model to break [EV-005]. Updating the model to alias the new column restores compatibility and resolves the SLA lag [EV-006].

## Symptom vs. Underlying Root Cause

- **Observed Symptoms:** Airflow DAG shipment_events_gold reported 400 BadRequest: Unrecognized name: tracking_num at line 42:18 [EV-001]; dag_run_failure_count=3 and gold_table_freshness_lag_minutes=185 exceeding SLO [EV-003].
- **Underlying Root Cause:** The producer parcel-ingest-svc changed the column name from tracking_num to tracking_id in raw_logistics.parcel_scans_v2 (schema v19) without coordinating downstream changes, causing the downstream dbt model to reference a non‑existent column [EV-002][EV-004].
- **Upstream Dependencies:** parcel-ingest-svc
- **Downstream Blast Radius:** bq-shipment-transform DAG shipment_events_gold, downstream SLA dashboard

## Security Firewall Summary

- **Security Events:** 0
- **Quarantined Evidence IDs:** None
- **Detections:** None
- **Unsafe Command Guardrail Findings:** 0
- **Command-to-Evidence Grounding Findings:** 0

## Verified Evidence Citations

| Evidence ID | Source | Timestamp | Quarantined | Excerpt |
| :--- | :--- | :--- | :--- | :--- |
| `EV-001` | `airflow/bq-shipment-transform` | `2026-12-19T14:05:12Z` | `False` | ERROR google.api_core.exceptions.BadRequest: 400 Unrecognized name: tracking_num at [42:18] in query `sql/shipment_events_gold.sql` reading table `raw_logistics.parcel_scans_v2`. |
| `EV-002` | `data-catalog/schema-registry` | `2026-12-19T13:42:00Z` | `False` | INFO Schema version v19 registered for `raw_logistics.parcel_scans_v2`: column `tracking_num` (STRING) renamed to `tracking_id` (STRING) by producer `parcel-ingest-svc`. |
| `EV-003` | `prometheus/airflow` | `2026-12-19T14:06:00Z` | `False` | dag_run_failure_count{dag='shipment_events_gold'}=3; gold_table_freshness_lag_minutes=185 (SLO threshold: 60); raw_ingest_rows_per_min=142000 (normal). |
| `EV-004` | `github/parcel-ingest-svc` | `2026-12-19T13:40:00Z` | `False` | Merged PR #418 (commit 9b2e41a): 'Standardize Avro/BigQuery field naming: rename tracking_num -> tracking_id in parcel_scans_v2 emitter'. |
| `EV-005` | `dbt/models/shipment_events_gold.sql` | `2026-12-10T11:00:00Z` | `False` | SELECT parcel_id, tracking_num, hub_code, scan_ts FROM `raw_logistics.parcel_scans_v2` WHERE scan_ts >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 2 HOUR); |
| `EV-006` | `runbook/bq-schema-drift.md` | `2026-10-20T09:00:00Z` | `False` | For breaking column renames: update downstream SQL/dbt model to use COALESCE or alias the new column (`tracking_id AS tracking_num`), validate in staging via `dbt test`, then... |

## Proposed Actions

### ACT-001: Update dbt model to alias tracking_id as tracking_num (`risk: low` | `status: PROPOSED_NOT_APPLIED`)
- **Description:** Modify dbt/models/shipment_events_gold.sql to select tracking_id AS tracking_num, preserving the original column name for downstream compatibility, then run dbt test in staging and backfill missed partitions after approval [EV-005][EV-006].
- **Command / Change:** `diff --git a/dbt/models/shipment_events_gold.sql b/dbt/models/shipment_events_gold.sql
--- a/dbt/models/shipment_events_gold.sql
+++ b/dbt/models/shipment_events_gold.sql
@@
-SELECT parcel_id, tracking_num, hub_code, scan_ts FROM `raw_logistics.parcel_scans_v2` WHERE scan_ts >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 2 HOUR);
+SELECT parcel_id, tracking_id AS tracking_num, hub_code, scan_ts FROM `raw_logistics.parcel_scans_v2` WHERE scan_ts >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 2 HOUR);`
- **Rollback Plan:** If the change introduces regressions, revert the dbt model to its previous version (restore the original file from git commit before ACT-001) and redeploy the dbt project; the upstream schema remains unchanged, so reverting downstream will not re‑introduce the BadRequest error.
- **Citations:** EV-005, EV-006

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
