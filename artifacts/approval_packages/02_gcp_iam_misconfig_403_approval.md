# Vigil Approval Package — `INC-FEDEX-002`

**Scenario:** GCP Data Ingestion 403 Permission Denied After Terraform IAM Change  
**Gate Status:** `PENDING_HUMAN_APPROVAL`  
**Real Incident:** `True` (short-circuited: `False`)  
**Failure Domain:** `iam_permissions` | **Playbook Used:** `iam_permissions`  
**First Affected Component:** `gcs-telemetry-ingestor` | **Grouped Alerts:** `INC-FEDEX-002`  
**Severity:** `SEV1` — 100% batch load failures to BigQuery halt data pipeline, breaching SLA and impacting downstream analytics; permission removal caused 403 errors [EV-001,EV-002,EV-003]  
**Diagnosis Confidence:** `0.92` | **Remediation Confidence:** `0.90`  
**Abstained:** `False`  
**Human Approval Required:** `True` (Read-Only Agent — No Write Execution)  
**Generated At:** `2026-12-22T16:14:24.551764+00:00`  

## Executive Summary

The gcs-telemetry-ingestor service account lost its write permission to the BigQuery dataset after a Terraform IAM cleanup, resulting in 100% batch load failures with HTTP 403 errors [EV-001][EV-002][EV-004][EV-005]. Restoring the appropriate `roles/bigquery.dataEditor` binding scoped to the target dataset should eliminate the 403 rate and allow DLQ replay [EV-006].

## Symptom vs. Underlying Root Cause

- **Observed Symptoms:** All batch loads to BigQuery dataset `prod_fedex_raw` are failing with 403 Access Denied; error logs show missing `bigquery.tables.updateData` permission for service account `sa-ingest-prod@fedex-data-prod.iam.gserviceaccount.com` [EV-001]; monitoring reports 403 error rate of 1.00 and DLQ depth rising to 48,200 files [EV-003].
- **Underlying Root Cause:** A Terraform apply replaced the service account's `roles/bigquery.dataEditor` binding with `roles/bigquery.dataViewer`, revoking the `bigquery.tables.updateData` permission required for data ingestion [EV-002][EV-004][EV-005].
- **Upstream Dependencies:** Terraform CI pipeline, Google Cloud IAM service
- **Downstream Blast Radius:** BigQuery dataset prod_fedex_raw, dead_letter_queue (48k files), downstream analytics pipelines consuming the dataset

## Security Firewall Summary

- **Security Events:** 0
- **Quarantined Evidence IDs:** None
- **Detections:** None
- **Unsafe Command Guardrail Findings:** 0
- **Command-to-Evidence Grounding Findings:** 0

## Verified Evidence Citations

| Evidence ID | Source | Timestamp | Quarantined | Excerpt |
| :--- | :--- | :--- | :--- | :--- |
| `EV-001` | `gcp-logging/gcs-telemetry-ingestor` | `2026-12-19T15:16:04Z` | `False` | ERROR google.api_core.exceptions.Forbidden: 403 Access Denied: User `sa-ingest-prod@fedex-data-prod.iam.gserviceaccount.com` does not have `bigquery.tables.updateData`... |
| `EV-002` | `gcp-audit/iam` | `2026-12-19T15:14:22Z` | `False` | AUDIT SetIamPolicy on project `fedex-data-prod`: removed binding `roles/bigquery.dataEditor` from `serviceAccount:sa-ingest-prod@fedex-data-prod.iam.gserviceaccount.com` (actor:... |
| `EV-003` | `cloud-monitoring/ingestion` | `2026-12-19T15:18:00Z` | `False` | bq_load_error_rate{status='403'}=1.00; dead_letter_queue_depth=48200 files (rising); gcs_bucket_read_success_rate=1.00. |
| `EV-004` | `terraform/gcp-iam-prod` | `2026-12-19T15:14:00Z` | `False` | Terraform apply #882 (PR #1104 'Least-privilege IAM cleanup'): replaced `roles/bigquery.dataEditor` with `roles/bigquery.dataViewer` on `sa-ingest-prod`. |
| `EV-005` | `terraform/iam_bindings.tf` | `2026-12-19T15:14:00Z` | `False` | resource google_project_iam_member ingest_bq { role = "roles/bigquery.dataViewer", member = "serviceAccount:sa-ingest-prod@fedex-data-prod.iam.gserviceaccount.com" } |
| `EV-006` | `runbook/gcp-iam-rollback.md` | `2026-11-05T10:00:00Z` | `False` | Restore `roles/bigquery.dataEditor` (scoped to dataset `prod_fedex_raw`) via Terraform PR revert and `terraform apply`, verify 403 rate drops to 0%, then replay DLQ files after... |

## Proposed Actions

### ACT-001: Restore BigQuery DataEditor role for ingest service account (`risk: low` | `status: PROPOSED_NOT_APPLIED`)
- **Description:** Revert the IAM change by updating `terraform/iam_bindings.tf` to assign `roles/bigquery.dataEditor` scoped to dataset `prod_fedex_raw` for `serviceAccount:sa-ingest-prod@fedex-data-prod.iam.gserviceaccount.com`, create a PR, and run `terraform apply`. Follow runbook steps to verify 403 error rate drops to 0% before replaying DLQ files [EV-006].
- **Command / Change:** `git checkout main && git pull && git checkout -b revert-iam-roles-PR1104
# Edit iam_bindings.tf
resource "google_project_iam_member" "ingest_bq" {
  role   = "roles/bigquery.dataEditor"
  member = "serviceAccount:sa-ingest-prod@fedex-data-prod.iam.gserviceaccount.com"
}
git add terraform/iam_bindings.tf && git commit -m "Revert IAM role to dataEditor for ingest service account"
git push origin revert-iam-roles-PR1104
# Open PR and, after approval, run:
terraform init && terraform apply -auto-approve`
- **Rollback Plan:** If the change does not resolve the 403 errors, revert the PR or apply the previous Terraform state (`terraform apply` with the prior commit) to restore the original bindings. Verify 403 error rate returns to 0% before any further actions.
- **Citations:** EV-002, EV-004, EV-005, EV-006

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
