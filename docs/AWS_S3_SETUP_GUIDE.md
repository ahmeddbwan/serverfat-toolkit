# AWS S3 Evidence Upload Setup & Operations Guide

ServerFAT delivers finalized evidence to a **private AWS S3 bucket** automatically using **one-time workstation enrollment** (`Ed25519` device keys + API Gateway + Lambda + DynamoDB + short-lived object-specific presigned S3 PUT URLs). No long-lived AWS IAM access keys are stored on inspection workstations, and no per-run manual authorization files are required.

For OpenTofu deployment instructions, IAM admin CLI details, and cost considerations, see [AWS_AUTOMATIC_S3_DELIVERY.md](AWS_AUTOMATIC_S3_DELIVERY.md).

---

## 1. Security Model & Bucket Architecture

- **Workstation Enrollment Identity (`installation_id`) vs Inspected Server Identity (`service_tag`):** Workstations enroll once using a single-use token minted by an administrator. Each workstation generates its own `0600` Ed25519 private key (`state_dir()/workstation/private_key.pem`) separate from inspected server Service Tags.
- **Zero Workstation AWS Credentials:** ServerFAT never bundles IAM credentials and never executes uploads while stress tests or benchmarks are running.
- **Local-First Durability:** `results.json`, `inventory.json`, `summary.csv`, `report.html`, `SHA256SUMS`, and `ServerFAT_<TAG>_<RUN_ID>.zip` remain intact locally regardless of network or AWS availability. Failed/offline runs are stored in `<state_dir>/upload_queue/queue.json` for automatic retry.
- **Immutable Objects & Server Verification:** Uploads use `If-None-Match: *`, SHA-256 checksum headers (single-part and composite multipart), DynamoDB immutable run locks, and server-side `HeadObject(ChecksumMode="ENABLED")` receipts.

---

## 2. Quick Operator Workflow

1. **Enroll the ServerFAT workstation once** (using an administrator single-use token):
   ```bash
   SERVERFAT_ENROLLMENT_TOKEN="sf_enr_..." \
     sudo -E ./serverfat.sh workstation enroll \
       --api-url "https://<api-id>.execute-api.eu-central-1.amazonaws.com" \
       --label "bench-01" \
       --project "dell-r760-batch1"
   ```
2. **Configure automatic post-inspection delivery:**
   ```bash
   sudo ./serverfat.sh upload --configure \
     --destination local_and_s3 \
     --project-id dell-r760-batch1 \
     --auto-upload on
   ```
3. **Verify enrollment & API connectivity before testing:**
   ```bash
   sudo ./serverfat.sh workstation status
   sudo ./serverfat.sh upload --validate-config --check-connectivity
   ```
4. **Run inspection normally (or sync offline queued runs later):**
   ```bash
   sudo ./serverfat.sh run --profile dell-r760
   sudo ./serverfat.sh upload --sync
   sudo ./serverfat.sh upload --status
   sudo ./serverfat.sh upload --receipt --run-dir results/<TAG>/<RUN_ID>
   ```

---

## 3. Deterministic S3 Object Layout

All uploads target exact validated keys:

```text
projects/{project_id}/servers/{service_tag}/runs/{run_id}/
  evidence.zip
  results.json
  inventory.json
  summary.csv
  report.html
  SHA256SUMS
  upload-manifest.json
```

Locate and verify uploaded evidence from an IAM admin host:
```bash
aws s3 ls s3://<evidence-bucket>/projects/<project_id>/servers/<service_tag>/runs/ --recursive --region eu-central-1
aws s3api head-object --bucket <evidence-bucket> --key projects/<project_id>/servers/<service_tag>/runs/<run_id>/evidence.zip --checksum-mode ENABLED --region eu-central-1
```
