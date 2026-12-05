# AWS S3 Evidence Upload Setup & Operations Guide

ServerFAT supports centralized, auditable evidence delivery from partner inspection sites into a **private AWS S3 bucket** without distributing long-lived AWS IAM access keys inside release packages or partner workstations.

---

## 1. Security Model & Bucket Architecture

- **Authentication Mechanism:** Scoped, expiring **AWS SigV4 Presigned Upload URLs** generated offline by an administrator workstation (`scripts/generate_s3_upload_auth.py`).
- **No Partner IAM Keys:** ServerFAT never bundles AWS credentials, never checks environment/instance IAM credentials as a hidden fallback, and treats presigned URLs as sensitive bearer tokens (redacted from logs, errors, reports, receipts, and ZIPs).
- **Local Evidence Always Durable:** S3 upload is strictly additive. `ServerFAT_<TAG>_<RUN_ID>.zip`, `results.json`, `SHA256SUMS`, and logs remain intact locally regardless of upload outcome. Inspection pass/fail results remain independent of S3 delivery status.
- **No Interference During Tests:** Uploads never execute while benchmarks or stress tests are active. Automatic upload runs strictly after tests stop, telemetry closes, reports are generated, and `SHA256SUMS` is finalized.

### Recommended AWS S3 Bucket Configuration

Configure the centralized bucket (`<BUCKET_NAME>`) in AWS before issuing authorizations:
1. **Block Public Access:** Enable all four S3 Block Public Access settings (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`).
2. **Object Ownership:** Set **Bucket Owner Enforced** (ACLs disabled).
3. **Default Encryption:** Enable **SSE-S3 (`AES256`)** or **SSE-KMS (`aws:kms`)** with Bucket Keys.
4. **Versioning:** Enable **Bucket Versioning** so duplicate/refreshed uploads never silently destroy prior evidence objects.
5. **Lifecycle / Retention:** Configure lifecycle rules appropriate to your project retention policy (e.g. Glacier transition after 90 days, retain noncurrent versions 90+ days).
6. **Transport Security:** Enforce HTTPS-only access (`aws:SecureTransport: true`) via Bucket Policy below.

---

## 2. Example Private Bucket Policy

Replace all `<PLACEHOLDER>` values before applying:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInsecureTransport",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:*",
      "Resource": [
        "arn:aws:s3:::<BUCKET_NAME>",
        "arn:aws:s3:::<BUCKET_NAME>/*"
      ],
      "Condition": {
        "Bool": {
          "aws:SecureTransport": "false"
        }
      }
    },
    {
      "Sid": "DenyIncorrectEncryptionHeader",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::<BUCKET_NAME>/projects/*",
      "Condition": {
        "StringNotEquals": {
          "s3:x-amz-server-side-encryption": "AES256"
        }
      }
    }
  ]
}
```

*(If using KMS encryption, replace `"AES256"` with `"aws:kms"` and pass `--sse aws:kms --kms-key-id <KMS_KEY_ARN>` when generating authorizations.)*

---

## 3. Least-Privilege Administrator Signing IAM Policy

Attach this policy ONLY to the **internal administrator role/user** that generates presigned URLs (never to partner servers):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowScopedProjectEvidencePut",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject"
      ],
      "Resource": "arn:aws:s3:::<BUCKET_NAME>/projects/<PROJECT_ID>/servers/*/runs/*"
    }
  ]
}
```

> **Note on Independent Verification (`HEAD` URLs):**
> - By default (`--checksum-mode sha256`), S3 verifies the `x-amz-checksum-sha256` header during `PutObject` and echoes it in the HTTP `200 OK` response, requiring **only `s3:PutObject`** (zero read/list/delete permissions).
> - Only if you explicitly pass `--include-head-urls` to `scripts/generate_s3_upload_auth.py` does the signing principal also need `"s3:GetObject"` on `projects/<PROJECT_ID>/servers/*/runs/*`. Partners still receive **zero** `s3:DeleteObject` or `s3:ListBucket` permissions.

---

## 4. Deterministic S3 Object Layout

All uploads target exact validated keys:

```text
projects/{project_id}/servers/{service_tag}/runs/{run_id}/
  ├── evidence.zip
  ├── results.json
  ├── inventory.json
  ├── summary.csv
  ├── report.html
  ├── SHA256SUMS
  └── upload-manifest.json   (uploaded strictly last)
```

Identifiers (`project_id`, `service_tag`, `run_id`) and object names are strictly validated to prevent path traversal (`..`, slashes, URL escapes) and cross-run overwrites.

---

## 5. Administrator Authorization Generation Procedure

### Option A: Pre-Run Authorization (Before Partner Starts Inspection)
Use `--expires-in` exceeding expected test + burn-in duration (up to `604800` seconds = 7 days for SigV4):

```bash
python3 scripts/generate_s3_upload_auth.py \
  --region <AWS_REGION> \
  --bucket <BUCKET_NAME> \
  --project-id <PROJECT_ID> \
  --service-tag <SERVICE_TAG> \
  --run-id <SERVICE_TAG>_20261205_120000 \
  --expires-in 172800 \
  --sse AES256 \
  --checksum-mode sha256 \
  --out /secure/output/<SERVICE_TAG>-upload-auth.json
```

Transfer `/secure/output/<SERVICE_TAG>-upload-auth.json` securely to the inspection host and ensure permissions remain `0600` (`chmod 600`).

### Option B: Refreshed / Post-Run Authorization (Long Burn-in or Expired Pre-Run URL)
If inspection ran longer than the original authorization TTL, generate a fresh authorization without rerunning hardware tests. Optionally pin exact SHA-256 digests from a copied/local run directory using `--checksums-from-dir --sign-checksums`:

```bash
python3 scripts/generate_s3_upload_auth.py \
  --region <AWS_REGION> \
  --bucket <BUCKET_NAME> \
  --project-id <PROJECT_ID> \
  --service-tag <SERVICE_TAG> \
  --run-id <EXISTING_RUN_ID> \
  --expires-in 86400 \
  --sse AES256 \
  --checksums-from-dir /path/to/results/<SERVICE_TAG>/<EXISTING_RUN_ID> \
  --sign-checksums \
  --out /secure/output/<SERVICE_TAG>-upload-auth-refresh.json
```

---

## 6. Partner Operator Workflow (TUI & CLI)

### TUI (`8. Results & Reports`)
1. Press `8` to open **8. Results, Reports, Resume & Comparison**.
2. In **AWS S3 Evidence Delivery**:
   - Select **Local + AWS S3**.
   - Enter the **Project ID** and path to the `chmod 600` authorization JSON file.
   - Optionally set **Auto-Upload: On** (uploads automatically only after a run finishes).
   - Click **Save S3 Config** and **Validate Config** (checks schema, expiry, object keys, permissions, and optional endpoint TLS reachability).
3. Click **Upload Evidence** to deliver an existing completed/aborted/stopped run, **Retry Failed Upload** after transient network interruptions, or **View Upload Receipt** to inspect checksums, object sizes, HTTP status, and remote verification state.

### CLI Commands

```bash
# 1. Persist non-sensitive delivery defaults (optional)
sudo ./serverfat.sh upload --configure \
  --destination local_and_s3 \
  --project-id dell-r760-batch1 \
  --auth /root/r760-upload-auth.json \
  --auto-upload on

# 2. Validate authorization (and optional read-only TLS endpoint reachability)
sudo ./serverfat.sh upload --validate-config \
  --auth /root/r760-upload-auth.json \
  --check-connectivity

# 3. Run inspection with automatic post-run delivery
sudo ./serverfat.sh run --profile dell-r760 \
  --evidence-destination local_and_s3 \
  --project-id dell-r760-batch1 \
  --upload-auth /root/r760-upload-auth.json \
  --auto-upload

# 4. Manually upload or retry an existing run (preserves local evidence)
sudo ./serverfat.sh upload --run-dir results/<TAG>/<RUN_ID> --auth /root/r760-upload-auth.json
sudo ./serverfat.sh upload --run-dir results/<TAG>/<RUN_ID> --retry

# 5. Export ZIP and upload in one step
sudo ./serverfat.sh export --run-dir results/<TAG>/<RUN_ID> --upload --auth /root/r760-upload-auth.json

# 6. Inspect delivery status or upload receipt
sudo ./serverfat.sh upload --run-dir results/<TAG>/<RUN_ID> --status
sudo ./serverfat.sh upload --run-dir results/<TAG>/<RUN_ID> --receipt
```

---

## 7. Failure & Recovery Guide

| Delivery State | Cause | Action Required |
|---|---|---|
| `Local Only` | S3 delivery not requested | Local archive ready (`export`) |
| `Authorization Required` | Missing auth file or loose file permissions | Supply valid JSON file and `chmod 600 <file>` |
| `Authorization Expired` | URL TTL elapsed before/during upload | Request refreshed JSON from admin; run `upload --run-dir ... --auth <NEW>` |
| `Upload Failed` (DNS/timeout/5xx) | Partner internet outage or AWS transient error | Check connectivity; run `upload --run-dir ... --retry` (skips already-uploaded objects) |
| `Upload Failed` (`checksum_mismatch`) | File modified after `SHA256SUMS` or header mismatch | Verify `sha256sum -c SHA256SUMS` and regenerate authorization/evidence |
| `Uploaded — Verification Pending` | S3 returned `200 OK` without `x-amz-checksum-sha256` | Objects uploaded; admin can confirm SHA-256 directly in S3 console/inventory |
| `Uploaded — Verified` | All objects matched remote SHA-256 checksums | Complete; local evidence remains preserved |

> **Offline / Air-Gapped Facility Recovery:** Complete inspections in `Local Only` mode (`results/<TAG>/<RUN_ID>` + exported ZIP). Once transferred to an internet-connected host (or USB staging machine), request a refreshed post-run authorization matching `<RUN_ID>` and run `upload --run-dir ... --auth ...` without rerunning any hardware tests.

