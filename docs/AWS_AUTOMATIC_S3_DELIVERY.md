# ServerFAT Automatic AWS S3 Evidence Delivery

ServerFAT separates **inspection workstation identity** (`installation_id` + local Ed25519 key) from **inspected server identity** (Service Tag, System UUID, hardware fingerprint), eliminating permanent AWS IAM credentials on inspection hosts and per-run manual authorization files.

---

## 1. Architecture Overview

```
[Admin IAM Workstation] ---> aws/admin/serverfat_admin.py ---> DynamoDB (enrollment_tokens)
                                                                      |
[Inspection Workstation]                                              | 1. Single-use token
  serverfat workstation enroll -------------------------------------> POST /v1/enroll
  (generates 0600 Ed25519 keypair, stores installation_id)            |    (API Gateway + Lambda)
                                                                      v
[Post-Inspection Sealed Run]                                    DynamoDB (installations,
  SHA256SUMS + results.json + evidence.zip                              request_nonces, upload_runs)
       |
       +--> Offline? Persist to <state_dir>/upload_queue/queue.json
       |
       +--> Online & Idle? Signed POST /v1/uploads/sessions --------> Short-lived presigned S3 PUT URLs
                 |                                                         |
                 +---> PUT single/multipart objects (If-None-Match: *, SHA256) --> Private S3 Bucket
                 |
                 +---> Signed POST /v1/uploads/sessions/{id}/complete --> HeadObject(ChecksumMode=ENABLED)
                                                                          -> Committed immutable receipt
```

Key design properties:
- **Local-first always:** Evidence is sealed locally first (`results.json`, `inventory.json`, `summary.csv`, `report.html`, `SHA256SUMS`, ZIP archive) regardless of internet or AWS availability.
- **No upload during stress tests:** Both automatic hooks and queue sync refuse to run while an inspection workload is active.
- **Zero permanent AWS credentials on inspection workstations:** Workstations hold only a per-installation Ed25519 key (`chmod 0600` under `state_dir()/workstation/private_key.pem`).
- **Replay & overwrite protection:** Every API request carries an Ed25519 signature over `(METHOD, PATH, ISO8601_UTC, NONCE, BODY_SHA256)` validated within ±300s and recorded atomically in DynamoDB; S3 objects enforce `If-None-Match: *` and immutable run locks (`409 Conflict` on re-upload).
- **Multipart + composite SHA-256 verification:** Objects larger than `multipart_threshold_mb` (default 64 MiB) upload in resumable parts with per-part `x-amz-checksum-sha256` and server-side `HeadObject(ChecksumMode="ENABLED")` composite `<base64>-<parts>` validation.

---

## 2. Deployment Model & Exact Commands (OpenTofu, Provisional Region: `eu-central-1`)

- **IaC Tooling:** **OpenTofu** (`>= 1.6.0`, provider sourced from `registry.opentofu.org/hashicorp/aws` -> `github.com/opentofu/terraform-provider-aws`). HashiCorp Terraform binaries and HashiCorp distribution endpoints (`registry.terraform.io`, `releases.hashicorp.com`) are **not required**.
- **AWS Account Topology:** Single AWS account with isolated `staging` and `prod` OpenTofu workspaces/state files.
- **Provisional Region:** `eu-central-1` (Frankfurt), pending HTTPS/S3 connectivity and upload throughput validation from the partner's network in China.
- **Bucket Controls:** Private S3 bucket, **Block Public Access** enabled, **S3 Versioning** enabled, **SSE-S3 (`AES256`)** default encryption, and **S3 Object Lock disabled** (`enable_object_lock = false`).

### Installing OpenTofu (Ubuntu / Debian)

Install OpenTofu without any HashiCorp APT or release repositories:
```bash
# Option A: Official OpenTofu APT repository (packages.opentofu.org) or snap/deb release
curl -fsSL https://get.opentofu.org/install-opentofu.sh -o /tmp/install-opentofu.sh
chmod +x /tmp/install-opentofu.sh
sudo /tmp/install-opentofu.sh --install-method deb
rm -f /tmp/install-opentofu.sh
tofu version
```
Alternatively, download the release tarball/deb directly from `https://github.com/opentofu/opentofu/releases`.

**Restricted/Air-Gapped Network Mirror Alternative:** If `registry.opentofu.org` or GitHub Releases is blocked in a restricted environment, pre-mirror `registry.opentofu.org/hashicorp/aws` with `tofu providers mirror /path/to/mirror` on an external host and configure `filesystem_mirror` via `TF_CLI_CONFIG_FILE`.

### Required Configuration Values (`environments/<env>.tfvars`)

| Variable | Example Value | Purpose |
|---|---|---|
| `environment` | `"staging"` or `"prod"` | Isolates table prefixes, Lambda, and API names |
| `aws_region` | `"eu-central-1"` | Target AWS region (provisional) |
| `evidence_bucket_name` | `"<org>-serverfat-staging-evidence"` | Globally unique private S3 bucket name |
| `kms_key_arn` | `""` | Empty = SSE-S3 `AES256` (\$0 key fee); optional CMK ARN |
| `enable_object_lock` | `false` | Keep disabled unless explicitly approved by owner |
| `url_ttl_seconds` | `900` | Presigned S3 URL lifetime (60–3600s) |
| `max_artifact_bytes` | `2147483648` | Max per-object size (2 GiB default) |
| `max_run_total_bytes` | `4294967296` | Max run upload size (4 GiB default) |
| `lambda_reserved_concurrency` | `-1` | `-1` uses unreserved account pool (safe on accounts with quota 10) |

> **OpenTofu State Security:** Local state under `aws/terraform/terraform.tfstate.d/` is gitignored; restrict permissions (`chmod 600`) and keep an encrypted or permission-restricted (`0600`) copy outside the repo after every `tofu apply`.

### Exact Deployment Commands (Do Not Run Without Owner Approval)

1. Package Lambda zip with Linux x86_64 `cryptography` wheels for Python 3.12:
   ```bash
   bash aws/terraform/scripts/package_lambda.sh --with-cryptography
   ```
2. Create `staging.tfvars` (and later `prod.tfvars`) from the examples and set globally unique `evidence_bucket_name`:
   ```bash
   cp aws/terraform/environments/staging.tfvars.example aws/terraform/environments/staging.tfvars
   ```
3. Format-check, initialize via OpenTofu Registry, validate, select isolated workspace, review plan, and deploy `staging`:
   ```bash
   cd aws/terraform
   tofu fmt -check -diff
   tofu init
   tofu validate
   tofu workspace select -or-create staging
   tofu plan -var-file=environments/staging.tfvars -out=staging.tfplan
   tofu apply staging.tfplan
   tofu output
   ```
   Recorded outputs: `api_base_url`, `evidence_bucket`, `table_prefix`.
4. Deploy `prod` in its own isolated workspace once `staging` is validated:
   ```bash
   cp environments/prod.tfvars.example environments/prod.tfvars
   tofu workspace select -or-create prod
   tofu plan -var-file=environments/prod.tfvars -out=prod.tfplan
   tofu apply prod.tfplan
   ```

---

## 3. Administrator Operations & Enrollment Commands (`aws/admin/serverfat_admin.py`)

Run from a trusted admin host with AWS IAM credentials (`sts:GetCallerIdentity` and DynamoDB permissions for `serverfat-<env>-*` tables):

```bash
# 1. Mint a single-use enrollment token (printed once; only SHA-256 hash stored in DynamoDB)
python3 aws/admin/serverfat_admin.py --region eu-central-1 --env staging mint-token \
  --projects dell-r760-batch1 --label "lab-bench-01" --ttl-minutes 60

# Optional: restrict a workstation to both specific projects and Service Tags
python3 aws/admin/serverfat_admin.py --region eu-central-1 --env staging mint-token \
  --projects dell-r760-batch1 --service-tags ABC1234,XYZ5678 --label "lab-bench-02"

# 2. List enrolled workstations and key IDs
python3 aws/admin/serverfat_admin.py --region eu-central-1 --env staging list-installations

# 3. Rotate/update allowed project or Service Tag scope on an existing installation
python3 aws/admin/serverfat_admin.py --region eu-central-1 --env staging update-installation \
  --installation-id inst_0123456789abcdef --projects dell-r760-batch1,dell-r760-batch2

# Restrict an installation to specific Service Tags (or pass --service-tags "" to clear)
python3 aws/admin/serverfat_admin.py --region eu-central-1 --env staging update-installation \
  --installation-id inst_0123456789abcdef --service-tags ABC1234,XYZ5678

# 4. Revoke a compromised or decommissioned workstation immediately
python3 aws/admin/serverfat_admin.py --region eu-central-1 --env staging revoke-installation \
  --installation-id inst_0123456789abcdef --reason "Workstation decommissioned"

# 5. Inspect committed run upload state, verified receipt, and locate evidence in S3
python3 aws/admin/serverfat_admin.py --region eu-central-1 --env staging inspect-run \
  --project-id dell-r760-batch1 --service-tag ABC1234 --run-id ABC1234_20261206_120000
aws s3 ls s3://<evidence-bucket>/projects/dell-r760-batch1/servers/ABC1234/runs/ABC1234_20261206_120000/ --region eu-central-1
```

---

## 4. Technician Workstation Setup (One-Time Enrollment)

```bash
# Enroll once using a single-use token (env or --token-file keeps tokens out of ps argv)
SERVERFAT_ENROLLMENT_TOKEN="sf_enr_..." \
  sudo -E ./serverfat.sh workstation enroll \
    --api-url "https://<api-id>.execute-api.eu-central-1.amazonaws.com" \
    --label "bench-01" \
    --project dell-r760-batch1

# Configure automatic post-inspection delivery
sudo ./serverfat.sh upload --configure --destination local_and_s3 --project-id dell-r760-batch1 --auto-upload on

# Check workstation enrollment, test connectivity, rotate Ed25519 key, or flush offline queue
sudo ./serverfat.sh workstation status
sudo ./serverfat.sh upload --validate-config --check-connectivity
sudo ./serverfat.sh workstation rotate-key
sudo ./serverfat.sh upload --sync
```

---

## 5. Estimated AWS Monthly Cost (`eu-central-1` Low-Volume FAT Baseline)

Assuming **100 server inspections/month**, ~200 MiB total artifacts/run (~20 GB/month stored, SSE-S3 `AES256`, DynamoDB `PAY_PER_REQUEST`, HTTP API v2 in `eu-central-1` Frankfurt):
- **S3 Standard Storage (20 GB + versioning):** ~\$0.49/mo (~\$0.0245/GB-month in `eu-central-1`, growing linearly with retained evidence history).
- **S3 PUT/HEAD requests (~1,000 req/mo):** < \$0.01/mo.
- **API Gateway HTTP API v2 (~500 req/mo):** < \$0.01/mo.
- **AWS Lambda (256 MB, < 500ms avg):** Within AWS Free Tier (< \$0.01/mo beyond free tier).
- **CloudWatch Logs (30-day retention):** < \$0.05/mo.
- **DynamoDB On-Demand + PITR (4 small tables, < 5 MB total):** ~\$0.25/mo.
- **Optional AWS KMS CMK (`kms_key_arn` set):** +\$1.00/mo per key + \$0.03 per 10k requests (omitted by default when `kms_key_arn = ""`).

Total baseline estimate (without custom KMS key): **~ \$1–\$2 USD / month** per environment, scaling linearly with retained S3 evidence volume.

---

## 6. Rollback Procedure

1. **Incident / Workstation Compromise Rollback (Zero Downtime):**
   - Immediately revoke the affected installation (`aws/admin/serverfat_admin.py revoke-installation --installation-id ... --reason "..."`); in-flight and future presign/complete calls fail closed with HTTP `403`.
   - Local inspection evidence and queued runs remain unaffected on inspection workstations.
2. **Infrastructure Stack Rollback (Staging or New Environment):**
   - Point workstations back to `local_only` mode (`./serverfat.sh upload --configure --destination local_only --auto-upload off`).
   - Restore or apply a prior Git commit's OpenTofu template (`tofu apply -var-file=environments/<env>.tfvars`), or tear down an unused staging stack:
     ```bash
     cd aws/terraform
     tofu workspace select staging
     # Note: S3 bucket must be emptied before destroy if staging objects exist
     tofu destroy -var-file=environments/staging.tfvars
     ```

---

## 7. Decisions Requiring Owner Approval Before Production Deployment

1. Explicit owner approval before provisioning `prod` (`tofu apply -var-file=environments/prod.tfvars`) and selecting the globally unique production bucket name. (`staging` is already deployed and live-verified in `eu-central-1`.)
2. Confirmation of `eu-central-1` after HTTPS/S3 connectivity and throughput testing from the partner's network in China.
3. Encryption choice for `prod`: default SSE-S3 (`AES256`, \$0 fixed key cost) vs customer-managed KMS CMK (`kms_key_arn`, +\$1/mo).
4. Optional `allowed_service_tags` policy: project-wide workstation trust vs per-Service-Tag assignment.

