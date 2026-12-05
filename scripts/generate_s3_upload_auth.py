#!/usr/bin/env python3
"""Administrator utility to generate scoped ServerFAT S3 upload authorizations.

Run ONLY on an administrator workstation/session that holds temporary or IAM S3 signing
permissions — NEVER distribute IAM access keys to the inspection server under test.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from app.delivery.auth_gen import generate_upload_auth_document, write_upload_auth_file
from app.delivery.models import ALLOWED_EVIDENCE_OBJECTS


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="generate_s3_upload_auth.py",
        description="Generate a scoped, expiring ServerFAT S3 presigned upload authorization JSON file.",
    )
    p.add_argument("--region", required=True, help="AWS region (e.g. me-central-1, us-east-1)")
    p.add_argument("--bucket", required=True, help="Private S3 bucket name")
    p.add_argument("--project-id", required=True, help="Project identifier (e.g. dell-r760-batch-01)")
    p.add_argument("--service-tag", required=True, help="Authorized server Service Tag (e.g. R760TAG01)")
    p.add_argument("--run-id", required=True, help="Unique ServerFAT Run ID (e.g. R760TAG01_20261205_120000)")
    p.add_argument(
        "--objects",
        default=",".join(ALLOWED_EVIDENCE_OBJECTS),
        help=f"Comma-separated allowed evidence objects (default: all {len(ALLOWED_EVIDENCE_OBJECTS)})",
    )
    p.add_argument("--expires-in", type=int, default=86400, help="Expiration seconds (60..604800, default: 86400 = 24h)")
    p.add_argument("--sse", default="AES256", choices=["AES256", "aws:kms", "none"], help="Required server-side encryption")
    p.add_argument("--kms-key-id", help="Optional KMS Key ID/ARN when --sse aws:kms")
    p.add_argument("--checksum-mode", default="sha256", choices=["sha256", "none"], help="S3 SHA-256 checksum header mode")
    p.add_argument("--checksums-from-dir", help="Completed local run directory to compute/pin expected SHA-256 digests")
    p.add_argument("--sign-checksums", action="store_true", help="Bind pinned SHA-256 digests into SigV4 signed headers (requires --checksums-from-dir)")
    p.add_argument("--include-head-urls", action="store_true", help="Include optional presigned HEAD URLs for independent post-PUT verification")
    p.add_argument("--profile", help="Optional AWS CLI profile name on administrator host")
    p.add_argument("--signer", default="auto", choices=["auto", "boto3", "stdlib"], help="SigV4 signer backend")
    p.add_argument("--out", required=True, help="Output upload authorization JSON file path (written chmod 600)")
    args = p.parse_args(argv)

    objs = [o.strip() for o in args.objects.split(",") if o.strip()]
    doc = generate_upload_auth_document(
        region=args.region,
        bucket=args.bucket,
        project_id=args.project_id,
        service_tag=args.service_tag,
        run_id=args.run_id,
        expires_in=args.expires_in,
        objects=objs,
        sse_algorithm=args.sse,
        kms_key_id=args.kms_key_id,
        checksum_mode=args.checksum_mode,
        checksums_from_dir=Path(args.checksums_from_dir) if args.checksums_from_dir else None,
        sign_checksums=args.sign_checksums,
        include_head_urls=args.include_head_urls,
        signer=args.signer,
        aws_profile=args.profile,
    )
    out_path = write_upload_auth_file(args.out, doc)
    print(f"Wrote scoped S3 upload authorization (chmod 600): {out_path}")
    print(f"  Bucket: s3://{doc['bucket']}/{doc['key_prefix']} ({doc['region']})")
    print(f"  Objects: {', '.join(doc['objects'].keys())}")
    print(f"  Expires: {doc['expires_at']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

