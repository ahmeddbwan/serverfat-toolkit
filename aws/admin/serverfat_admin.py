#!/usr/bin/env python3
"""Minimal IAM-authenticated AWS DynamoDB admin CLI for ServerFAT enrollment & governance."""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import secrets
import sys
from typing import Any


def hash_enrollment_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _parse_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [x.strip() for x in raw.split(",") if x.strip()]


def _table_names(prefix: str) -> dict[str, str]:
    p = prefix.strip().rstrip("-")
    return {
        "installations": f"{p}-installations",
        "tokens": f"{p}-enrollment-tokens",
        "runs": f"{p}-upload-runs",
    }


def cmd_mint_token(
    ddb_client: Any,
    *,
    table_prefix: str,
    projects: list[str],
    service_tags: list[str] | None = None,
    label: str = "",
    ttl_minutes: int = 60,
    now: _dt.datetime | None = None,
) -> dict[str, Any]:
    if not projects:
        raise ValueError("At least one project ID is required (--projects).")
    ttl_m = max(5, min(1440, int(ttl_minutes)))
    now_dt = (now or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
    exp_dt = now_dt + _dt.timedelta(minutes=ttl_m)
    token = f"sf_enr_{secrets.token_urlsafe(24)}"
    tok_hash = hash_enrollment_token(token)
    tables = _table_names(table_prefix)

    item: dict[str, Any] = {
        "token_hash": {"S": tok_hash},
        "status": {"S": "unused"},
        "allowed_projects": {"L": [{"S": p} for p in projects]},
        "allowed_service_tags": {"L": [{"S": t} for t in (service_tags or [])]},
        "label": {"S": label.strip()},
        "created_at": {"S": now_dt.isoformat()},
        "expires_at": {"S": exp_dt.isoformat()},
        "expires_at_epoch": {"N": str(int(exp_dt.timestamp()))},
        "ttl_epoch": {"N": str(int(exp_dt.timestamp()) + 86400)},
    }
    ddb_client.put_item(
        TableName=tables["tokens"],
        Item=item,
        ConditionExpression="attribute_not_exists(token_hash)",
    )
    return {
        "enrollment_token": token,
        "token_hash": tok_hash,
        "allowed_projects": list(projects),
        "allowed_service_tags": list(service_tags or []),
        "label": label.strip(),
        "expires_at": exp_dt.isoformat(),
    }


def _decode_inst(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "installation_id": item.get("installation_id", {}).get("S", ""),
        "status": item.get("status", {}).get("S", ""),
        "key_id": item.get("key_id", {}).get("S", ""),
        "label": item.get("label", {}).get("S", ""),
        "hostname": item.get("hostname", {}).get("S", ""),
        "allowed_projects": [x.get("S", "") for x in (item.get("allowed_projects", {}).get("L") or []) if x.get("S")],
        "allowed_service_tags": [x.get("S", "") for x in (item.get("allowed_service_tags", {}).get("L") or []) if x.get("S")],
        "enrolled_at": item.get("enrolled_at", {}).get("S", ""),
        "rotated_at": item.get("rotated_at", {}).get("S", ""),
        "revoked_at": item.get("revoked_at", {}).get("S", ""),
        "revoked_reason": item.get("revoked_reason", {}).get("S", ""),
    }


def cmd_list_installations(ddb_client: Any, *, table_prefix: str) -> list[dict[str, Any]]:
    tables = _table_names(table_prefix)
    items: list[dict[str, Any]] = []
    kwargs: dict[str, Any] = {"TableName": tables["installations"]}
    while True:
        resp = ddb_client.scan(**kwargs)
        for it in resp.get("Items") or []:
            items.append(_decode_inst(it))
        eks = resp.get("LastEvaluatedKey")
        if not eks:
            break
        kwargs["ExclusiveStartKey"] = eks
    items.sort(key=lambda x: str(x.get("enrolled_at") or ""))
    return items


def cmd_revoke_installation(
    ddb_client: Any,
    *,
    table_prefix: str,
    installation_id: str,
    reason: str = "Administrative revocation",
    now: _dt.datetime | None = None,
) -> dict[str, Any]:
    tables = _table_names(table_prefix)
    now_dt = (now or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
    resp = ddb_client.update_item(
        TableName=tables["installations"],
        Key={"installation_id": {"S": installation_id.strip()}},
        UpdateExpression="SET #s = :rev, revoked_at = :ts, revoked_reason = :rsn",
        ConditionExpression="attribute_exists(installation_id)",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":rev": {"S": "revoked"},
            ":ts": {"S": now_dt.isoformat()},
            ":rsn": {"S": reason.strip()},
        },
        ReturnValues="ALL_NEW",
    )
    return _decode_inst(resp.get("Attributes") or {})


def cmd_update_installation(
    ddb_client: Any,
    *,
    table_prefix: str,
    installation_id: str,
    projects: list[str] | None = None,
    service_tags: list[str] | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    tables = _table_names(table_prefix)
    sets: list[str] = []
    values: dict[str, Any] = {}
    if projects is not None:
        if not projects:
            raise ValueError("allowed_projects cannot be empty (--projects requires at least one project ID).")
        sets.append("allowed_projects = :p")
        values[":p"] = {"L": [{"S": x} for x in projects]}
    if service_tags is not None:
        sets.append("allowed_service_tags = :t")
        values[":t"] = {"L": [{"S": x} for x in service_tags]}
    if label is not None:
        sets.append("label = :l")
        values[":l"] = {"S": label.strip()}
    if not sets:
        raise ValueError("Specify at least one field to update (--projects, --service-tags, --label).")
    resp = ddb_client.update_item(
        TableName=tables["installations"],
        Key={"installation_id": {"S": installation_id.strip()}},
        UpdateExpression="SET " + ", ".join(sets),
        ConditionExpression="attribute_exists(installation_id)",
        ExpressionAttributeValues=values,
        ReturnValues="ALL_NEW",
    )
    return _decode_inst(resp.get("Attributes") or {})


def cmd_inspect_run(
    ddb_client: Any,
    *,
    table_prefix: str,
    project_id: str,
    service_tag: str,
    run_id: str,
) -> dict[str, Any] | None:
    tables = _table_names(table_prefix)
    run_pk = f"RUN#{project_id.strip()}#{service_tag.strip()}#{run_id.strip()}"
    got = ddb_client.get_item(
        TableName=tables["runs"],
        Key={"run_pk": {"S": run_pk}},
        ConsistentRead=True,
    )
    item = got.get("Item")
    if not item:
        return None
    out = {
        "run_pk": run_pk,
        "project_id": item.get("project_id", {}).get("S", ""),
        "service_tag": item.get("service_tag", {}).get("S", ""),
        "run_id": item.get("run_id", {}).get("S", ""),
        "status": item.get("status", {}).get("S", ""),
        "owner_installation_id": item.get("owner_installation_id", {}).get("S", ""),
        "active_session_id": item.get("active_session_id", {}).get("S", ""),
        "key_prefix": item.get("key_prefix", {}).get("S", ""),
        "created_at": item.get("created_at", {}).get("S", ""),
        "verified_at": item.get("verified_at", {}).get("S", ""),
    }
    rc_raw = item.get("receipt_json", {}).get("S")
    if rc_raw:
        out["receipt"] = json.loads(rc_raw)
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="ServerFAT AWS S3 Delivery Admin CLI (uses AWS IAM credentials)")
    p.add_argument("--env", choices=("staging", "prod"), default="staging", help="Target environment")
    p.add_argument("--table-prefix", help="Override DynamoDB table prefix (default: serverfat-<env>)")
    p.add_argument("--region", default="eu-central-1", help="AWS region")
    p.add_argument("--json", action="store_true", help="Output JSON")

    sub = p.add_subparsers(dest="cmd", required=True)

    sp_m = sub.add_parser("mint-token", help="Mint a single-use workstation enrollment token")
    sp_m.add_argument("--projects", required=True, help="Comma-separated allowed project IDs")
    sp_m.add_argument("--service-tags", default="", help="Optional comma-separated allowed Service Tags")
    sp_m.add_argument("--label", default="", help="Optional workstation label")
    sp_m.add_argument("--ttl-minutes", type=int, default=60, help="Token TTL in minutes (5..1440)")

    sub.add_parser("list-installations", help="List enrolled ServerFAT workstations")

    sp_r = sub.add_parser("revoke-installation", help="Revoke an enrolled workstation immediately")
    sp_r.add_argument("--installation-id", required=True)
    sp_r.add_argument("--reason", default="Administrative revocation")

    sp_u = sub.add_parser("update-installation", help="Update installation project/server authorizations")
    sp_u.add_argument("--installation-id", required=True)
    sp_u.add_argument("--projects", help="Comma-separated allowed project IDs")
    sp_u.add_argument("--service-tags", help="Comma-separated allowed Service Tags (empty string clears restriction)")
    sp_u.add_argument("--label", help="Updated workstation label")

    sp_i = sub.add_parser("inspect-run", help="Inspect immutable S3 upload record for a run")
    sp_i.add_argument("--project-id", required=True)
    sp_i.add_argument("--service-tag", required=True)
    sp_i.add_argument("--run-id", required=True)
    return p


def main(argv: list[str] | None = None, *, ddb_client: Any = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    prefix = args.table_prefix or f"serverfat-{args.env}"

    if ddb_client is None:
        import boto3
        ddb_client = boto3.client("dynamodb", region_name=args.region)

    try:
        if args.cmd == "mint-token":
            res = cmd_mint_token(
                ddb_client,
                table_prefix=prefix,
                projects=_parse_csv(args.projects),
                service_tags=_parse_csv(args.service_tags),
                label=args.label,
                ttl_minutes=args.ttl_minutes,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print("WARNING: Handle this single-use enrollment token as a secret; it cannot be displayed again.")
                print(f"Token   : {res['enrollment_token']}")
                print(f"Projects: {', '.join(res['allowed_projects'])}")
                print(f"Expires : {res['expires_at']}")
            return 0

        if args.cmd == "list-installations":
            res = cmd_list_installations(ddb_client, table_prefix=prefix)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                for it in res:
                    print(f"{it['installation_id']}  {it['status']:8s}  label={it['label']}  projects={','.join(it['allowed_projects'])}")
            return 0

        if args.cmd == "revoke-installation":
            res = cmd_revoke_installation(ddb_client, table_prefix=prefix, installation_id=args.installation_id, reason=args.reason)
            print(json.dumps(res, indent=2))
            return 0

        if args.cmd == "update-installation":
            res = cmd_update_installation(
                ddb_client,
                table_prefix=prefix,
                installation_id=args.installation_id,
                projects=_parse_csv(args.projects) if args.projects is not None else None,
                service_tags=_parse_csv(args.service_tags) if args.service_tags is not None else None,
                label=args.label,
            )
            print(json.dumps(res, indent=2))
            return 0

        if args.cmd == "inspect-run":
            res = cmd_inspect_run(
                ddb_client,
                table_prefix=prefix,
                project_id=args.project_id,
                service_tag=args.service_tag,
                run_id=args.run_id,
            )
            if res is None:
                print("Run not found.", file=sys.stderr)
                return 1
            print(json.dumps(res, indent=2))
            return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

