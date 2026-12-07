"""Proxy-aware, CA-configurable HTTPS client for ServerFAT delivery control plane and S3."""
from __future__ import annotations

import http.client
import json
import os
import ssl
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit
from urllib.request import proxy_bypass

from app.util import redact, register_secret

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _build_ssl_context(ca_bundle: str | None = None) -> ssl.SSLContext:
    cb = str(ca_bundle or os.environ.get("SERVERFAT_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE") or "").strip()
    if cb:
        p = Path(cb).expanduser()
        if not p.is_file():
            raise FileNotFoundError(f"Configured CA bundle not found: {p}")
        return ssl.create_default_context(cafile=str(p))
    return ssl.create_default_context()


def _select_proxy(scheme: str, host: str) -> str | None:
    if not host or host.lower() in _LOOPBACK_HOSTS or proxy_bypass(host):
        return None
    env_keys = ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy") if scheme == "https" else ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
    for k in env_keys:
        val = os.environ.get(k, "").strip()
        if val:
            return val
    return None


def _validate_target_url(url: str, *, allow_insecure_loopback_for_tests: bool = False) -> tuple[str, str, int, str]:
    raw = str(url or "").strip()
    register_secret(raw)
    if "?" in raw:
        register_secret(raw.split("?", 1)[1])
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    is_loopback = host.lower() in _LOOPBACK_HOSTS
    if scheme != "https":
        if not (allow_insecure_loopback_for_tests and scheme == "http" and is_loopback):
            raise ValueError(f"Refusing non-HTTPS URL '{redact(raw)}'.")
    if not host or parts.username or parts.password or parts.fragment:
        raise ValueError("Invalid target URL (missing host or forbidden credentials/fragment).")
    port = parts.port or (443 if scheme == "https" else 80)
    path_q = parts.path or "/"
    if parts.query:
        path_q = f"{path_q}?{parts.query}"
    return scheme, host, port, path_q


def _open_connection(
    scheme: str,
    host: str,
    port: int,
    *,
    connect_timeout_s: float,
    read_timeout_s: float,
    ca_bundle: str | None = None,
) -> tuple[http.client.HTTPConnection, str]:
    """Return (connected HTTP/HTTPSConnection, host_header_or_full_prefix_flag)."""
    proxy_url = _select_proxy(scheme, host)
    if proxy_url:
        p = urlsplit(proxy_url if "://" in proxy_url else f"http://{proxy_url}")
        phost = p.hostname or ""
        pport = p.port or (443 if p.scheme.lower() == "https" else 8080)
        if scheme == "https":
            ctx = _build_ssl_context(ca_bundle)
            conn = http.client.HTTPSConnection(phost, pport, timeout=connect_timeout_s, context=ctx)
            conn.set_tunnel(host, port)
            conn.connect()
            if conn.sock is not None:
                conn.sock.settimeout(read_timeout_s)
            return conn, "relative"
        conn = http.client.HTTPConnection(phost, pport, timeout=connect_timeout_s)
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(read_timeout_s)
        return conn, f"http://{host}:{port}"

    if scheme == "https":
        ctx = _build_ssl_context(ca_bundle)
        conn = http.client.HTTPSConnection(host, port, timeout=connect_timeout_s, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=connect_timeout_s)
    conn.connect()
    if conn.sock is not None:
        conn.sock.settimeout(read_timeout_s)
    return conn, "relative"


def request_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body_obj: Any = None,
    body_bytes: bytes | None = None,
    connect_timeout_s: float = 15.0,
    read_timeout_s: float = 60.0,
    ca_bundle: str | None = None,
    allow_insecure_loopback_for_tests: bool = False,
) -> dict[str, Any]:
    """Send an HTTP(S) request and return {status, headers, body, json} with secret redaction on errors."""
    scheme, host, port, path_q = _validate_target_url(
        url,
        allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
    )
    payload = body_bytes
    req_headers = dict(headers or {})
    if payload is None and body_obj is not None:
        payload = json.dumps(body_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    if payload is not None:
        req_headers["Content-Length"] = str(len(payload))

    conn, mode = _open_connection(
        scheme,
        host,
        port,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        ca_bundle=ca_bundle,
    )
    req_target = path_q if mode == "relative" else f"{mode}{path_q}"
    try:
        conn.request(method.upper(), req_target, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        parsed = None
        if raw_body:
            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except Exception:
                parsed = None
        return {
            "status": int(resp.status),
            "headers": resp_headers,
            "body": raw_body,
            "json": parsed,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def stream_put_file(
    url: str,
    file_path: Path,
    *,
    headers: dict[str, str],
    size_bytes: int,
    offset: int = 0,
    length: int | None = None,
    connect_timeout_s: float = 15.0,
    read_timeout_s: float = 120.0,
    bandwidth_limit_kbps: int | None = None,
    progress_cb: Callable[[int], None] | None = None,
    ca_bundle: str | None = None,
    allow_insecure_loopback_for_tests: bool = False,
) -> dict[str, Any]:
    """Stream a full file or byte range via HTTPS PUT with optional bandwidth throttling."""
    scheme, host, port, path_q = _validate_target_url(
        url,
        allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
    )
    send_len = int(size_bytes if length is None else length)
    req_headers = dict(headers)
    req_headers["Content-Length"] = str(send_len)

    conn, mode = _open_connection(
        scheme,
        host,
        port,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        ca_bundle=ca_bundle,
    )
    req_target = path_q if mode == "relative" else f"{mode}{path_q}"
    sent = 0
    chunk_size = 256 * 1024
    rate_bps = (int(bandwidth_limit_kbps) * 1024 // 8) if bandwidth_limit_kbps and bandwidth_limit_kbps > 0 else None
    t_start = time.monotonic()

    try:
        conn.putrequest("PUT", req_target)
        for hk, hv in req_headers.items():
            conn.putheader(hk, hv)
        conn.endheaders()

        with open(file_path, "rb") as fh:
            if offset:
                fh.seek(offset)
            remaining = send_len
            while remaining > 0:
                to_read = min(chunk_size, remaining)
                chunk = fh.read(to_read)
                if not chunk:
                    raise OSError(f"Unexpected EOF reading {file_path} at offset {offset + sent}")
                conn.send(chunk)
                sent += len(chunk)
                remaining -= len(chunk)
                if progress_cb:
                    progress_cb(sent)
                if rate_bps:
                    expected_t = sent / float(rate_bps)
                    actual_t = time.monotonic() - t_start
                    if expected_t > actual_t:
                        time.sleep(min(2.0, expected_t - actual_t))

        resp = conn.getresponse()
        body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return {"status": int(resp.status), "headers": resp_headers, "body": body}
    finally:
        try:
            conn.close()
        except Exception:
            pass
