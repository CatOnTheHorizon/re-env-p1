from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from mitmproxy import http, io


SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
}


def safe_headers(headers: http.Headers) -> list[list[str]]:
    return [
        [name, "[REDACTED]" if name.lower() in SENSITIVE_HEADERS else value]
        for name, value in headers.items(multi=True)
    ]


def endpoint(value: object) -> str | None:
    if not value:
        return None
    try:
        host, port = value
        return f"{host}:{port}"
    except (TypeError, ValueError):
        return str(value)


def content_summary(content: bytes | None) -> dict[str, object]:
    body = content or b""
    return {
        "length": len(body),
        "sha256": hashlib.sha256(body).hexdigest().upper(),
    }


def export_flow(flow: http.HTTPFlow) -> dict[str, object]:
    request = flow.request
    response = flow.response
    record: dict[str, object] = {
        "id": flow.id,
        "type": "http",
        "client_peer": endpoint(flow.client_conn.peername),
        "server_peer": endpoint(flow.server_conn.peername),
        "tls_established_client": bool(flow.client_conn.tls_established),
        "tls_established_server": bool(flow.server_conn.tls_established),
        "request": {
            "timestamp_start": request.timestamp_start,
            "timestamp_end": request.timestamp_end,
            "method": request.method,
            "scheme": request.scheme,
            "host": request.host,
            "port": request.port,
            "path": request.path,
            "pretty_url": request.pretty_url,
            "http_version": request.http_version,
            "headers": safe_headers(request.headers),
            "content": content_summary(request.raw_content),
        },
        "error": str(flow.error) if flow.error else None,
    }
    if response is not None:
        record["response"] = {
            "timestamp_start": response.timestamp_start,
            "timestamp_end": response.timestamp_end,
            "status_code": response.status_code,
            "reason": response.reason,
            "http_version": response.http_version,
            "headers": safe_headers(response.headers),
            "content": content_summary(response.raw_content),
        }
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description="Export redacted mitmproxy HTTP evidence")
    parser.add_argument("flow_file", type=Path)
    parser.add_argument("json_file", type=Path)
    args = parser.parse_args()

    records: list[dict[str, object]] = []
    with args.flow_file.open("rb") as stream:
        for flow in io.FlowReader(stream).stream():
            if isinstance(flow, http.HTTPFlow):
                records.append(export_flow(flow))

    evidence = {
        "schema": "mitmproxy-redacted-http-evidence-v1",
        "flow_file": args.flow_file.name,
        "flow_count": len(records),
        "flows": records,
    }
    args.json_file.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    return 0 if records else 2


if __name__ == "__main__":
    raise SystemExit(main())
