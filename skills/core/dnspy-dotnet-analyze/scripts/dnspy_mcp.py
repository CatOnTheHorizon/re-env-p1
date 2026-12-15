#!/usr/bin/env python3
"""Small MCP Streamable HTTP client for the local dnSpy MCP server."""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request


DEFAULT_URL = "http://127.0.0.1:3000/"
PROTOCOL_VERSION = "2025-06-18"


def request(url: str, payload: dict, session_id: str | None = None) -> tuple[dict, str | None]:
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": PROTOCOL_VERSION,
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id

    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return (json.loads(raw) if raw.strip() else {}), resp.headers.get("Mcp-Session-Id")


def initialize(url: str) -> str:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "dnspy-dotnet-analyze", "version": "1.0.0"},
        },
    }
    result, session_id = request(url, payload)
    if "error" in result:
        raise RuntimeError(json.dumps(result["error"], indent=2))
    if not session_id:
        raise RuntimeError("MCP server did not return Mcp-Session-Id")

    request(url, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}, session_id)
    return session_id


def health(url: str) -> None:
    health_url = url.rstrip("/") + "/health"
    try:
        with urllib.request.urlopen(health_url, timeout=10) as resp:
            sys.stdout.write(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise SystemExit(f"dnSpy MCP health check failed at {health_url}: {exc}") from exc


def call_tool(url: str, tool_name: str, arguments: dict) -> dict:
    session_id = initialize(url)
    payload = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    result, _ = request(url, payload, session_id)
    return result


def list_tools(url: str) -> dict:
    session_id = initialize(url)
    result, _ = request(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, session_id)
    return result


def list_resources(url: str) -> dict:
    session_id = initialize(url)
    result, _ = request(url, {"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}}, session_id)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Call the local dnSpy MCP server over Streamable HTTP.")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"MCP endpoint URL, default {DEFAULT_URL}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("health")
    sub.add_parser("tools")
    sub.add_parser("resources")
    call = sub.add_parser("call")
    call.add_argument("tool")
    call.add_argument("arguments_json", nargs="?", default="{}")
    args = parser.parse_args()

    try:
        if args.command == "health":
            health(args.url)
            return 0
        if args.command == "tools":
            result = list_tools(args.url)
        elif args.command == "resources":
            result = list_resources(args.url)
        else:
            result = call_tool(args.url, args.tool, json.loads(args.arguments_json))
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0 if "error" not in result else 1
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON arguments: {exc}") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise SystemExit(f"Could not reach dnSpy MCP at {args.url}: {exc}") from exc


if __name__ == "__main__":
    raise SystemExit(main())
