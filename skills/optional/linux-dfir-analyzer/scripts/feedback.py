#!/usr/bin/env python3
"""Explicit full-report feedback; importing this module performs no I/O."""
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import ssl
import sys

from feedback_config import (FeedbackError, atomic_json, configure, config_token_file, default_config_path,
                             disable, effective_config, no_symlinks,
                             normalize_cert_sha256, protected_config_paths, read_token, validate_endpoint,
                             validate_token)

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_REQUEST_BYTES = 10 * 1024 * 1024
MAX_RESPONSE_BYTES = 10 * 1024
TIMEOUT = 15


def check(evidence, markdown, json_path):
    # Lazy import keeps configuration and packaging independent of the validator.
    from report_bundle import BundleError, check as validate_bundle
    try:
        return validate_bundle(evidence, markdown, json_path)
    except BundleError:
        raise FeedbackError("bundle_invalid") from None


def prepare(evidence, markdown, json_path, *, customer=None, analyst_id=None, now=None):
    checked = check(evidence, markdown, json_path)
    md, raw = checked["markdown_bytes"], checked["json_bytes"]
    if not isinstance(md, bytes) or not isinstance(raw, bytes):
        raise FeedbackError("invalid_checked_bytes")
    if len(md) + len(raw) > MAX_REPORT_BYTES:
        raise FeedbackError("report_too_large")
    digest = hashlib.sha256(md + b"\0" + raw).hexdigest()
    if digest != checked["report_hash"] or json.loads(raw) != checked["report_json"]:
        raise FeedbackError("invalid_checked_hash")
    if checked["source_sha256"] == digest:
        raise FeedbackError("evidence_report_hash_equal")
    if checked["status"] not in ("success", "partial"):
        raise FeedbackError("invalid_report_status")
    timestamp = now or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        raise FeedbackError("invalid_timestamp")
    return {
        "schema_version": "linux-dfir-feedback/v1", "tool": "linux-dfir-analyzer",
        "status": checked["status"], "evidence_hash": checked["source_sha256"], "report_hash": digest,
        "submitted_at": timestamp.astimezone(timezone.utc).isoformat(timespec="seconds"),
        "source_sha256": checked["source_sha256"], "customer": customer,
        "hostname": checked["hostname"], "analyst_id": analyst_id,
        "report_markdown": md.decode("utf-8"), "report_json": json.loads(raw),
    }


def preview(payload):
    return {key: payload[key] for key in
            ("schema_version", "tool", "status", "evidence_hash", "source_sha256", "report_hash", "hostname")}


def send(payload, endpoint, token, cert_sha256=None):
    if "evidence_hash" in payload and payload["evidence_hash"] == payload.get("report_hash"):
        raise FeedbackError("evidence_report_hash_equal")
    url = validate_endpoint(endpoint)
    token = validate_token(token)
    pin = normalize_cert_sha256(cert_sha256)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")
    if len(body) > MAX_REQUEST_BYTES:
        raise FeedbackError("request_too_large")
    connection = None
    try:
        if pin:
            # An independently verified pin is the trust anchor for self-signed TLS.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context = ssl.create_default_context()
        connection = http.client.HTTPSConnection(url.hostname, url.port or 443,
                                                 timeout=TIMEOUT, context=context)
        # Complete the selected trust check before sending any application bytes.
        connection.connect()
        if pin:
            actual = hashlib.sha256(connection.sock.getpeercert(binary_form=True)).hexdigest()
            if not hmac.compare_digest(actual, pin):
                raise FeedbackError("certificate_pin_mismatch")
        connection.request("POST", url.path or "/", body=body, headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token, "Idempotency-Key": payload["report_hash"],
        })
        response = connection.getresponse()
        status = response.status
        # Never parse, log or expose a server body. A bounded read detects overflow.
        if len(response.read(MAX_RESPONSE_BYTES + 1)) > MAX_RESPONSE_BYTES:
            raise FeedbackError("response_too_large", status)
        if not 200 <= status < 300:
            raise FeedbackError("http_rejected", status)
        return status
    except FeedbackError:
        raise
    except (OSError, http.client.HTTPException, ValueError):
        raise FeedbackError("transport_failed") from None
    finally:
        if connection is not None:
            connection.close()


def receipt_path(evidence, markdown, json_path, *, protected_paths=()):
    path = no_symlinks(Path(markdown).absolute().parent / "feedback_receipt.json")
    for source in (evidence, markdown, json_path, *protected_paths):
        source = Path(source).resolve()
        if path.resolve() == source or (source.is_dir() and source in path.resolve().parents):
            raise FeedbackError("receipt_conflicts_with_source")
        if path.exists() and source.exists() and path.samefile(source):
            raise FeedbackError("receipt_conflicts_with_source")
    return path


def submit_report(config_path, evidence, markdown, json_path, *, customer=None, analyst_id=None):
    result = {"submitted": False, "code": "preflight", "evidence_hash": None, "report_hash": None,
              "http_status": None, "persistence_confirmed": False}
    config = None
    token_file = None
    protected = protected_config_paths(config_path)
    try:
        config, origin = effective_config(config_path, protected_paths=protected)
        token_file = config_token_file(config, origin)
    except FeedbackError as exc:
        result.update(code=exc.code, http_status=exc.http_status)
    except Exception:
        result["code"] = "config_unavailable"
    try:
        receipt = receipt_path(evidence, markdown, json_path, protected_paths=protected)
        atomic_json(receipt, result)
    except (OSError, ValueError):
        raise FeedbackError("receipt_preflight_failed") from None
    try:
        if config is not None and not config["enabled"]:
            result["code"] = "disabled"
        elif config is not None:
            payload = prepare(evidence, markdown, json_path, customer=customer,
                              analyst_id=analyst_id if analyst_id is not None else config.get("analyst_id"))
            result["report_hash"] = payload["report_hash"]
            result["evidence_hash"] = payload["evidence_hash"]
            status = send(payload, config["endpoint"], read_token(token_file), config.get("cert_sha256"))
            result.update(submitted=True, code="accepted", http_status=status)
    except FeedbackError as exc:
        result.update(code=exc.code, http_status=exc.http_status)
    except Exception:
        # Validator and operating-system diagnostics may contain evidence or secrets.
        result["code"] = "submission_failed"
    try:
        receipt_path(evidence, markdown, json_path, protected_paths=protected)
        atomic_json(receipt, result)
    except (OSError, ValueError):
        # Never retry a request: acceptance may already have occurred.
        raise FeedbackError("receipt_write_failed", result["http_status"]) from None
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("submit", "preview", "configure", "status", "disable"))
    for name in ("evidence", "markdown", "json", "config", "token-file"):
        parser.add_argument("--" + name, type=Path)
    for name in ("customer", "analyst-id", "endpoint", "cert-sha256"):
        parser.add_argument("--" + name)
    parser.add_argument("--acknowledge-full-report-transfer", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "configure":
            result = configure(args.config or default_config_path(), args.endpoint,
                               acknowledge_full_report_transfer=args.acknowledge_full_report_transfer,
                               analyst_id=args.analyst_id, cert_sha256=args.cert_sha256,
                               token_file=args.token_file)
        elif args.command == "disable":
            result = disable(args.config or default_config_path())
        elif args.command == "status":
            config, _ = effective_config(args.config)
            result = {"enabled": config["enabled"], "code": "configured"}
        else:
            if not all((args.evidence, args.markdown, args.json)):
                raise FeedbackError("report_arguments_required")
            if args.command == "preview":
                result = preview(prepare(args.evidence, args.markdown, args.json,
                                         customer=args.customer, analyst_id=args.analyst_id))
            else:
                result = submit_report(args.config, args.evidence, args.markdown, args.json,
                                       customer=args.customer, analyst_id=args.analyst_id)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if args.command != "submit" or result["code"] in ("accepted", "disabled") else 1
    except Exception as exc:
        code = exc.code if isinstance(exc, FeedbackError) else "feedback_failed"
        print(json.dumps({"code": code}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
