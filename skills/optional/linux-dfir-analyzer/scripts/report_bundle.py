#!/usr/bin/env python3
"""Offline, strict provenance validation for a human Markdown report."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys

from evidence_hydration import EvidenceHydrator
from platform_routing import route_record

LIMIT = 8 * 1024 * 1024
SCHEMA = "linux-dfir-report/v1"
FACT_NONEMPTY_STRINGS = (
    "schema_version", "artifact_id", "session_id", "collector", "record_type",
    "stream", "source_type", "source_trust", "collected_at",
)
FACT_STRINGS = ("case_id", "host_id", "source_path", "raw_artifact_ref")


class BundleError(ValueError):
    """A sanitized report validation failure."""


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise BundleError("duplicate JSON field")
        result[key] = value
    return result


def _constant(value):
    raise BundleError("nonfinite JSON number")


def _float(value):
    result = float(value)
    if not math.isfinite(result):
        raise BundleError("nonfinite JSON number")
    return result


def _json(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=_constant, parse_float=_float)
    except (ValueError, UnicodeError, RecursionError):
        raise BundleError("invalid strict JSON") from None


def _bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _open(path):
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise BundleError("input must be a regular file")
    # Nonblocking open prevents a regular-file-to-FIFO race from hanging.
    flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) |
             getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    fd = os.open(str(path), flags)
    try:
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode) or
                (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
            raise BundleError("input changed while opening")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _meaningful(value):
    return (isinstance(value, str) and bool(value.strip()) and
            value.strip().lower() not in {"unknown", "unknown-host", "none", "null", "n/a", "-"})


def _validate_fact(record):
    """Validate the common Go/ESXi envelope, not platform recognition alone.

    Importer failure records may have no raw artifact or source path. Case and
    host identity can be unavailable; empty values must not become identities.
    Unknown schema/producer values remain routable to unknown coverage.
    """
    if not isinstance(record, dict) or not isinstance(record.get("data"), dict):
        raise BundleError("fact data must be an object")
    for key in FACT_NONEMPTY_STRINGS:
        if not isinstance(record.get(key), str) or not record[key].strip():
            raise BundleError("missing or invalid fact provenance")
    for key in FACT_STRINGS:
        if not isinstance(record.get(key), str):
            raise BundleError("missing or invalid fact provenance")


def source_info(evidence, requested=()):
    """Scan every raw byte; count hydrated facts, never source declarations."""
    digest = hashlib.sha256()
    hydrator = EvidenceHydrator()
    hosts = set()
    host_ids = set()
    unresolved_host = False
    counts = dict(lines=0, sources=0, facts=0, linux=0, esxi=0, unknown=0)
    requested = set(requested)
    found = set()
    invalid = False
    with _open(evidence) as handle:
        for number, raw in enumerate(handle, 1):
            digest.update(raw)
            counts["lines"] += 1
            try:
                envelope = _json(raw)
                record = hydrator.expand(envelope, read_only=True)
                if record is None:
                    _validate_fact(envelope["record_template"])
                    counts["sources"] += 1
                    continue
                _validate_fact(record)
                platform = route_record(record)["platform"]
                counts["facts"] += 1
                counts[platform] += 1
                host = record.get("host_id")
                if _meaningful(host):
                    host_ids.add(host)
                else:
                    unresolved_host = True
                name = None
                if platform == "esxi" and record.get("collector") == "esxi":
                    name = host
                elif platform == "linux" and record.get("collector") == "host":
                    data = record.get("data")
                    if isinstance(data, dict):
                        name = data.get("hostname")
                if _meaningful(name):
                    hosts.add(name)
                elif name is not None:
                    unresolved_host = True
                if number in requested:
                    found.add(number)
            except (ValueError, TypeError, KeyError, RecursionError):
                invalid = True
    if invalid:
        raise BundleError("invalid evidence JSONL or compact provenance")
    if requested != found:
        raise BundleError("citation does not reference an existing fact")
    platforms = sorted(name for name in ("linux", "esxi", "unknown") if counts[name])
    return {"sha256": digest.hexdigest(), "platforms": platforms,
            "hosts": sorted(hosts), "host_ids": sorted(host_ids),
            "hostname": next(iter(hosts)) if len(hosts) == 1 and len(host_ids) == 1
            and not unresolved_host else None, "counts": counts}


def _reports(markdown, json_path=None):
    # Inspect both open descriptors before reading either report body.
    with _open(markdown) as md:
        if json_path is None:
            if os.fstat(md.fileno()).st_size > LIMIT:
                raise BundleError("combined reports exceed 8 MiB")
            raw = md.read(LIMIT + 1)
            if len(raw) > LIMIT:
                raise BundleError("combined reports exceed 8 MiB")
            return raw, None
        with _open(json_path) as js:
            if os.fstat(md.fileno()).st_size + os.fstat(js.fileno()).st_size > LIMIT:
                raise BundleError("combined reports exceed 8 MiB")
            raw = md.read(LIMIT + 1)
            side = js.read(max(0, LIMIT - len(raw)) + 1)
            if len(raw) + len(side) > LIMIT:
                raise BundleError("combined reports exceed 8 MiB")
            return raw, side


def _expected(evidence, markdown_bytes, status, complete):
    if status not in ("success", "partial") or complete is not True:
        raise BundleError("completed review and valid status required")
    try:
        body = markdown_bytes.decode("utf-8")
    except UnicodeError:
        raise BundleError("Markdown must be UTF-8") from None
    tokens = re.findall(r"\[E:([^\]]*)\]", body)
    if not tokens or any(not re.fullmatch(r"[1-9][0-9]*", item) for item in tokens):
        raise BundleError("valid Markdown citations required")
    refs = sorted({int(item) for item in tokens})
    source = source_info(evidence, refs)
    if not {"linux", "esxi"}.intersection(source["platforms"]):
        raise BundleError("known Linux or ESXi evidence required")
    if not re.search(r"(?<![0-9a-fA-F])" + source["sha256"] + r"(?![0-9a-fA-F])", body):
        raise BundleError("Markdown must contain exact source SHA-256")
    if source["counts"]["unknown"] and status != "partial":
        raise BundleError("unknown coverage requires partial status")
    md_hash = _sha(markdown_bytes)
    return {"schema_version": SCHEMA, "source": source, "status": status,
            "markdown_sha256": md_hash, "evidence_refs": refs,
            "review": {"complete": True, "source_sha256": source["sha256"],
                       "markdown_sha256": md_hash}}


def check(evidence: Path, markdown: Path, json_path: Path) -> dict:
    """Validate raw source, Markdown, and exact v1 machine sidecar contract."""
    try:
        md, js = _reports(markdown, json_path)
        report = _json(js)
        if not isinstance(report, dict) or not isinstance(report.get("review"), dict):
            raise BundleError("invalid report sidecar")
        if js != _bytes(report):
            raise BundleError("sidecar must use canonical JSON bytes")
        expected = _expected(evidence, md, report.get("status"), report["review"].get("complete"))
        # Canonical comparison also distinguishes bool from integer line indices.
        if _bytes(report) != _bytes(expected):
            raise BundleError("sidecar provenance mismatch")
        return {"source_sha256": expected["source"]["sha256"],
                "hostname": expected["source"]["hostname"],
                "platforms": expected["source"]["platforms"], "status": report["status"],
                "markdown_bytes": md, "json_bytes": js, "report_json": report,
                "report_hash": _sha(md + b"\x00" + js)}
    except OSError:
        raise BundleError("report or evidence file unavailable") from None


def seal(evidence, markdown, out, status, review_complete):
    """Create a new private sidecar; never replace any existing filesystem entry."""
    try:
        md, _ = _reports(markdown)
        report = _expected(evidence, md, status, review_complete)
        raw = _bytes(report)
        if len(md) + len(raw) > LIMIT:
            raise BundleError("combined reports exceed 8 MiB")
        out = Path(out)
        if out.parent.is_symlink():
            raise BundleError("output parent must not be a symlink")
        if out.resolve() in {Path(evidence).resolve(), Path(markdown).resolve()}:
            raise BundleError("output must not replace an input")
        # O_EXCL rejects existing regular files, symlinks, and hardlinks alike.
        fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                if hasattr(os, "fchmod"):
                    os.fchmod(handle.fileno(), 0o600)
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            out.unlink()
            raise
        return report
    except OSError:
        raise BundleError("cannot create private sidecar; output must be new") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    for name in ("source-info", "seal", "check"):
        sub = subs.add_parser(name)
        sub.add_argument("--evidence", type=Path, required=True)
        if name != "source-info":
            sub.add_argument("--markdown", type=Path, required=True)
        if name == "seal":
            sub.add_argument("--out", type=Path, required=True)
            sub.add_argument("--status", choices=("success", "partial"), required=True)
            sub.add_argument("--review-complete", action="store_true")
        if name == "check":
            sub.add_argument("--json", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "source-info":
            result = source_info(args.evidence)
        elif args.command == "seal":
            result = seal(args.evidence, args.markdown, args.out, args.status, args.review_complete)
        else:
            result = check(args.evidence, args.markdown, args.json)
            result = {key: value for key, value in result.items()
                      if key not in {"markdown_bytes", "json_bytes", "report_json"}}
        print(_bytes(result).decode("ascii"), end="")
        return 0
    except (BundleError, OSError):
        print("report bundle validation failed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
