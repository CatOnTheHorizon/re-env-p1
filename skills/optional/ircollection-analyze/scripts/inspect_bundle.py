"""Inventory IRCollectorC evidence, verify hashes, and stream FILEINFO records."""

import argparse
import collections
import csv
import json
import re
from pathlib import Path, PureWindowsPath

from ir_common import (
    clip, emit_jsonl, explicit_datetime, matches_terms, open_new,
    output_dir, searchable, sha256, walk_files, write_json,
)


def resolve_destination(root, value):
    root = Path(root).resolve()
    parts = PureWindowsPath(value).parts
    if not parts or ".." in parts:
        raise ValueError("Empty or traversing manifest destination")
    indices = [i for i, item in enumerate(parts) if item.casefold() == "evidence"]
    if len(indices) == 1:
        parts = parts[indices[0]:]
    elif PureWindowsPath(value).is_absolute() or len(indices) > 1:
        raise ValueError("Cannot map destination to one Evidence directory")
    elif parts[0].casefold() != "evidence":
        parts = ("Evidence", *parts)
    path = root.joinpath(*parts).resolve()
    if root not in path.parents:
        raise ValueError("Destination escapes bundle")
    return path


def load_json(path, errors):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        errors.append({"path": str(path), "error": str(error)})
        return {}


def verify_file(path, expected, kind):
    try:
        digest = sha256(path)
        return {
            "path": str(path), "kind": kind, "expected": expected,
            "actual": digest, "status": "match" if digest.casefold() == expected.casefold() else "mismatch",
        }
    except OSError as error:
        return {"path": str(path), "kind": kind, "expected": expected, "status": "error", "error": str(error)}


def inventory(args):
    root = Path(args.input).resolve()
    if not (root / "case_info.json").is_file() or not (root / "Evidence").is_dir():
        raise ValueError("Select one extracted IRCollectorC bundle with case_info.json and Evidence/")
    out = output_dir(args.output, [root])
    errors, warnings, hash_counts = [], [], collections.Counter()
    info = load_json(root / "case_info.json", errors)
    acquisition = load_json(root / "summary.json", errors)
    size = load_json(root / "size_report.json", errors)
    if "ircollect" not in str(info.get("tool", "")).casefold():
        warnings.append("Collector identity is not recognized; verify case_info and actual structure.")
    if acquisition.get("failed", 0) or acquisition.get("collection_exit_code", 0):
        warnings.append("Collection reported errors. Existing output from failed rules can still contain usable partial evidence.")

    file_counts, file_bytes = collections.Counter(), collections.Counter()
    with open_new(out / "inventory.jsonl") as stream:
        for path in walk_files(root / "Evidence", errors):
            relative = path.relative_to(root).as_posix()
            length = path.stat().st_size
            extension = path.suffix.casefold() or "(none)"
            file_counts[extension] += 1
            file_bytes[extension] += length
            emit_jsonl(stream, {"path": relative, "size": length})

    statuses, collected_count, unhashed_count, missing_count = collections.Counter(), 0, 0, 0
    with open_new(out / "hash_checks.jsonl") as hashes, open_new(out / "collection_issues.jsonl") as issues:
        checksums = root / "checksums.sha256"
        if args.verify != "none" and checksums.is_file():
            for number, line in enumerate(checksums.read_text(encoding="utf-8-sig").splitlines(), 1):
                if not line.strip():
                    continue
                match = re.fullmatch(r"([0-9a-fA-F]{64})\s+\*?(.+)", line)
                try:
                    if not match:
                        raise ValueError("Invalid checksum line")
                    name = PureWindowsPath(match[2])
                    if name.is_absolute() or ".." in name.parts or name.drive:
                        raise ValueError("Unsafe checksum path")
                    path = root.joinpath(*name.parts).resolve()
                    if root not in path.parents:
                        raise ValueError("Checksum path escapes bundle")
                    result = verify_file(path, match[1], "control")
                except ValueError as error:
                    result = {"line": number, "status": "error", "error": str(error)}
                hash_counts[result["status"]] += 1
                emit_jsonl(hashes, result)
        elif args.verify != "none":
            warnings.append("checksums.sha256 is absent; acquisition control hashes cannot be verified.")

        manifest = root / "manifest.csv"
        if not manifest.is_file():
            warnings.append("manifest.csv is absent; original timestamps and acquisition status are unavailable.")
        else:
            with manifest.open(encoding="utf-8-sig", newline="") as source:
                reader = csv.DictReader(source)
                for number, row in enumerate(reader, 2):
                    status = row.get("status", "")
                    statuses[status] += 1
                    if status not in {"collected", "collected_from_vss"}:
                        emit_jsonl(issues, {"manifest_line": number, **row})
                        continue
                    collected_count += 1
                    try:
                        path = resolve_destination(root, row.get("destination", ""))
                        if not path.is_file():
                            missing_count += 1
                            emit_jsonl(issues, {"manifest_line": number, "status": "copied_file_missing", "source": row.get("source"), "path": str(path)})
                        if not row.get("sha256"):
                            unhashed_count += 1
                        elif args.verify == "all":
                            result = verify_file(path, row["sha256"], "evidence")
                            result["manifest_line"] = number
                            hash_counts[result["status"]] += 1
                            emit_jsonl(hashes, result)
                    except (ValueError, OSError) as error:
                        errors.append({"manifest_line": number, "error": str(error)})

    rules = []
    for path in sorted((root / "Targets").glob("*.irt")):
        for number, line in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            parts = line.split("|", 2)
            if len(parts) == 3:
                rules.append({"snapshot": str(path.relative_to(root)), "line": number, "type": parts[0], "source": parts[1], "destination": parts[2]})
            else:
                errors.append({"path": str(path), "line": number, "error": "Unrecognized target rule"})
    write_json(out / "target_rules.json", rules)
    payload = {
        "bundle": str(root), "case_info": info, "collection_summary": acquisition,
        "size_report": size, "evidence_files": sum(file_counts.values()),
        "evidence_bytes": sum(file_bytes.values()), "extensions": dict(file_counts),
        "manifest_status_counts": dict(statuses), "collected_rows": collected_count,
        "collected_files_missing": missing_count, "collected_rows_without_sha256": unhashed_count,
        "hash_mode": args.verify, "hash_results": dict(hash_counts), "warnings": warnings, "errors": errors,
    }
    write_json(out / "bundle_summary.json", payload)
    print(json.dumps({"files": payload["evidence_files"], "hashes": dict(hash_counts), "missing": missing_count, "errors": len(errors), "output": str(out)}))


def metadata(args):
    source = Path(args.input).resolve()
    if not args.term and not args.since and not args.until:
        raise ValueError("Use at least one literal --term or an explicit time bound")
    start, end = explicit_datetime(args.since), explicit_datetime(args.until)
    if start and end and start > end:
        raise ValueError("--since must not exceed --until")
    out = output_dir(args.output, [source])
    examined, invalid, matched, written = 0, 0, 0, 0
    with source.open(encoding="utf-8-sig", errors="strict") as data, open_new(out / "metadata_hits.jsonl") as hits, open_new(out / "metadata_errors.jsonl") as failures:
        for line_number, line in enumerate(data, 1):
            if not line.strip():
                continue
            examined += 1
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("Expected a JSON object")
            except ValueError as error:
                invalid += 1
                emit_jsonl(failures, {"line": line_number, "error": str(error), "preview": clip(line, 160)})
                continue
            terms = matches_terms(searchable(record), args.term)
            if args.term and not terms:
                continue
            if start or end:
                times = []
                for name in ("creation_time", "modified_time", "created_utc", "modified_utc"):
                    try:
                        value = explicit_datetime(record.get(name))
                        if value:
                            times.append(value)
                    except (ValueError, TypeError):
                        pass
                if not any((not start or value >= start) and (not end or value <= end) for value in times):
                    continue
            matched += 1
            if written < args.max_hits:
                emit_jsonl(hits, {"evidence": str(source), "line": line_number, "matched_terms": terms, "record": record})
                written += 1
    payload = {"source": str(source), "records_examined": examined, "invalid_lines": invalid, "matched": matched, "written": written, "truncated": matched > written, "terms": args.term, "since": args.since, "until": args.until, "interpretation": "FILEINFO metadata is not proof that the referenced file body was collected. A failed collection rule may leave this partial dataset."}
    write_json(out / "metadata_summary.json", payload)
    print(json.dumps(payload, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inv = commands.add_parser("inventory")
    inv.add_argument("input")
    inv.add_argument("--output", required=True)
    inv.add_argument("--verify", choices=("none", "control", "all"), default="control")
    inv.set_defaults(run=inventory)
    meta = commands.add_parser("metadata")
    meta.add_argument("input")
    meta.add_argument("--output", required=True)
    meta.add_argument("--term", action="append", default=[])
    meta.add_argument("--since")
    meta.add_argument("--until")
    meta.add_argument("--max-hits", type=int, default=500)
    meta.set_defaults(run=metadata)
    args = parser.parse_args()
    if getattr(args, "max_hits", 1) < 1:
        parser.error("--max-hits must be positive")
    args.run(args)


if __name__ == "__main__":
    main()
