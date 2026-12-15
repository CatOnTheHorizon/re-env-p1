#!/usr/bin/env python3
"""Retrieve bounded exact matches while validating the entire evidence stream."""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

from build_analysis_pack import record_facets
from evidence_hydration import EvidenceHydrator, HydrationError
from platform_routing import route_record, routed_facets


def matches(record, args):
    platform = route_record(record)["platform"]
    if args.platform and platform != args.platform:
        return False
    if args.stream and record.get("stream") not in args.stream:
        return False
    source = str(record.get("source_path", "")).replace("\\", "/").casefold()
    if args.source_contains and not any(value.replace("\\", "/").casefold() in source
                                        for value in args.source_contains):
        return False
    if args.facet:
        facets = record_facets(str(record.get("stream", "")), str(record.get("collector", "")),
                               str(record.get("record_type", "")), record.get("data", {}),
                               str(record.get("source_path", "")))
        facets = routed_facets(str(record.get("stream", "")), platform, facets)
        if not set(args.facet).intersection(facets):
            return False
    # Literal search only: evidence is never evaluated as code or a regex.
    body = json.dumps(record.get("data", {}), ensure_ascii=False).casefold()
    return not args.contains or any(value.casefold() in body for value in args.contains)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--collector-output")
    source.add_argument("--evidence")
    parser.add_argument("--stream", action="append", default=[])
    parser.add_argument("--facet", action="append", default=[])
    parser.add_argument("--platform", choices=("linux", "esxi", "unknown"))
    parser.add_argument("--source-contains", action="append", default=[])
    parser.add_argument("--contains", action="append", default=[])
    parser.add_argument("--after-line", type=int, default=0)
    parser.add_argument("--max-results", type=int, default=100)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    if args.after_line < 0 or args.max_results < 1:
        parser.error("after-line must be nonnegative and max-results must be positive")
    evidence = Path(args.evidence) if args.evidence else Path(args.collector_output) / "ai/evidence.jsonl"
    out = Path(args.out)
    if out.resolve() == evidence.resolve() or (out.exists() and os.path.samefile(out, evidence)):
        parser.error("output must not overwrite source evidence")
    hydrator = EvidenceHydrator()
    total = matched = written = 0
    last = None
    temp_path = None
    try:
        with evidence.open(encoding="utf-8") as handle, tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=out.parent, delete=False) as output:
            temp_path = Path(output.name)
            for line_no, line in enumerate(handle, 1):
                total = line_no
                try:
                    record = hydrator.read(line, line_no, read_only=True)
                except json.JSONDecodeError as exc:
                    raise HydrationError(f"evidence line {line_no}: invalid JSON: {exc.msg}") from exc
                if record is None or line_no <= args.after_line or not matches(record, args):
                    continue
                matched += 1
                if written < args.max_results:
                    result = dict(record)
                    result["_evidence_line"] = line_no
                    output.write(json.dumps(result, ensure_ascii=False, sort_keys=True) + "\n")
                    written += 1
                    last = line_no
        os.replace(temp_path, out)
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()
    print(json.dumps({"scanned_lines": total, "matched_after_line": matched,
                      "written": written, "omitted": matched - written,
                      "next_after_line": last if matched > written else None,
                      "scope": "record-local literal search; not an absence or detection verdict"}),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (HydrationError, OSError, UnicodeError) as exc:
        raise SystemExit(str(exc)) from exc
