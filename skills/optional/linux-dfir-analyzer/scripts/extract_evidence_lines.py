#!/usr/bin/env python3
"""Extract exact evidence JSONL lines by line number."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import tempfile

from evidence_hydration import EvidenceHydrator, HydrationError


def parse_line_set(value: str) -> set[int]:
    lines: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start = int(start_text)
            end = int(end_text)
            if start <= 0 or end < start:
                raise ValueError(f"invalid line range: {part}")
            lines.update(range(start, end + 1))
            continue
        line = int(part)
        if line <= 0:
            raise ValueError(f"invalid line number: {part}")
        lines.add(line)
    return lines


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Extract exact linux_dfir evidence lines.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--collector-output", help="Collector output directory containing ai/evidence.jsonl")
    source.add_argument("--evidence", help="Path to ai/evidence.jsonl")
    parser.add_argument("--lines", required=True, help="Comma-separated line numbers or ranges, e.g. 10,20,30-35")
    parser.add_argument("--out", help="Output JSONL path. Defaults to stdout.")
    return parser.parse_args()


def evidence_path(args: argparse.Namespace) -> Path:
    if args.evidence:
        return Path(args.evidence)
    return Path(args.collector_output) / "ai" / "evidence.jsonl"


def main() -> int:
    args = parse_args()
    evidence = evidence_path(args)
    requested = parse_line_set(args.lines)
    if not evidence.is_file():
        raise SystemExit(f"evidence file not found: {evidence}")
    out = Path(args.out) if args.out else None
    if out is not None and (out.resolve() == evidence.resolve()
                            or (out.exists() and os.path.samefile(out, evidence))):
        raise SystemExit("output must not overwrite source evidence")

    found: set[int] = set()
    output_lines: list[str] = []
    hydrator = EvidenceHydrator()
    with evidence.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            try:
                rec = hydrator.read(line, line_no, read_only=line_no not in requested)
            except json.JSONDecodeError as exc:
                raise HydrationError(f"evidence line {line_no}: invalid JSON: {exc.msg}") from exc
            if line_no not in requested:
                continue
            found.add(line_no)
            if rec is None:
                rec = json.loads(line)
            rec["_evidence_line"] = line_no
            output_lines.append(json.dumps(rec, ensure_ascii=False, sort_keys=True))

    missing = sorted(requested - found)
    if missing:
        raise SystemExit(f"missing evidence lines: {','.join(str(item) for item in missing)}")

    payload = "\n".join(output_lines) + ("\n" if output_lines else "")
    if out is not None:
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=out.parent,
                                             delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(payload)
            os.replace(temporary, out)
        finally:
            if temporary is not None and temporary.exists():
                temporary.unlink()
    else:
        print(payload, end="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (HydrationError, OSError, UnicodeError) as exc:
        raise SystemExit(str(exc)) from exc
