"""pml_event_index.py - find an event's 0-based index in a PID-filtered PML view.

The Procmon PMC built by procmon_capture.py uses exactly one rule:
``PID is <pid> -> Include``.  Therefore the listview index of an event equals its
position among all PML events for that PID (no Exclude rules).  This helper computes
that index so procmon_capture.py can jump with LVM_ENSUREVISIBLE.

Example (RONINGLOADER, 2026-12-09):
  python pml_event_index.py --pml E:\\case\\procmon_run.pml --pid 4968 \
      --path-contains ollama.sys --operation WriteFile
  -> {"total": 8345, "index": 1828, "time": "19:17:28.120022", ...}
"""
from __future__ import annotations

import argparse
import json
import sys

try:
    from procmon_parser import PMLStreamReader
except ImportError as exc:  # pragma: no cover
    raise SystemExit("procmon-parser is required: pip install procmon-parser") from exc


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pml", required=True)
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--path-contains", action="append", default=[],
                    help="match path substring (repeatable; all must match)")
    ap.add_argument("--operation", help="exact operation name, e.g. WriteFile")
    ap.add_argument("--first", action="store_true",
                    help="return the first matching event (default: last)")
    args = ap.parse_args()

    count = 0
    matches = []
    with open(args.pml, "rb") as f:
        for ev in PMLStreamReader(f):
            if ev.process.pid != args.pid:
                continue
            path = ev.path or ""
            if args.operation and ev.operation.name != args.operation:
                count += 1
                continue
            if any(s.lower() not in path.lower() for s in args.path_contains):
                count += 1
                continue
            matches.append({
                "index": count,
                "time": ev.date(is_utc=False).strftime("%H:%M:%S.%f"),
                "process": ev.process.process_name,
                "pid": ev.process.pid,
                "operation": ev.operation.name,
                "path": path,
                "result": str(ev.result),
                "detail": str(ev.details)[:300],
            })
            count += 1
            if args.first:
                break

    if not matches:
        print(json.dumps({"total": count, "index": None, "matches": []}, ensure_ascii=False))
        return 1
    total = count
    chosen = matches[0] if args.first else matches[-1]
    chosen["total"] = total
    chosen["match_count"] = len(matches)
    print(json.dumps(chosen, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
