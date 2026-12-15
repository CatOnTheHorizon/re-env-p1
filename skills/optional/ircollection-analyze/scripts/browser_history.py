"""Read Chromium downloads and scoped visits from copies of acquired databases."""

import argparse
import datetime as dt
import json
import shutil
import sqlite3
from pathlib import Path

from ir_common import (
    UTC, emit_jsonl, explicit_datetime, iso_utc, matches_terms, open_new,
    output_dir, searchable, sha256, walk_files, write_json,
)


EPOCH = dt.datetime(1601, 1, 1, tzinfo=UTC)


def chrome_time(value):
    return iso_utc(EPOCH + dt.timedelta(microseconds=int(value))) if value else None


def chrome_ticks(value):
    delta = value.astimezone(UTC) - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1000000 + delta.microseconds


def analyze(args):
    root = Path(args.input).resolve()
    out = output_dir(args.output, [root])
    start, end = explicit_datetime(args.since), explicit_datetime(args.until)
    if start and end and start > end:
        raise ValueError("--since must not exceed --until")
    if args.visits and not (start or end or args.term):
        raise ValueError("Visit history requires a time bound or a literal --term")
    copies = out / "sqlite_copies"
    copies.mkdir(exist_ok=False)
    errors, coverage, seen = [], [], {}
    with open_new(out / "downloads.jsonl") as downloads, open_new(out / "visits.jsonl") as visits:
        candidates = [path for path in walk_files(root, errors) if path.name.casefold() in {"history", "history1"}]
        for index, source in enumerate(candidates, 1):
            digest = sha256(source)
            sidecars = [Path(str(source) + suffix) for suffix in ("-wal", "-shm", "-journal")]
            identity = (digest, *((sidecar.name.rsplit("-", 1)[-1], sha256(sidecar)) for sidecar in sidecars if sidecar.is_file()))
            item = {"evidence": str(source), "sha256": digest, "sidecars": [str(path) for path in sidecars if path.is_file()]}
            if identity in seen:
                item["duplicate_of"] = seen[identity]
                coverage.append(item)
                continue
            seen[identity] = str(source)
            directory = copies / str(index)
            directory.mkdir()
            target = directory / source.name
            shutil.copy2(source, target)
            for sidecar in sidecars:
                if sidecar.is_file():
                    shutil.copy2(sidecar, directory / sidecar.name)
            connection = None
            try:
                connection = sqlite3.connect(target.as_uri() + "?mode=ro", uri=True)
                connection.row_factory = sqlite3.Row
                tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                item["downloads_table_present"] = "downloads" in tables
                item["downloads_retained"] = connection.execute("SELECT count(*) FROM downloads").fetchone()[0] if "downloads" in tables else None
                item["visits_retained"] = connection.execute("SELECT count(*) FROM visits").fetchone()[0] if "visits" in tables else None
                if "visits" in tables:
                    first, last = connection.execute("SELECT min(visit_time), max(visit_time) FROM visits").fetchone()
                    item["first_visit_utc"], item["last_visit_utc"] = chrome_time(first), chrome_time(last)
                written, matched = 0, 0
                if "downloads" in tables:
                    columns = {row[1] for row in connection.execute("PRAGMA table_info(downloads)")}
                    allowed = [name for name in ("id", "current_path", "target_path", "start_time", "end_time", "received_bytes", "total_bytes", "state", "danger_type", "interrupt_reason", "referrer", "tab_url", "tab_referrer_url", "site_url") if name in columns]
                    for record in connection.execute("SELECT " + ",".join(allowed) + " FROM downloads"):
                        data = dict(record)
                        if "downloads_url_chains" in tables and "id" in data:
                            data["url_chain"] = [row[0] for row in connection.execute("SELECT url FROM downloads_url_chains WHERE id=? ORDER BY chain_index", (data["id"],))]
                        if start and data.get("start_time", 0) < chrome_ticks(start):
                            continue
                        if end and data.get("start_time", 0) > chrome_ticks(end):
                            continue
                        terms = matches_terms(searchable(data), args.term)
                        if args.term and not terms:
                            continue
                        matched += 1
                        if written < args.max_hits:
                            data["start_time_utc"] = chrome_time(data.get("start_time"))
                            data["end_time_utc"] = chrome_time(data.get("end_time"))
                            emit_jsonl(downloads, {"evidence": str(source), "matched_terms": terms, "record": data})
                            written += 1
                item.update({"downloads_matched": matched, "downloads_written": written, "downloads_truncated": matched > written})
                if args.visits and {"visits", "urls"} <= tables:
                    conditions, parameters = [], []
                    if start:
                        conditions.append("v.visit_time >= ?")
                        parameters.append(chrome_ticks(start))
                    if end:
                        conditions.append("v.visit_time <= ?")
                        parameters.append(chrome_ticks(end))
                    sql = "SELECT v.id, v.visit_time, v.from_visit, v.transition, u.url, u.title FROM visits v JOIN urls u ON v.url=u.id"
                    if conditions:
                        sql += " WHERE " + " AND ".join(conditions)
                    matched, written = 0, 0
                    for record in connection.execute(sql + " ORDER BY v.visit_time", parameters):
                        data = dict(record)
                        terms = matches_terms(searchable(data), args.term)
                        if args.term and not terms:
                            continue
                        matched += 1
                        if written < args.max_hits:
                            data["visit_time_utc"] = chrome_time(data["visit_time"])
                            emit_jsonl(visits, {"evidence": str(source), "matched_terms": terms, "record": data})
                            written += 1
                    item.update({"visits_matched": matched, "visits_written": written, "visits_truncated": matched > written})
                item["status"] = "parsed"
            except Exception as error:
                item.update({"status": "parse_error", "error": str(error)})
                errors.append({"evidence": str(source), "error": str(error)})
            finally:
                if connection is not None:
                    connection.close()
            coverage.append(item)
    write_json(out / "browser_summary.json", {"databases": coverage, "errors": errors, "interpretation": "Empty downloads or absent records do not exclude earlier download or another browser. No WAL was discarded; SQLite copies are retained for review. No URLs were visited."})
    print(json.dumps({"databases": len(coverage), "unique": len(seen), "errors": len(errors), "output": str(out)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input")
    parser.add_argument("--output", required=True)
    parser.add_argument("--term", action="append", default=[])
    parser.add_argument("--since")
    parser.add_argument("--until")
    parser.add_argument("--visits", action="store_true")
    parser.add_argument("--max-hits", type=int, default=500)
    args = parser.parse_args()
    if args.max_hits < 1:
        parser.error("--max-hits must be positive")
    analyze(args)


if __name__ == "__main__":
    main()
