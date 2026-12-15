"""Fast full-log EVTX triage for IRCollection bundles using python-evtx.

pip install python-evtx  (falls back with a message to use query_evtx.ps1 otherwise)

Read-only; writes JSONL + summary OUTSIDE the evidence bundle. All timestamps are
UTC as stored in the XML (convert to the bundle time_offset exactly once, in the report).

Subcommands (or "all"):
  security   4624 remote/interactive filter, 4625 failures, 4648/4697/4720/4726/
             4728/4732/4740/1102 specials
  system     7045 service installs, 7022/7023/7026/7031/7034 service failures, 104 log clear
  powershell 4104 script blocks with suspicious-keyword screen (raw blocks kept)
  defender   1116/1117/1121/1126/5001/5007 with field extraction
  rdp        TerminalServices-LocalSessionManager 21/22/23/24/25 with Address

Usage:
  python evtx_triage.py all "<.../winevt/Logs>" --output "<out>" [--keyword-scan]
"""

import argparse
import collections
import html
import json
import os
import re
import subprocess
import sys

from ir_common import open_new, output_dir, write_json

try:
    from Evtx.Evtx import Evtx
except ImportError:
    Evtx = None

SUSPICIOUS_PS = re.compile(
    r"(downloadstring|net\.webclient|invoke-expression|iex |encodedcommand|"
    r"frombase64string|-nop |-w hidden|-windowstyle hidden|https?://|"
    r"start-process.*-windowstyle|win32_process\.create|schtasks /create|"
    r"reg add |invokewmimethod|set-mppreference|remove-mppreference)",
    re.I,
)


def iter_xml(logs_dir, name):
    path = os.path.join(logs_dir, name)
    if not os.path.isfile(path):
        return
    with Evtx(path) as log:
        for rec in log.records():
            try:
                yield rec.xml()
            except Exception:
                continue


def eid_of(x):
    m = re.search(r"<EventID[^>]*>(\d+)</EventID>", x)
    return m.group(1) if m else ""


def timeof(x):
    m = re.search(r"TimeCreated SystemTime=['\"]([^'\"]+)", x)
    return m.group(1)[:19] if m else "?"


def fields(x):
    return dict(re.findall(r"<Data Name=['\"]([^'\"]+)['\"]>(.*?)</Data>", x, re.S))


def udata(x):
    m = re.search(r"<UserData>.*?</UserData>", x, re.S)
    if not m:
        return {}
    body = m.group()
    return dict(re.findall(r"<([A-Za-z]+)>([^<]*)</\1>", body))


def cmd_security(logs, out, _args):
    ids = collections.Counter()
    remote_logons, fails, specials = [], [], []
    with open_new(os.path.join(out, "security_hits.jsonl")) as f:
        for x in iter_xml(logs, "Security.evtx"):
            eid = eid_of(x)
            ids[eid] += 1
            t = timeof(x)
            d = fields(x)
            if eid == "4624":
                lt = d.get("LogonType", "")
                src = d.get("IpAddress", "-")
                if lt in ("3", "8", "10") or (src and src not in ("-", "127.0.0.1", "::1", "本地")):
                    row = {"t": t, "eid": eid, "type": lt, "user": d.get("TargetUserName"),
                           "src": src, "ws": d.get("WorkstationName"), "proc": d.get("ProcessName")}
                    remote_logons.append(row)
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
            elif eid == "4625":
                fails.append({"t": t, "user": d.get("TargetUserName"), "src": d.get("IpAddress"),
                              "type": d.get("LogonType"), "proc": d.get("ProcessName")})
                f.write(json.dumps({"t": t, "eid": eid, **{k: d.get(k) for k in
                        ("TargetUserName", "IpAddress", "LogonType", "ProcessName")}}, ensure_ascii=False) + "\n")
            elif eid in ("4648", "4697", "4720", "4726", "4728", "4732", "4740", "1102"):
                row = {"t": t, "eid": eid, "subject": d.get("SubjectUserName"),
                       "target": d.get("TargetUserName") or d.get("TargetServerName"),
                       "proc": d.get("ProcessName"), "src": d.get("IpAddress")}
                specials.append(row)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {"event_ids": dict(ids.most_common(20)), "remote_or_type3_10_logons": len(remote_logons),
            "failed_logons": len(fails), "special_events": len(specials)}


def cmd_system(logs, out, _args):
    ids = collections.Counter()
    installs, failures = [], []
    with open_new(os.path.join(out, "system_hits.jsonl")) as f:
        for x in iter_xml(logs, "System.evtx"):
            eid = eid_of(x)
            ids[eid] += 1
            t = timeof(x)
            d = fields(x)
            if eid == "7045":
                row = {"t": t, "eid": eid, "service": d.get("ServiceName"),
                       "path": d.get("ImagePath"), "type": d.get("ServiceType"),
                       "start": d.get("StartType"), "account": d.get("AccountName")}
                installs.append(row)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            elif eid in ("7022", "7023", "7026", "7031", "7034", "104"):
                row = {"t": t, "eid": eid, "p1": d.get("param1"), "p2": d.get("param2")}
                failures.append(row)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {"event_ids": dict(ids.most_common(20)), "service_installs_7045": installs,
            "service_failures_or_logclear": len(failures)}


def cmd_powershell(logs, out, args):
    ids = collections.Counter()
    blocks = 0
    suspicious = 0
    with open_new(os.path.join(out, "powershell_4104.jsonl")) as f:
        for x in iter_xml(logs, "Microsoft-Windows-PowerShell%4Operational.evtx"):
            eid = eid_of(x)
            ids[eid] += 1
            if eid != "4104":
                continue
            blocks += 1
            d = fields(x)
            sb = d.get("ScriptBlockText", "")
            hit = bool(SUSPICIOUS_PS.search(sb))
            if hit:
                suspicious += 1
            if hit or args.keyword_scan:
                f.write(json.dumps({"t": timeof(x), "path": d.get("Path", ""),
                                    "suspicious": hit, "block": sb[:2000]}, ensure_ascii=False) + "\n")
    return {"event_ids": dict(ids.most_common(12)), "script_blocks_4104": blocks,
            "suspicious": suspicious}


def cmd_defender(logs, out, _args):
    ids = collections.Counter()
    events = []
    with open_new(os.path.join(out, "defender_events.jsonl")) as f:
        for x in iter_xml(logs, "Microsoft-Windows-Windows Defender%4Operational.evtx"):
            eid = eid_of(x)
            ids[eid] += 1
            if eid not in ("1116", "1117", "1121", "1126", "1150", "1151", "5001", "5007"):
                continue
            t = timeof(x)
            pairs = re.findall(r"<Data Name=['\"]([^'\"]+)['\"]>(.*?)</Data>", x, re.S)
            keep = {k: v[:200] for k, v in pairs
                    if any(w in k.lower() for w in ("name", "path", "action", "status",
                                                    "severity", "threat", "origin", "process", "old", "new"))}
            row = {"t": t, "eid": eid, **keep}
            if eid in ("1116", "1117", "1121", "1126", "5001"):
                events.append(row)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
    detections = [e for e in events if e["eid"] in ("1116", "1117", "1121", "1126")]
    return {"event_ids": dict(ids.most_common(12)), "detections": detections[:30],
            "config_changes_5007_suppressed": True}


def cmd_rdp(logs, out, _args):
    rows = []
    remote = []
    with open_new(os.path.join(out, "rdp_sessions.jsonl")) as f:
        for name in ("Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
                     "Microsoft-Windows-TerminalServices-LocalSessionManager%4Admin.evtx"):
            for x in iter_xml(logs, name):
                eid = eid_of(x)
                if eid not in ("21", "22", "23", "24", "25"):
                    continue
                d = {k: html.unescape(v) for k, v in udata(x).items()}
                row = {"t": timeof(x), "eid": eid, "user": d.get("User"),
                       "address": d.get("Address"), "session": d.get("SessionID")}
                rows.append(row)
                if row["address"] and row["address"] not in ("-", "本地", "LOCAL", "127.0.0.1", "::1"):
                    remote.append(row)
                    f.write(json.dumps(row, ensure_ascii=False) + "\n")
    return {"session_events": len(rows), "non_local": remote,
            "note": "Address='本地' means console session"}


COMMANDS = {"security": cmd_security, "system": cmd_system, "powershell": cmd_powershell,
            "defender": cmd_defender, "rdp": cmd_rdp}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=(*COMMANDS, "all"))
    ap.add_argument("logs_dir", help=".../winevt/Logs directory containing *.evtx")
    ap.add_argument("--output", required=True)
    ap.add_argument("--keyword-scan", action="store_true",
                    help="write every 4104 block, not only keyword hits")
    args = ap.parse_args()
    if Evtx is None:
        sys.exit("python-evtx not installed. Run: pip install python-evtx\n"
                 "Or use query_evtx.ps1 (Get-WinEvent based) for targeted queries.")
    logs_dir = os.path.abspath(args.logs_dir)
    if not os.path.isdir(logs_dir):
        sys.exit(f"not a directory: {logs_dir}")
    out = output_dir(args.output, [logs_dir])
    names = COMMANDS if args.command == "all" else {args.command: COMMANDS[args.command]}
    summary = {}
    for name, fn in names.items():
        try:
            summary[name] = fn(logs_dir, out, args)
        except Exception as e:
            summary[name] = {"error": f"{type(e).__name__}: {e}"}
    write_json(os.path.join(out, "evtx_triage_summary.json"), summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()
