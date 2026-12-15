"""Correlate IRCollectorC Live snapshots and sweep loaded modules for suspicious locations.

Read-only. Stdlib only. Outputs JSONL + summary to a directory OUTSIDE the evidence bundle.

Subcommands:
  processes   Processes.csv triage: non-standard image paths, LOLBin command lines
  network     Network.csv joined with Processes.csv by PID (ESTABLISHED + listeners)
  services    Services.csv: non-standard binary paths
  modules     ProcessModules.jsonl + ModuleFiles.jsonl sweep: loaded modules whose
              directory is outside standard locations, with SHA1 for VT lookup
  summary     run all of the above in one pass

Usage:
  python live_triage.py summary "<Live dir>" --output "<out dir>" [--hash-lookup]
  python live_triage.py modules "<Live dir>" --output "<out dir>" --hash-lookup

--hash-lookup pipes unique suspicious SHA1s to vtsc (must be on PATH); result lines
"<sha1>:<verdict>:[names]" are written to vt_lookup.txt verbatim.
"""

import argparse
import csv
import json
import os
import re
import subprocess
import sys

from ir_common import open_new, output_dir, write_json

LOLBIN = re.compile(
    r"(powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|"
    r"bitsadmin|curl|msbuild|installutil|schtasks|vssadmin|wevtutil|wmic|"
    r"rclone|mimikatz|frpc|ngrok|cobalt|beacon|-enc |frombase64|downloadstring)",
    re.I,
)

STANDARD_PREFIXES = (
    "c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\",
    "c:\\programdata\\microsoft\\", "c:\\windows\\", "d:\\windows\\",
)

# Known-masquerade bait directories: an EXE here is NOT automatically evil, but
# components that do not belong to the product deserve manual verdict.
BAIT_DIRS = re.compile(
    r"\\google\\chrome\\application\\|\\microsoft\\edge\\application\\|"
    r"\\windows\\tasks\\|\\programdata\\packages\\",
    re.I,
)

# Vendor/product hints commonly seen on managed Chinese workstations; extend per case.
KNOWN_APP_MARKERS = re.compile(
    r"(asiainfo|officescan|aisesm|eworkcrec|weixin|wemeet|tencent|baidu|razer|"
    r"adobe|autodesk|nvidia|sangfor|steam|yandex|aishu|crbim|leigod|huorong|"
    r"mapgis|cadreader|omap|ircollect|杀毒|微信|腾讯会议)", re.I,
)


def load_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def is_standard(path):
    if not path:
        return True
    p = path.strip('"').lower()
    return p.startswith(STANDARD_PREFIXES)


def proc_map(live_dir):
    procs = load_csv(os.path.join(live_dir, "Processes.csv"))
    by_pid = {}
    for r in procs:
        by_pid[r.get("pid", "")] = r
    return procs, by_pid


def cmd_processes(live_dir, out, _args):
    procs, _ = proc_map(live_dir)
    rows = []
    for r in procs:
        img = (r.get("image_path") or "").strip('"')
        name = (r.get("executable") or "").lower()
        if name in ("", "system", "registry", "memory compression", "secure system", "[system process]"):
            continue
        cl = r.get("command_line") or ""
        odd_path = img and not is_standard(img)
        lolbin = bool(cl and cl not in ("unavailable",) and LOLBIN.search(cl))
        bait = bool(img and BAIT_DIRS.search(img) and not KNOWN_APP_MARKERS.search(img))
        if odd_path or lolbin or bait:
            reason = []
            if odd_path: reason.append("non-standard-path")
            if lolbin: reason.append("lolbin-cmdline")
            if bait: reason.append("app-dir-unusual-resident")
            rows.append({"reason": reason, "pid": r.get("pid"), "ppid": r.get("parent_pid"),
                         "name": r.get("executable"), "path": img,
                         "created": r.get("created_china") or r.get("created_utc"),
                         "cmdline": (cl or "")[:400]})
    rows.sort(key=lambda x: (len(x["reason"]), x["pid"]))
    with open_new(os.path.join(out, "process_hits.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"processes_total": len(procs), "hits": len(rows)}


def cmd_network(live_dir, out, _args):
    _procs, by_pid = proc_map(live_dir)
    net = load_csv(os.path.join(live_dir, "Network.csv"))
    rows = []
    for r in net:
        pid = r.get("pid", "")
        proc = by_pid.get(pid, {})
        rows.append({
            "state": r.get("state"), "local": f"{r.get('local_address')}:{r.get('local_port')}",
            "remote": f"{r.get('remote_address')}:{r.get('remote_port')}", "pid": pid,
            "process": proc.get("executable", "?"), "path": (proc.get("image_path") or "")[:200],
        })
    est = [r for r in rows if (r["state"] or "").upper() == "ESTABLISHED" and not r["local"].startswith("127.0.0.1") and not r["local"].startswith("[::1]")]
    unknown = [r for r in est if r["process"] in ("?", "")]
    with open_new(os.path.join(out, "network_established.jsonl")) as f:
        for r in est:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"network_rows": len(net), "established_external": len(est), "pid_unresolved": len(unknown)}


def cmd_services(live_dir, out, _args):
    svcs = load_csv(os.path.join(live_dir, "Services.csv"))
    rows = []
    for r in svcs:
        path = (r.get("binary_path") or "").strip('"')
        if path and not is_standard(path):
            rows.append({"state": r.get("state"), "start": r.get("start_type"),
                         "name": r.get("service_name"), "display": r.get("display_name"),
                         "pid": r.get("pid"), "account": r.get("account_name"), "path": path})
    with open_new(os.path.join(out, "service_hits.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"services_total": len(svcs), "non_standard_path": len(rows)}


MODULE_SWEEP = re.compile(
    r"(\\temp\\|\\desktop\\|\\downloads\\|\\users\\public\\"
    r"|\\appdata\\(roaming|local|locallow)\\(?!microsoft\\|tencent\\|adobe\\|baidu\\|sogou\\|kingsoft\\|sangfor\\|nvidia\\|google\\|autodesk\\)"
    r"|\\programdata\\(?!microsoft\\|adobe\\|nvidia\\|package cache\\|activision\\|autodesk\\|sangfor\\|usoprivate\\|usoshared\\|regid\\|ssh\\|packages\\|windows\\)"
    r"|\\google\\chrome\\application\\|\\microsoft\\edge\\application\\)",
    re.I,
)


def cmd_modules(live_dir, out, args):
    loaded = {}
    with open(os.path.join(live_dir, "ProcessModules.jsonl"), encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except Exception:
                continue
            p = rec.get("reported_path") or ""
            if p and MODULE_SWEEP.search(p):
                loaded.setdefault(p.lower(), {"path": p, "pids": set()})
                loaded[p.lower()]["pids"].add(str(rec.get("pid")))
    hashes = {}
    with open(os.path.join(live_dir, "ModuleFiles.jsonl"), encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                rec = json.loads(line)
            except Exception:
                continue
            p = (rec.get("reported_path") or "").lower()
            if p in loaded:
                hashes[p] = {"sha1": rec.get("module_file_sha1"), "size": rec.get("file_size"),
                             "last_write": rec.get("last_write_time")}
    rows = []
    for k, v in loaded.items():
        h = hashes.get(k, {})
        rows.append({"path": v["path"], "sha1": h.get("sha1"), "size": h.get("size"),
                     "last_write": h.get("last_write"), "loaded_by_pids": sorted(v["pids"])[:12],
                     "pid_count": len(v["pids"])})
    rows.sort(key=lambda r: -(r["pid_count"]))
    with open_new(os.path.join(out, "module_hits.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    verdict = None
    if args.hash_lookup:
        shas = sorted({r["sha1"] for r in rows if r["sha1"]})
        if shas:
            try:
                res = subprocess.run(["vtsc"], input="\n".join(shas) + "\n",
                                     capture_output=True, text=True, timeout=300)
                verdict = res.stdout
                with open_new(os.path.join(out, "vt_lookup.txt")) as f:
                    f.write(verdict)
            except FileNotFoundError:
                verdict = "vtsc not found on PATH; hashes are in module_hits.jsonl"
            except subprocess.TimeoutExpired:
                verdict = "vtsc timed out; hashes are in module_hits.jsonl"
    return {"unique_suspicious_modules": len(rows), "vt": verdict}


COMMANDS = {
    "processes": cmd_processes,
    "network": cmd_network,
    "services": cmd_services,
    "modules": cmd_modules,
}


def cmd_summary(live_dir, out, args):
    summary = {}
    for name in ("processes", "network", "services", "modules"):
        summary[name] = COMMANDS[name](live_dir, out, args)
    return summary


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=(*COMMANDS, "summary"))
    ap.add_argument("live_dir", help="Evidence/<level>/Live directory")
    ap.add_argument("--output", required=True)
    ap.add_argument("--hash-lookup", action="store_true",
                    help="query vtsc for unique suspicious module SHA1s (modules/summary only)")
    args = ap.parse_args()
    live_dir = os.path.abspath(args.live_dir)
    if not os.path.isfile(os.path.join(live_dir, "Processes.csv")):
        sys.exit(f"Processes.csv not found under {live_dir}; pass the Live directory")
    out = output_dir(args.output, [live_dir])
    fn = cmd_summary if args.command == "summary" else COMMANDS[args.command]
    summary = fn(live_dir, out, args)
    write_json(os.path.join(out, "live_triage_summary.json"), summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
