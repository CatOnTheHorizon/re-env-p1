#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Mirror key artifacts from the running analysis guest to the host.

Purpose: after a detonation, copy the files/modules the sample produced (dropped
PEs, scripts, policy files, memory-region dumps, event/service exports) to the
host case directory with a SHA-256 manifest, so later organization/reporting does
not require booting the VM again.

Usage:
  python collect_artifacts.py --profile profiles/roningloader.json \
      --dest E:\\virus\\case\\202611\\RoningLoader-rehunt\\analysis\\artifacts\\host_mirror\\20261203

The guest must already be running the snapshot you want to collect from. This
script never boots, reverts or stops the VM.

Profile format (JSON):
{
  "name": "case-profile",
  "files": [
    "C:\\\\ProgramData\\\\Roning\\\\*",
    "C:\\\\Windows\\\\System32\\\\wow64log.dll"
  ],
  "commands": [
    {"name": "services_all",
     "cmd": "sc query type= service state= all > C:\\\\evidence\\\\_collect_services.txt 2>&1",
     "out": "C:\\\\evidence\\\\_collect_services.txt"}
  ],
  "skip_ext": [".pml", ".vmem", ".vmdk", ".vmss", ".vmsn"]
}
`files` entries are passed to `dir /s /b /a-d`, so a trailing \\* recurses.
Keep guest paths ASCII; command strings are run through cmd.exe.
"""
import argparse
import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from guest_session import GuestSession, EVID, VMX  # noqa: E402

BS = "\\"
LIST_BAT_G = EVID + BS + "_collect_list.bat"
LIST_OUT_G = EVID + BS + "_collect_list.txt"


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_list_bat(patterns):
    lines = ["@echo off"]
    for pat in patterns:
        lines.append(
            'for /f "delims=" %%F in (\'dir /s /b /a-d "' + pat + '" 2^>nul\') '
            "do echo %%~zF^|%%F"
        )
    return "\r\n".join(lines) + "\r\n"


def main():
    ap = argparse.ArgumentParser(description="Mirror guest artifacts to host with hashes")
    ap.add_argument("--profile", required=True, help="collection profile JSON")
    ap.add_argument("--dest", required=True, help="host destination directory")
    ap.add_argument("--max-file-mb", type=int, default=64, help="skip files larger than this")
    ap.add_argument("--dry-run", action="store_true", help="list only, pull nothing")
    args = ap.parse_args()

    with open(args.profile, encoding="utf-8-sig") as f:
        prof = json.load(f)
    patterns = prof.get("files", [])
    commands = prof.get("commands", [])
    skip_ext = set(x.lower() for x in prof.get("skip_ext", [".pml", ".vmem", ".vmdk", ".vmss", ".vmsn"]))
    skip_names = set(x.lower() for x in prof.get("skip_names", ["desktop.ini", "thumbs.db"]))
    max_bytes = args.max_file_mb * 1024 * 1024

    gs = GuestSession(log=log)
    if not gs.health_check():
        log("health check FAILED - is the guest running?")
        return 2

    # 1) list candidate files in guest
    bat = build_list_bat(patterns)
    local_bat = os.path.join(os.environ.get("TEMP", "."), "_collect_list.bat")
    with open(local_bat, "w", encoding="ascii", newline="") as f:
        f.write(bat)
    rc, msg = gs.push(local_bat, LIST_BAT_G)
    if rc != 0:
        log("push list bat failed: " + str(msg))
        return 3
    gs.cmd(LIST_BAT_G + " > " + LIST_OUT_G + " 2>&1 & exit /b 0", timeout=300)
    listing = gs.pull_text(LIST_OUT_G) or ""
    if not listing.strip():
        log("WARNING: guest file listing is empty")

    dest = os.path.abspath(args.dest)
    files_dir = os.path.join(dest, "files")
    entries, skipped, errors = [], [], []

    for line in listing.splitlines():
        line = line.strip().strip("\x00")
        if "|" not in line:
            continue
        size_s, guest = line.split("|", 1)
        try:
            size = int(size_s.strip())
        except ValueError:
            continue
        guest = guest.strip()
        if not guest or len(guest) < 4 or guest[1:3] != ":\\":
            continue
        ext = os.path.splitext(guest)[1].lower()
        rel = guest.replace(":", "").lstrip(BS).replace(BS, "/")
        host = os.path.join(files_dir, rel)
        record = {"guest_path": guest, "size": size}
        if os.path.basename(guest).lower() in skip_names:
            skipped.append(dict(record, reason="name"))
            continue
        if ext in skip_ext:
            skipped.append(dict(record, reason="extension"))
            continue
        if size > max_bytes:
            skipped.append(dict(record, reason=f">{args.max_file_mb}MB"))
            continue
        if args.dry_run:
            print(f"  {size:>10}  {guest}")
            continue
        os.makedirs(os.path.dirname(host), exist_ok=True)
        rc, msg = gs.pull(guest, host, timeout=900)
        if rc != 0 or not os.path.exists(host):
            errors.append(dict(record, error=str(msg)[:200]))
            log(f"FAIL pull {guest}: {msg}")
            continue
        entries.append({
            "guest_path": guest,
            "host_path": os.path.relpath(host, dest).replace(BS, "/"),
            "size": os.path.getsize(host),
            "sha256": sha256(host),
        })
        log(f"pull {guest} ({os.path.getsize(host)//1024} KB)")

    if args.dry_run:
        log(f"dry-run: {len(skipped)} skipped, no files pulled, commands not run")
        return 0

    # 2) run export commands (service list, event log, registry dumps ...)
    cmd_entries = []
    for c in commands:
        name = c.get("name") or os.path.splitext(os.path.basename(c.get("out", "")))[0]
        guest_out = c.get("out")
        if not guest_out:
            continue
        gs.cmd(c["cmd"] + " & exit /b 0", timeout=300)
        local_out = os.path.join(dest, "commands", name + os.path.splitext(guest_out)[1])
        os.makedirs(os.path.dirname(local_out), exist_ok=True)
        rc, msg = gs.pull(guest_out, local_out, timeout=600)
        if rc != 0 or not os.path.exists(local_out):
            errors.append({"command": name, "error": str(msg)[:200]})
            log(f"FAIL command export {name}: {msg}")
            continue
        cmd_entries.append({
            "name": name,
            "guest_path": guest_out,
            "host_path": os.path.relpath(local_out, dest).replace(BS, "/"),
            "size": os.path.getsize(local_out),
            "sha256": sha256(local_out),
        })
        log(f"export {name} ({os.path.getsize(local_out)//1024} KB)")

    # 3) manifest
    manifest = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "vmx": VMX,
        "profile": os.path.abspath(args.profile),
        "profile_name": prof.get("name", ""),
        "patterns": patterns,
        "max_file_mb": args.max_file_mb,
        "entries": entries,
        "commands": cmd_entries,
        "skipped": skipped,
        "errors": errors,
    }
    os.makedirs(dest, exist_ok=True)
    mpath = os.path.join(dest, "manifest.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    log(f"manifest: {mpath}")
    log(f"done: {len(entries)} files, {len(cmd_entries)} exports, "
        f"{len(skipped)} skipped, {len(errors)} errors")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
