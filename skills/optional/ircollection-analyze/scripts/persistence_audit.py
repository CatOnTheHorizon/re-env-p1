"""Persistence-focused audit of IRCollectorC evidence. Read-only. Stdlib only.

Subcommands:
  tasks       Walk Persistence/ScheduledTasks (INCLUDING \\Microsoft\\ subtrees),
              decode task XML (UTF-16 or UTF-8), flag masquerade signals:
                - task under a Microsoft folder whose Command is outside \\Windows\\
                - name collisions/double-space lookalikes of well-known products
                - BootTrigger / SYSTEM (S-1-5-18) / RunLevel HighestAvailable /
                  MultipleInstancesPolicy Parallel combination
                - command filenames that do not match the product they imitate
  defhist     Decode Windows Defender DetectionHistory blobs (Evidence/Defender)
  wmi         Scan WMI repository OBJECTS.DATA for consumer/subscription strings
  usbstor     List USB device history by streaming UTF-16 name strings from USBSTOR.hiv
  metadata    Stream Metadata/files.jsonl for keyword hits with time window
              (locates dropper clusters like vulkan-1.bin next to a known loader)

Usage:
  python persistence_audit.py tasks "<bundle root>" --output "<out>"
  python persistence_audit.py metadata "<bundle root>" --output "<out>" \
      --term NSecRpter --term vulkan --since '2026-09-01T00:00:00+08:00'
"""

import argparse
import json
import os
import re
import sys

from ir_common import open_new, output_dir, write_json

SYSTEM_SIDS = {"S-1-5-18", "S-1-5-19", "S-1-5-20"}

IMPERSONATED_NAMES = {
    "chrome": re.compile(r"chrome", re.I),
    "edge": re.compile(r"edge", re.I),
    "nvidia/intel/vulkan helpers": re.compile(r"nvidia|intel|vulkan|realtek|geforce", re.I),
}

ENV_MAP = [
    ("%systemroot%", "c:\\windows"), ("%windir%", "c:\\windows"),
    ("%programfiles(x86)%", "c:\\program files (x86)"), ("%programfiles%", "c:\\program files"),
    ("%programdata%", "c:\\programdata"),
]


def expand_env(cl):
    low = cl.lower()
    for var, val in ENV_MAP:
        low = low.replace(var, val)
    return low


def exe_basename(cl):
    # handles quoted paths with spaces: take basename of first .exe-ish token
    m = re.search(r"[A-Za-z]:\\[^\">]*?([A-Za-z0-9_\-\. ]+\.exe)", cl, re.I)
    if m:
        return m.group(1).strip()
    m = re.search(r"([A-Za-z0-9_\-\.]+\.exe)", cl, re.I)
    return m.group(1) if m else ""


def iter_task_files(bundle):
    root = None
    for cand in ("Evidence/Standard/Persistence/ScheduledTasks", "Persistence/ScheduledTasks"):
        p = os.path.join(bundle, *cand.split("/"))
        if os.path.isdir(p):
            root = p
            break
    if not root:
        return
    for dirpath, _dirs, files in os.walk(root):
        for fn in files:
            yield os.path.join(dirpath, fn), os.path.relpath(os.path.join(dirpath, fn), root)


def decode_task(path):
    data = open(path, "rb").read()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("utf-16-le", errors="replace")


def cmd_tasks(bundle, out, _args):
    flags_total = 0
    rows = []
    for full, rel in iter_task_files(bundle):
        try:
            text = decode_task(full)
        except Exception as e:
            rows.append({"task": rel, "error": str(e)})
            continue
        if "<Task" not in text:
            continue
        folder = os.path.dirname(rel).replace("\\", "/")
        under_ms = "/microsoft/" in folder.lower()
        name = os.path.basename(rel)
        cmds = [c.strip() for c in re.findall(r"<Command>(.*?)</Command>", text, re.S) if c.strip()]
        uid = re.search(r"<UserId>(.*?)</UserId>", text)
        runlevel = re.search(r"<RunLevel>(.*?)</RunLevel>", text)
        mip = re.search(r"<MultipleInstancesPolicy>(.*?)</MultipleInstancesPolicy>", text)
        triggers = re.findall(r"<(BootTrigger|LogonTrigger|TimeTrigger|CalendarTrigger|EventTrigger)", text)
        hidden = re.search(r"<Hidden>true</Hidden>", text)

        signals = []
        for c in cmds:
            cl = expand_env(c.lower())
            if under_ms and not cl.startswith(('"c:\\windows', "c:\\windows", '"c:\\program files', "c:\\program files")):
                signals.append(f"ms-folder-non-windows-command: {c[:160]}")
            base = exe_basename(c)
            for product, pat in IMPERSONATED_NAMES.items():
                if pat.search(name) and base and not pat.search(base):
                    signals.append(f"name-impersonation({product}): task='{name}' cmd='{base}'")
                    break
        if "  " in name:
            signals.append(f"double-space-name: '{name}'")
        is_system = bool(uid and uid.group(1) in SYSTEM_SIDS)
        if "BootTrigger" in triggers and is_system:
            signals.append(f"boot-as-SYSTEM uid={uid.group(1)}")
        if mip and mip.group(1) == "Parallel" and "BootTrigger" in triggers and is_system:
            signals.append("parallel-instances-on-boot")
        row = {"task": rel, "under_microsoft_folder": under_ms, "commands": cmds,
               "userid": uid.group(1) if uid else None,
               "runlevel": runlevel.group(1) if runlevel else None,
               "instances": mip.group(1) if mip else None, "triggers": triggers,
               "hidden": bool(hidden), "signals": signals}
        rows.append(row)
        flags_total += len(signals)
    rows.sort(key=lambda r: -len(r.get("signals", [])))
    with open_new(os.path.join(out, "task_audit.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    flagged = [r for r in rows if r.get("signals")]
    return {"tasks_total": len(rows), "flagged_tasks": len(flagged), "signals_total": flags_total,
            "flagged": [{"task": r["task"], "signals": r["signals"]} for r in flagged[:20]]}


def cmd_defhist(bundle, out, _args):
    roots = []
    for cand in ("Evidence/Standard/Defender", "Evidence/Defender", "Defender"):
        p = os.path.join(bundle, *cand.split("/"))
        if os.path.isdir(p):
            roots.append(p)
    rows = []
    for root in roots:
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                full = os.path.join(dirpath, fn)
                if os.path.getsize(full) == 0 or fn.lower().endswith((".hiv", ".evtx")):
                    continue
                try:
                    data = open(full, "rb").read()
                except Exception:
                    continue
                s16 = data.decode("utf-16-le", errors="ignore")
                strings = re.findall(r"[\x20-\x7e\u4e00-\u9fff]{6,}", s16)
                keep = []
                for s in strings:
                    if len(s) > 300 or s.startswith("ThreatTracking") or s == "Magic.Version:1.2":
                        continue
                    if re.search(r"(:\\|\\\\|PUA:|Trojan:|Worm:|Virus:|Ransom|Backdoor|Spyware|Behav", s, re.I):
                        keep.append(s)
                if keep:
                    rows.append({"file": fn, "findings": keep[:40]})
    with open_new(os.path.join(out, "defender_detection_history.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"detection_files": len(rows)}


WMI_KEYWORDS = [b"CommandLineEventConsumer", b"ActiveScriptEventConsumer",
                b"__FilterToConsumerBinding", b"ScriptText", b"CommandLineTemplate",
                b"ScriptingEngine"]


def cmd_wmi(bundle, out, _args):
    hits = []
    for dirpath, _dirs, files in os.walk(os.path.join(bundle, "Evidence")):
        for fn in files:
            if fn.upper() != "OBJECTS.DATA":
                continue
            full = os.path.join(dirpath, fn)
            data = open(full, "rb").read()
            for kw in WMI_KEYWORDS:
                idx = 0
                found = 0
                while found <= 5:
                    i = data.find(kw, idx)
                    if i < 0:
                        break
                    ctx = data[max(0, i - 120):i + 320]
                    txt = re.sub(rb"[^\x20-\x7e]", b".", ctx).decode("ascii", "replace")
                    # default class *definitions* contain the keyword too; require a
                    # binding-like or template-value context to surface
                    hits.append({"file": full, "keyword": kw.decode(), "offset": i, "context": txt[:400]})
                    idx = i + len(kw)
                    found += 1
    with open_new(os.path.join(out, "wmi_strings.jsonl")) as f:
        for r in hits:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"wmi_keyword_contexts": len(hits),
            "note": "class definitions also match; inspect bindings with Consumer.name= values"}


def cmd_usbstor(bundle, out, _args):
    hive = None
    for cand in ("Evidence/Standard/Registry/USBSTOR.hiv", "Evidence/Registry/USBSTOR.hiv",
                 "Registry/USBSTOR.hiv"):
        p = os.path.join(bundle, *cand.split("/"))
        if os.path.isfile(p):
            hive = p
            break
    if not hive:
        return {"usbstor": "hive not found (use artifact_search.py registry on full SYSTEM hive)"}
    data = open(hive, "rb").read()
    names = set()
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", data):
        s = m.group().decode("utf-16-le", "ignore")
        if re.search(r"(Disk&Ven_|USB Device|DataTraveler|Elements|Passport|SanDisk|Flash)", s, re.I):
            names.add(s)
    with open_new(os.path.join(out, "usbstor_devices.jsonl")) as f:
        for s in sorted(names):
            f.write(json.dumps({"device": s}, ensure_ascii=False) + "\n")
    return {"usb_devices": len(names)}


def cmd_metadata(bundle, out, args):
    path = None
    for cand in ("Evidence/Standard/Metadata/files.jsonl", "Evidence/Metadata/files.jsonl",
                 "Metadata/files.jsonl"):
        p = os.path.join(bundle, *cand.split("/"))
        if os.path.isfile(p):
            path = p
            break
    if not path:
        return {"metadata": "files.jsonl not found in this bundle"}
    terms = [t.lower() for t in (args.term or [])]
    since = args.since
    until = args.until
    examined = matched = bad = 0
    with open_new(os.path.join(out, "metadata_hits.jsonl")) as fo, \
         open(path, encoding="utf-8", errors="replace") as fi:
        for line in fi:
            examined += 1
            low = line.lower()
            if terms and not any(t in low for t in terms):
                continue
            try:
                rec = json.loads(line)
            except Exception:
                bad += 1
                continue
            times = [rec.get("creation_time"), rec.get("modified_time"), rec.get("access_time")]
            if since or until:
                def in_window(v):
                    if not v:
                        return False
                    if since and v < since:
                        return False
                    if until and v > until:
                        return False
                    return True
                if not any(in_window(t) for t in times):
                    continue
            fo.write(json.dumps(rec, ensure_ascii=False) + "\n")
            matched += 1
    return {"lines_examined": examined, "hits": matched, "bad_lines": bad,
            "note": "metadata only proves observed file entries; file body may not be collected"}


COMMANDS = {"tasks": cmd_tasks, "defhist": cmd_defhist, "wmi": cmd_wmi,
            "usbstor": cmd_usbstor, "metadata": cmd_metadata}


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=tuple(COMMANDS))
    ap.add_argument("bundle", help="IRCollection-*/ bundle root (contains case_info.json)")
    ap.add_argument("--output", required=True)
    ap.add_argument("--term", action="append", default=[], help="metadata keyword (repeatable, OR)")
    ap.add_argument("--since", default=None)
    ap.add_argument("--until", default=None)
    args = ap.parse_args()
    bundle = os.path.abspath(args.bundle)
    if not os.path.isfile(os.path.join(bundle, "case_info.json")):
        for entry in os.listdir(bundle):
            sub = os.path.join(bundle, entry)
            if os.path.isfile(os.path.join(sub, "case_info.json")):
                bundle = sub
                break
        else:
            sys.exit(f"case_info.json not found under {bundle}")
    out = output_dir(args.output, [bundle])
    summary = COMMANDS[args.command](bundle, out, args)
    write_json(os.path.join(out, f"persistence_audit_{args.command}_summary.json"), summary)
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
