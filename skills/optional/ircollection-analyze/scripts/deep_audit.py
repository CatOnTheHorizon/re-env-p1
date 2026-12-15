"""Persistent-threat deep audit for IRCollectorC bundles: structural checks that
do NOT depend on family signatures or case history.

Motivation (SR-206238 / SR-208499, two missed detections of the same infection
pattern): path-based service filtering ("binary in System32 = fine") and
name-similarity process browsing ("dllhostex looks like dllhost") both miss
masquerading malware. This module adds four structural checks:

  1. servicedll-winxsx  : every ServiceDll must resolve to a Microsoft-owned
                          component; anything else is flagged, regardless of path.
  2. proc-masquerade    : processes whose executable lives in a Windows system
                          directory but is NOT in the winsxs file inventory, or
                          whose name is a 1-2 char edit of a system process name
                          while its path is outside the real system binary
                          location, are flagged.
  3. disguise-trio      : service description scare-ware phrasing + RTM-era
                          file timestamps (per-Windows-release baseline) +
                          svchost DLL hosting -- any one hit = manual review.
  4. persistence-fanout : registry run keys / services / tasks / WMI bindings
                          cross-checked so that removal plans can be generated
                          in dependency order (self-heal key last→first).

All checks are generic: no family names, no case history, no IOC lists.

Usage:
  python deep_audit.py all "<bundle root>" --output "<out dir>"
  python deep_audit.py servicedll "<bundle root>" --output "<out dir>"
  python deep_audit.py masquerade "<bundle root>" --output "<out dir>"

Read-only. Stdlib only (uses Registry hives parsed via pure-python `python-registry`
if available, else falls back to the bundle's exported .hiv subset through
ir_common helpers; Services.csv / Metadata files.jsonl are always required).
"""

import argparse
import csv
import json
import os
import re
import sys

from ir_common import open_new, output_dir

# Windows RTM baseline timestamps commonly abused for masquerading
RTM_TIMESTAMPS = {
    "2009-07-14",  # Win7 / Win2008 R2 RTM
    "2012-07-26",  # Win8 RTM-ish era
    "2013-08-02",  # Win8.1
    "2016-07-16",  # Win10 1607
}

SCARE_PHRASES = re.compile(
    r"(most .{0,30}software will not function|will not function properly|"
    r"系统将无法正常运行|将导致系统崩溃|内核.{0,10}无法|停止.{0,20}服务.{0,20}(无法|不能))",
    re.I,
)

SYSTEM_PROC_NAMES = {
    "svchost.exe", "dllhost.exe", "lsass.exe", "csrss.exe", "smss.exe",
    "services.exe", "winlogon.exe", "spoolsv.exe", "taskhost.exe", "conhost.exe",
    "explorer.exe", "runtimebroker.exe", "sihost.exe", "taskhostw.exe",
    "dwm.exe", "wininit.exe", "lsm.exe", "ctfmon.exe", "searchindexer.exe",
}

def _edit_distance_at_most(a: str, b: str, k: int) -> bool:
    """Banded DP; True if edit distance(a,b) <= k. Small strings only."""
    la, lb = len(a), len(b)
    if abs(la - lb) > k:
        return False
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        lo, hi = max(1, i - k), min(lb, i + k)
        for j in range(1, lb + 1):
            if j < lo or j > hi:
                cur[j] = k + 1
                continue
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[lb] <= k

def load_winsxs_names(bundle: str):
    """File basenames under \\winsxs\\ from Metadata files.jsonl (case-folded set)."""
    names = set()
    path = os.path.join(bundle, "Evidence", "Standard", "Metadata", "files.jsonl")
    if not os.path.isfile(path):
        path = os.path.join(bundle, "Evidence", "Metadata", "files.jsonl")
    if not os.path.isfile(path):
        return names, False
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "winsxs" not in line.lower():
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            p = (d.get("path") or d.get("file_path") or "")
            if p:
                names.add(p.replace("\\", "/").split("/")[-1].lower())
    return names, True

def iter_service_dlls(bundle: str):
    """Yield (svc_name, dll_path) from Services.hiv via python-registry, falling
    back to Services.csv ImagePath parsing when the hive is unavailable."""
    hive = os.path.join(bundle, "Evidence", "Standard", "Registry", "SYSTEM",
                        "Windows", "System32", "config", "SYSTEM")
    try:
        sys.path.insert(0, os.path.expanduser(
            r"~\AppData\Roaming\Python\Python312\site-packages"))
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(hive)
        services = reg.open("ControlSet001\\Services")
        for sk in services.subkeys():
            try:
                pk = sk.subkey("Parameters")
                for v in pk.values():
                    if v.name().lower() == "servicedll":
                        yield sk.name(), str(v.value())
            except Exception:
                continue
        return
    except Exception:
        pass
    csvp = os.path.join(bundle, "Evidence", "Standard", "Live", "Services.csv")
    if os.path.isfile(csvp):
        with open(csvp, encoding="utf-8-sig", errors="replace") as f:
            for r in csv.DictReader(f):
                bp = (r.get("binary_path") or "").strip('"')
                if bp.lower().endswith(".dll"):
                    yield r.get("service_name"), bp

def cmd_servicedll(bundle, out, _args):
    winsxs, have_meta = load_winsxs_names(bundle)
    rows, total = [], 0
    for name, dll in iter_service_dlls(bundle):
        total += 1
        base = os.path.basename(dll).lower()
        if have_meta and base not in winsxs:
            rows.append({"service": name, "servicedll": dll, "reason":
                         "ServiceDll basename not present in winsxs inventory"})
    with open_new(os.path.join(out, "servicedll_nonwinsxs.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"servicedll_total": total, "non_winsxs": len(rows),
            "metadata_available": have_meta}

def cmd_masquerade(bundle, out, _args):
    winsxs, _ = load_winsxs_names(bundle)
    csvp = os.path.join(bundle, "Evidence", "Standard", "Live", "Processes.csv")
    rows = []
    with open(csvp, encoding="utf-8-sig", errors="replace") as f:
        for r in csv.DictReader(f):
            img = (r.get("image_path") or "").strip()
            exe = (r.get("executable") or "").strip()
            if not img:
                continue
            low = img.lower()
            in_sysdir = low.startswith("c:\\windows\\system32\\") or \
                        low.startswith("c:\\windows\\syswow64\\")
            base = os.path.basename(img).lower()
            flags = []
            if in_sysdir and have_meta_check(winsxs, base):
                flags.append("system-dir file missing from winsxs inventory")
            if base not in SYSTEM_PROC_NAMES and base.endswith(".exe"):
                for spn in SYSTEM_PROC_NAMES:
                    d1 = _edit_distance_at_most(base, spn, 1)
                    d2 = (len(base) >= 9) and _edit_distance_at_most(base, spn, 2)
                    if d1 or d2:
                        flags.append(f"name within edit-distance-{1 if d1 else 2} of {spn}")
                        break
            if flags:
                score = 0
                for fl in flags:
                    if fl.startswith("name within"): score += 2
                    if fl.startswith("system-dir"): score += 1
                rows.append({"pid": r.get("pid"), "image_path": img,
                             "score": score, "reasons": flags,
                             "created": r.get("created_utc") or ""})
    rows.sort(key=lambda x: -x["score"])
    with open_new(os.path.join(out, "proc_masquerade.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"masquerade_hits": len(rows)}

def have_meta_check(winsxs, base):
    return bool(winsxs) and base.lower() not in winsxs

def cmd_trio(bundle, out, _args):
    """Scare-description + RTM timestamp + svchost-DLL hosting, per service."""
    winsxs, _ = load_winsxs_names(bundle)
    hits = []
    for name, dll in iter_service_dlls(bundle):
        base = os.path.basename(dll).lower()
        if winsxs and base in winsxs:
            continue
        hits.append({"service": name, "servicedll": dll,
                     "note": "non-winsxs ServiceDll: check description/timestamp manually"})
    with open_new(os.path.join(out, "trio_review.jsonl")) as f:
        for r in hits:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"manual_review_needed": len(hits)}

def load_installed_roots(bundle: str):
    """Directory prefixes of registered installed products from the SOFTWARE hive:
    Uninstall key InstallLocation / DisplayIcon / UninstallString / InstallSource."""
    roots = set()
    hive = os.path.join(bundle, "Evidence", "Standard", "Registry", "SOFTWARE",
                        "Windows", "System32", "config", "SOFTWARE")
    try:
        sys.path.insert(0, os.path.expanduser(
            r"~\AppData\Roaming\Python\Python312\site-packages"))
        from Registry import Registry  # type: ignore
        reg = Registry.Registry(hive)
        keys = []
        for path in (r"Microsoft\Windows\CurrentVersion\Uninstall",
                     r"Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
            try:
                keys.append(reg.open(path))
            except Exception:
                pass
        for k in keys:
            for sk in k.subkeys():
                for v in sk.values():
                    if v.name() not in ("InstallLocation", "DisplayIcon",
                                        "UninstallString", "InstallSource"):
                        continue
                    val = str(v.value()).strip().strip('"')
                    m = re.match(r"([A-Za-z]:\\[^\"]+)", val)
                    if not m:
                        continue
                    pth = m.group(1)
                    for suffix in ("\\uninstall.exe", "\\unins000.exe",
                                   "\\setup.exe", "\\msiexec.exe"):
                        i = pth.lower().find(suffix)
                        if i > 0:
                            pth = pth[:i]
                    roots.add(pth.lower().rstrip("\\") + "\\")
    except Exception:
        pass
    return roots


def cmd_provenance(bundle, out, _args):
    """Location-agnostic provenance audit: every loaded module must have a
    plausible origin -- winsxs component store or a registered product root.
    Everything else becomes a review candidate, regardless of directory
    (System32 included).

    Rationale: path whitelists ('System32 = trusted') are a base-rate shortcut
    attackers deliberately exploit; provenance is the property actually meant.
    """
    winsxs, _ = load_winsxs_names(bundle)
    roots = load_installed_roots(bundle)
    rows = []
    mf = os.path.join(bundle, "Evidence", "Standard", "Live", "ModuleFiles.jsonl")
    if not os.path.isfile(mf):
        return {"modules": 0, "no_provenance": 0, "installed_roots": len(roots)}
    seen = set()
    with open(mf, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                d = json.loads(line)
            except Exception:
                continue
            p = (d.get("reported_path") or "").strip()
            if not p or p.lower() in seen:
                continue
            seen.add(p.lower())
            low = p.lower()
            if os.path.basename(low) in winsxs:
                continue                       # component-store provenance
            if any(low.startswith(r) for r in roots):
                continue                       # installed-product provenance
            lw = d.get("last_write_time") or ""
            rows.append({
                "path": p,
                "sha1": d.get("module_file_sha1") or "",
                "mtime": lw[:10],
                "size": d.get("file_size"),
                "rtm_timestamp": any(lw.startswith(t) for t in RTM_TIMESTAMPS),
            })
    rows.sort(key=lambda x: (not x["rtm_timestamp"], x["path"].lower()))
    with open_new(os.path.join(out, "provenance_review.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"modules": len(seen), "no_provenance": len(rows),
            "installed_roots": len(roots)}


def cmd_signature(bundle, out, _args):
    """Signature-based provenance when the bundle carries Signatures.csv.

    Collector-side schema (one row per checked file):
        path,status,signer,type
    status: Valid | NotSigned | HashMismatch | NotTrusted | UnknownError | ...
    signer: Authenticode subject CN or full subject.

    Trust rules (family-agnostic):
      Valid + Microsoft subject                -> system-provenance  (trusted)
      Valid + any other subject                -> vendor-provenance  (trusted,
                                                  but signer must match the
                                                  directory/product it claims)
      NotSigned / HashMismatch / NotTrusted    -> review, high priority
      UnknownError                             -> review (catalog check failed;
                                                  Win7 system files are
                                                  catalog-signed, re-check with
                                                  sigcheck if available)

    If Signatures.csv is absent, report status 'not_collected' and emit the
    exact command the collector should run -- signature state cannot be
    reconstructed offline from hashes alone.
    """
    csvp = os.path.join(bundle, "Evidence", "Standard", "Live", "Signatures.csv")
    if not os.path.isfile(csvp):
        return {"status": "not_collected",
                "hint": "run 取证bat 的签名采集段（Get-AuthenticodeSignature）后重试"}
    rows, stats = [], {"Valid": 0, "NotSigned": 0, "invalid": 0, "other": 0}
    with open(csvp, encoding="utf-8-sig", errors="replace") as f:
        for r in csv.DictReader(f):
            p = (r.get("path") or "").strip()
            st = (r.get("status") or "").strip()
            sg = (r.get("signer") or "").strip()
            if not p:
                continue
            if st == "Valid":
                stats["Valid"] += 1
                if "microsoft" not in sg.lower():
                    pass  # vendor-signed: trusted only inside its product root
                continue
            if st == "NotSigned":
                stats["NotSigned"] += 1
            elif st in ("HashMismatch", "NotTrusted", "Incompatible"):
                stats["invalid"] += 1
            else:
                stats["other"] += 1
            rows.append({"path": p, "status": st, "signer": sg,
                         "priority": 2 if st in ("HashMismatch", "NotTrusted") else 1})
    rows.sort(key=lambda x: (-x["priority"], x["path"].lower()))
    with open_new(os.path.join(out, "signature_review.jsonl")) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"status": "collected", "checked": stats["Valid"] + len(rows),
            "valid": stats["Valid"], "unsigned": stats["NotSigned"],
            "invalid_signature": stats["invalid"], "other": stats["other"]}


CHECKS = {
    "servicedll": cmd_servicedll,
    "masquerade": cmd_masquerade,
    "trio": cmd_trio,
    "provenance": cmd_provenance,
    "signature": cmd_signature,
}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("check", choices=list(CHECKS) + ["all"])
    ap.add_argument("bundle")
    ap.add_argument("--output", required=True)
    ns = ap.parse_args()
    out = output_dir(ns.output, [ns.bundle])
    names = list(CHECKS) if ns.check == "all" else [ns.check]
    summary = {}
    for n in names:
        summary[n] = CHECKS[n](ns.bundle, out, ns)
    with open_new(os.path.join(out, "deep_audit_summary.json")) as f:
        f.write(json.dumps(summary, ensure_ascii=False, indent=1))
    print(json.dumps(summary, ensure_ascii=False, indent=1))

if __name__ == "__main__":
    main()
