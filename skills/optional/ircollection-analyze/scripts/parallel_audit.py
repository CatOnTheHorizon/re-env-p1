"""Parallel first-pass audit for IRCollectorC bundles.

Runs every independent evidence sweep concurrently instead of serially, and
merges the results into a single ranked report.  The point: structural checks,
history lookup, hash reputation and module sweeps have no ordering dependency
between them, so they should never be executed one-after-another on the
critical path.

Tasks (all concurrent, per-task timeout, failure-isolated):
  servicedll     deep_audit servicedll      (ServiceDll winsxs check)
  masquerade     deep_audit masquerade      (system-proc name/path check)
  trio           deep_audit trio            (non-winsxs service DLL review)
  live           live_triage summary        (paths/LOLBin/modules)
  tasks          persistence_audit tasks    (scheduled tasks XML)
  vtsc           hash every flagged path → vtsc batch lookup
  history        grep ai-brain cases for service/dir names found in THIS bundle
                 (family names are derived from evidence, not supplied by the
                  analyst, so the lookup stays generic)

Usage:
  python parallel_audit.py "<bundle root>" --output "<out dir>" [--no-vtsc]

Outputs: report.md (ranked), merged.json, and each task's raw files.
Stdlib only; vtsc optional (skipped cleanly if absent).
"""

import argparse
import concurrent.futures as cf
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from ir_common import open_new, output_dir  # noqa: E402

AI_BRAIN = os.path.expanduser("~/ai-brain")


def _run(cmd, timeout=180):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except Exception as e:  # timeout / missing binary
        return -1, "", str(e)


def task_deep(check, bundle, out):
    code, so, se = _run([sys.executable, "-X", "utf8",
                         os.path.join(HERE, "deep_audit.py"), check, bundle,
                         "--output", os.path.join(out, "_deep_" + check)])
    return {"task": check, "code": code, "stdout": so[-2000:], "stderr": se[-1000:]}


def task_live(bundle, out):
    code, so, se = _run([sys.executable, "-X", "utf8",
                         os.path.join(HERE, "live_triage.py"), "summary",
                         os.path.join(bundle, "Evidence", "Standard", "Live"),
                         "--output", os.path.join(out, "_live")])
    return {"task": "live", "code": code, "stdout": so[-2000:], "stderr": se[-1000:]}


def task_tasks(bundle, out):
    code, so, se = _run([sys.executable, "-X", "utf8",
                         os.path.join(HERE, "persistence_audit.py"), "tasks",
                         bundle, "--output", os.path.join(out, "_tasks")])
    return {"task": "tasks", "code": code, "stdout": so[-2000:], "stderr": se[-1000:]}


def _flagged_paths(out):
    """Collect image paths + service DLLs the structural checks flagged."""
    paths = set()
    for name in ("proc_masquerade.jsonl", "servicedll_nonwinsxs.jsonl",
                 "trio_review.jsonl"):
        p = os.path.join(out, "_deep_all", name)
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                v = d.get("image_path") or d.get("servicedll")
                if v:
                    paths.add(v.replace("\\\\", "\\"))
    return paths


def task_vtsc(bundle, out, enabled=True):
    if not enabled:
        return {"task": "vtsc", "code": 0, "skipped": True}
    # Derive hashes from the bundle's own ModuleFiles.jsonl (loaded-module SHA1s)
    hashes = {}
    mf = os.path.join(bundle, "Evidence", "Standard", "Live", "ModuleFiles.jsonl")
    wanted = _flagged_paths(out)
    if os.path.isfile(mf) and wanted:
        wl = {w.lower() for w in wanted}
        with open(mf, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                rp = (d.get("reported_path") or "").lower()
                h = d.get("module_file_sha1") or ""
                if h and rp in wl:
                    hashes[rp] = h
    if not hashes:
        return {"task": "vtsc", "code": 0, "note": "no flagged modules with SHA1"}
    inp = "\n".join(sorted(set(hashes.values()))) + "\n"
    try:
        r = subprocess.run(["vtsc"], input=inp, capture_output=True,
                           text=True, timeout=180)
        verdicts = {}
        for line in r.stdout.splitlines():
            parts = line.split(":")
            if len(parts) >= 2:
                verdicts[parts[0]] = parts[1]
    except Exception as e:
        return {"task": "vtsc", "code": -1, "error": str(e)[:200]}
    rows = [{"path": p, "sha1": h, "vtsc": verdicts.get(h, "?")}
            for p, h in hashes.items()]
    rows.sort(key=lambda x: x["vtsc"])
    with open_new(os.path.join(out, "vtsc_flagged.jsonl")) as f:
        for r_ in rows:
            f.write(json.dumps(r_, ensure_ascii=False) + "\n")
    return {"task": "vtsc", "code": 0, "checked": len(rows)}


def _camel_tokens(name: str):
    """FunctionProtocolHelper -> {functionprotocol, protocol}; generic words dropped."""
    words = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+", name)
    out = set()
    if len(words) >= 2:
        out.add("".join(words[:2]).lower())          # compound form only: distinctive
    elif len(words) == 1 and len(words[0]) >= 7:
        out.add(words[0].lower())                     # single long word (e.g. dllhostex)
    return {t for t in out if len(t) >= 7}


def task_history(bundle, out):
    """Derive candidate tokens from THIS bundle's evidence, then scan ai-brain
    natively (no shell grep: portable across Git Bash / cmd).

    Tokens: CamelCase-derived names of non-winsxs ServiceDlls, non-winsxs
    executables flagged by the structural checks, and top-level directories that
    hold non-winsxs files under %windir%."""
    tokens = set()

    # 1) non-winsxs service DLL names
    p = os.path.join(out, "_deep_all", "servicedll_nonwinsxs.jsonl")
    if os.path.isfile(p):
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                base = os.path.basename(d.get("servicedll", "")).rsplit(".", 1)[0]
                tokens |= _camel_tokens(base)

    # 2) flagged process executables
    p = os.path.join(out, "_deep_all", "proc_masquerade.jsonl")
    if os.path.isfile(p):
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                if d.get("score", 0) >= 2:          # name-masquerade band only
                    base = os.path.basename(d.get("image_path", "")).rsplit(".", 1)[0]
                    tokens |= _camel_tokens(base)

    WIN_BUILTIN_DIRS = {
        "appcompat", "apppatch", "assembly", "boot", "branding", "catroot",
        "catroot2", "cursors", "debug", "diagnostics", "downloaded program files",
        "ehome", "fonts", "globalization", "help", "ime", "inf", "installer",
        "l2schemas", "logs", "media", "migration", "minidump", "microsoft.net",
        "msagent", "ntbackup", "offline web pages", "pchealth", "performance",
        "policydefinitions", "prefetch", "registration", "repair", "rescab",
        "rescab1", "rescab2", "rescab3", "rescache", "resources", "security",
        "serviceprofiles", "servicing", "shellnew", "softwaredistribution",
        "speech", "system", "system32", "syswow64", "temp", "tracing", "twain_32",
        "web", "winrm", "winsxs",
    }

    # 3) top-level %windir% dirs holding non-winsxs files
    md = os.path.join(bundle, "Evidence", "Standard", "Metadata", "files.jsonl")
    if os.path.isfile(md):
        seen_dirs = set()
        with open(md, encoding="utf-8", errors="replace") as f:
            for line in f:
                if "winsxs" in line.lower() or "windows" not in line.lower():
                    continue
                try:
                    _d = json.loads(line)
                except Exception:
                    continue
                _p = _d.get("path") or _d.get("file_path") or ""
                if not _p:
                    continue
                parts = _p.replace("/", "\\").split("\\")
                if len(parts) >= 3 and parts[0].lower() == "windows":
                    d0 = parts[1].lower()
                    if d0 in WIN_BUILTIN_DIRS:
                        continue
                    if d0 in seen_dirs or len(d0) < 8:
                        continue
                    seen_dirs.add(d0)
                    tokens.add(d0)
    tokens = {t for t in tokens if len(t) >= 7}

    # native scan: ai-brain cases + notes
    hits = []
    roots = [os.path.join(AI_BRAIN, "cases"), os.path.join(AI_BRAIN, "notes")]
    for tok in sorted(tokens):
        files = []
        for root in roots:
            if not os.path.isdir(root):
                continue
            for dp, _dn, fn in os.walk(root):
                for name in fn:
                    if not name.lower().endswith(".md"):
                        continue
                    fp = os.path.join(dp, name)
                    try:
                        text = open(fp, encoding="utf-8", errors="replace").read().lower()
                    except Exception:
                        continue
                    if tok in text:
                        files.append(fp)
                        if len(files) >= 5:
                            break
                if len(files) >= 5:
                    break
        if files:
            hits.append({"token": tok, "files": files})
    with open_new(os.path.join(out, "history_hits.json")) as f:
        f.write(json.dumps(hits, ensure_ascii=False, indent=1))
    return {"task": "history", "code": 0,
            "tokens": sorted(tokens), "hits": hits}


def build_report(out, results):
    lines = ["# Parallel first-pass audit", ""]
    for r in results:
        lines.append(f"## {r['task']}")
        if r.get("skipped"):
            lines.append("skipped")
        elif r.get("code", 0) != 0:
            lines.append(f"FAILED code={r.get('code')} {r.get('stderr','')[:300]}")
        else:
            lines.append(f"ok {r.get('stdout','').strip()[-500:]}")
        lines.append("")
    # ranked merges
    pm = os.path.join(out, "_deep_all", "proc_masquerade.jsonl")
    if os.path.isfile(pm):
        rows = [json.loads(l) for l in open(pm, encoding="utf-8") if l.strip()]
        rows.sort(key=lambda x: -x.get("score", 0))
        lines.append("## Ranked process masquerade hits")
        lines.append("")
        lines.append("| score | pid | image | reasons |")
        lines.append("|---|---|---|---|")
        for r in rows[:15]:
            lines.append(f"| {r.get('score')} | {r.get('pid')} | `{r.get('image_path')}` | "
                         f"{'; '.join(r.get('reasons', []))} |")
        lines.append("")
    sv = os.path.join(out, "_deep_all", "servicedll_nonwinsxs.jsonl")
    if os.path.isfile(sv):
        lines.append("## ServiceDll not in winsxs (manual review)")
        lines.append("")
        for l in open(sv, encoding="utf-8"):
            if l.strip():
                d = json.loads(l)
                lines.append(f"- `{d.get('service')}` → `{d.get('servicedll')}`")
        lines.append("")
    pv = os.path.join(out, "_deep_provenance", "provenance_review.jsonl")
    if os.path.isfile(pv):
        rows = [json.loads(l) for l in open(pv, encoding="utf-8") if l.strip()]
        rtm = [r for r in rows if r.get("rtm_timestamp")]
        lines.append(f"## No-provenance modules ({len(rows)} of bundle; {len(rtm)} carry RTM-era timestamps)")
        lines.append("")
        lines.append("| rtm | path | sha1 |")
        lines.append("|---|---|---|")
        for r in rows[:20]:
            flag = "RTM!" if r.get("rtm_timestamp") else ""
            lines.append(f"| {flag} | `{r.get('path')}` | `{(r.get('sha1') or '')[:16]}` |")
        if len(rows) > 20:
            lines.append(f"| | ... {len(rows) - 20} more in `_deep_provenance/provenance_review.jsonl` | |")
        lines.append("")
    vt = os.path.join(out, "vtsc_flagged.jsonl")
    if os.path.isfile(vt):
        lines.append("## vtsc on flagged modules")
        lines.append("")
        for l in open(vt, encoding="utf-8"):
            if l.strip():
                d = json.loads(l)
                lines.append(f"- {d.get('vtsc')} `{d.get('path')}`")
        lines.append("")
    hh = os.path.join(out, "history_hits.json")
    if os.path.isfile(hh):
        hits = json.load(open(hh, encoding="utf-8"))
        if hits:
            lines.append("## Related case history (auto-derived tokens)")
            lines.append("")
            for h in hits:
                lines.append(f"- `{h['token']}` → {', '.join(os.path.basename(x) for x in h['files'])}")
            lines.append("")
    p = os.path.join(out, "report.md")
    with open(p, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--output", required=True)
    ap.add_argument("--no-vtsc", action="store_true")
    ns = ap.parse_args()
    out = str(output_dir(ns.output, [ns.bundle]))

    # Phase 1: independent evidence sweeps (no ordering dependency).
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        futs = {
            ex.submit(task_deep, "servicedll", ns.bundle, out): "servicedll",
            ex.submit(task_deep, "masquerade", ns.bundle, out): "masquerade",
            ex.submit(task_deep, "trio", ns.bundle, out): "trio",
            ex.submit(task_deep, "provenance", ns.bundle, out): "provenance",
            ex.submit(task_deep, "all", ns.bundle, out): "deep_all",
            ex.submit(task_live, ns.bundle, out): "live",
            ex.submit(task_tasks, ns.bundle, out): "tasks",
        }
        results = []
        for f in cf.as_completed(futs):
            try:
                results.append(f.result())
            except Exception as e:
                results.append({"task": futs[f], "code": -1, "stderr": str(e)[:300]})

    # Phase 2: consumers of phase-1 output. Still concurrent with each other.
    with cf.ThreadPoolExecutor(max_workers=4) as ex:
        f2 = {
            ex.submit(task_history, ns.bundle, out): "history",
            ex.submit(task_vtsc, ns.bundle, out, not ns.no_vtsc): "vtsc",
        }
        for f in cf.as_completed(f2):
            try:
                results.append(f.result())
            except Exception as e:
                results.append({"task": f2[f], "code": -1, "stderr": str(e)[:300]})

        results.sort(key=lambda x: ["servicedll", "masquerade", "trio", "deep_all",
                                    "live", "tasks", "history", "vtsc"].index(x["task"])
                     if x["task"] in ["servicedll", "masquerade", "trio", "deep_all",
                                      "live", "tasks", "history", "vtsc"] else 99)
        with open(os.path.join(out, "merged.json"), "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=1)
        print(build_report(out, results))
        print(json.dumps({"tasks": len(results),
                          "failed": [r["task"] for r in results if r.get("code", 0) != 0]},
                         ensure_ascii=False))


if __name__ == "__main__":
    main()
