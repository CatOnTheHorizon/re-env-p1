#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Keep Word COM automation from leaking invisible WINWORD.EXE processes.

A hidden Word instance started as "WINWORD.EXE /Automation -Embedding" is a
single-instance server: once leaked, it silently swallows every later "open
document" request (the GUI, Explorer double-click, ShellExecute) and the user
sees nothing happen. One such orphan can make Word look completely broken.

Usage (from other scripts):
    from word_guard import sweep_orphans, word_pids, kill_pids
    sweep_orphans()                 # before starting automation
    before = word_pids()
    ...                             # Word COM work
    kill_pids(word_pids() - before) # after, kill anything that survived
"""
from __future__ import annotations

import time

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

AUTOMATION_MARK = "/automation"


def _automation_word_procs():
    if psutil is None:
        return []
    found = []
    for p in psutil.process_iter(["pid", "name", "cmdline", "create_time"]):
        try:
            if (p.info["name"] or "").lower() != "winword.exe":
                continue
            cmd = " ".join(p.info["cmdline"] or []).lower()
            if AUTOMATION_MARK in cmd:
                found.append(p)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return found


def sweep_orphans(min_age_minutes: float = 20) -> list[int]:
    """Kill automation Word instances older than min_age_minutes.

    A legitimate conversion run finishes in seconds; anything still alive
    after 20 minutes is a leak and will hijack later open requests.
    """
    now = time.time()
    killed = []
    for p in _automation_word_procs():
        try:
            age = (now - p.info["create_time"]) / 60.0
            if age >= min_age_minutes:
                p.kill()
                killed.append(p.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied, TypeError):
            continue
    return killed


def word_pids() -> set[int]:
    if psutil is None:
        return set()
    out = set()
    for p in psutil.process_iter(["pid", "name"]):
        try:
            if (p.info["name"] or "").lower() == "winword.exe":
                out.add(p.info["pid"])
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return out


def kill_pids(pids) -> list[int]:
    killed = []
    for pid in pids:
        try:
            p = psutil.Process(pid)
            p.kill()
            killed.append(pid)
        except Exception:
            continue
    return killed


if __name__ == "__main__":
    print("orphans killed:", sweep_orphans())
    print("winword pids:", sorted(word_pids()))
