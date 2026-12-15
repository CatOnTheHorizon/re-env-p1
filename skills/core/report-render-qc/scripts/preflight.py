#!/usr/bin/env python3
"""Preflight: check every visual-judge agent's model ref against ZCode's provider registry.

Catches the failure mode where a plugin ships a `model:` pointing at a provider
or model that no longer exists (provider-not-found at subagent spawn time).
"""
from __future__ import annotations

import glob
import json
import re
import sys
from pathlib import Path

CONFIG = Path.home() / ".zcode/v2/config.json"
AGENT_GLOB = str(
    Path.home()
    / ".zcode/cli/plugins/cache/zcode-plugins-official/*/*/agents/visual-judge.md"
)


def main() -> int:
    try:
        providers = json.loads(CONFIG.read_text(encoding="utf-8")).get("provider", {})
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": f"cannot read {CONFIG}: {exc}"},
                         ensure_ascii=False, indent=2))
        return 2

    agents = []
    issues = []
    for path in sorted(glob.glob(AGENT_GLOB)):
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^model:\s*(\S+)\s*$", text, re.M)
        item = {"agent": path, "model": m.group(1) if m else None}
        if not m:
            item["status"] = "no-model"
            issues.append(item)
        else:
            ref = m.group(1)
            if "/" not in ref:
                item["status"] = "bad-format"
                issues.append(item)
            else:
                pid, mid = ref.split("/", 1)
                mid = mid.split("$", 1)[0]
                provider = providers.get(pid)
                if provider is None:
                    item["status"] = "provider-not-found"
                    issues.append(item)
                elif provider.get("enabled") is False:
                    item["status"] = "provider-disabled"
                    issues.append(item)
                elif mid not in (provider.get("models") or {}):
                    item["status"] = "model-not-found"
                    issues.append(item)
                else:
                    item["status"] = "ok"
        agents.append(item)

    result = {
        "ok": not issues and bool(agents),
        "checked": len(agents),
        "issues": issues,
        "agents": agents,
    }
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
