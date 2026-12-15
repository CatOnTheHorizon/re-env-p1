"""procmon_capture.py - reproducible Procmon PML -> filtered event screenshot.

Why this exists (2026-12-09): hand-driven Procmon GUI automation failed repeatedly
because of (1) stale/multiple Procmon instances, (2) the modal filter dialog blocking
/OpenLog, (3) default or template Exclude rules hiding the target WriteFile, and
(4) SendKeys/scrollbar navigation.  This script makes each of those deterministic:

  * one PMC rule: ``PID is <pid> -> Include`` (single Include, no noise Excludes);
  * one Procmon instance, launched with /LoadConfig, dialog confirmed by button rect;
  * jump by event index through LVM_ENSUREVISIBLE, not Find/scroll;
  * columns chosen for Path/Detail readability;
  * the whole GUI part runs as an Interactive/Highest scheduled task (session 1),
    because runProgramInGuest lives in session 0 and cannot see those windows.

Usage:
  python procmon_capture.py --pml-local E:\\case\\procmon_run.pml --pid 4968 \
      --index 1828 --out E:\\case\\analysis\\procmon_ollama_writefile.png \
      --ensure-vm

The index is the 0-based event position in the PID-only filtered view.  Compute it
with procmon_parser by counting events for that PID in the PML (see ai-brain note
RONINGLOADER Round 24).  The script writes the guest status (COUNT/INDEX/WINDOW) and
auto-crops the screenshot to the Procmon window.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL / "scripts"))

from guest_session import GuestSession, VMX, BASELINE  # noqa: E402

try:
    from procmon_parser import configuration_format as pmcf
    from procmon_parser.configuration import Rule
except ImportError as exc:  # pragma: no cover - dependency guard
    raise SystemExit("procmon-parser is required: pip install procmon-parser") from exc


def build_pmc(template: Path, pid: int, out: Path, font_height: int,
              columns: list[int]) -> Path:
    """Create a PMC whose only filter is a single PID Include.

    Multiple Include rules are ANDed by Procmon: NSecRpter/svchost/PID together match
    nothing.  Noise Excludes (ReadFile/RegOpenKey/...) can hide the target WriteFile,
    so this builder deliberately drops every existing rule.
    """
    with open(template, "rb") as f:
        cfg = pmcf.load_configuration(f)
    cfg["FilterRules"] = [Rule(column="PID", relation="IS", value=str(pid),
                               action="INCLUDE")]
    font = cfg["LogFont"]
    font.height = font_height
    font.face_name = "Consolas"
    widths = list(cfg["Columns"])
    widths[:7] = columns[:7]
    cfg["Columns"] = widths
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(pmcf.dumps_configuration(cfg))
    return out


def parse_columns(value: str) -> list[int]:
    parts = [int(x.strip()) for x in value.split(",")]
    if len(parts) != 7:
        raise argparse.ArgumentTypeError("--columns needs 7 comma-separated widths")
    return parts


def crop_to_status(screen: Path, status: str, out: Path) -> bool:
    m = re.search(r"^WINDOW=(-?\d+),(-?\d+),(-?\d+),(-?\d+)\s*$", status, re.M)
    if not m:
        return False
    try:
        from PIL import Image
    except ImportError:
        return False
    left, top, right, bottom = map(int, m.groups())
    if right - left < 100 or bottom - top < 100:
        return False
    with Image.open(screen) as im:
        im.crop((max(0, left), max(0, top), min(im.width, right), min(im.height, bottom))).save(out)
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pml-local", help="host PML to stage (omit if already in guest)")
    ap.add_argument("--pml-guest", default=r"C:\pml\procmon_run.pml")
    ap.add_argument("--pmc-guest", default=r"C:\pml\procmon_filter.pmc")
    ap.add_argument("--pmc-template", default=str(SKILL / "assets" / "procmon-template.pmc"))
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--index", type=int, default=0,
                    help="0-based event index in the PID-only filtered view")
    ap.add_argument("--out", required=True, help="host PNG output")
    ap.add_argument("--font-height", type=int, default=13)
    ap.add_argument("--columns", type=parse_columns, default=[190, 0, 0, 160, 600, 0, 380])
    ap.add_argument("--ensure-vm", action="store_true",
                    help="stop/revert/start the baseline before capture")
    ap.add_argument("--snapshot", default=BASELINE)
    ap.add_argument("--keep-vm", action="store_true",
                    help="do not stop/revert at the end (for follow-up captures)")
    ap.add_argument("--force-copy", action="store_true",
                    help="copy the PML even if the guest size matches")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--no-crop", action="store_true")
    ap.add_argument("--crop", help="explicit crop x1,y1,x2,y2 (overrides WINDOW)")
    args = ap.parse_args()

    gs = GuestSession()
    if args.ensure_vm:
        gs.log("[procmon] ensuring VM baseline")
        gs.ensure_snapshot(args.snapshot)
    gs.ensure_dir(r"C:\pml")
    gs.ensure_dir(r"C:\evidence")

    if args.pml_local:
        rc, msg = gs.push_if_changed(args.pml_local, args.pml_guest, force=args.force_copy)
        gs.log(f"[procmon] PML stage: rc={rc} {msg}")
        if rc != 0:
            return 2

    local_pmc = Path(args.pmc_template).with_name(f"procmon_pid{args.pid}.pmc")
    build_pmc(Path(args.pmc_template), args.pid, local_pmc,
              args.font_height, args.columns)
    rc, msg = gs.push(str(local_pmc), args.pmc_guest)
    gs.log(f"[procmon] PMC push: rc={rc} {msg}")
    if rc != 0:
        return 2

    guest_ps1 = SKILL / "scripts" / "guest_procmon_capture.ps1"
    status_guest = r"C:\evidence\procmon_status.txt"
    argline = (
        f'-Pml "{args.pml_guest}" -Pmc "{args.pmc_guest}" -Index {args.index} '
        f'-StatusPath "{status_guest}" '
        f'-TimeWidth {args.columns[0]} -OpWidth {args.columns[3]} '
        f'-PathWidth {args.columns[4]} -DetailWidth {args.columns[6]}'
    )
    rc, log = gs.run_interactive_ps(guest_ps1, args=argline, timeout=args.timeout)
    if log:
        print(log)
    if rc != 0:
        gs.log(f"[procmon] interactive task failed rc={rc}")
        return 3

    status = gs.pull_text(status_guest) or ""
    print(status)
    rc, msg = gs.capture_screen(args.out)
    if rc != 0:
        gs.log(f"[procmon] captureScreen failed rc={rc} {msg}")
        return 4

    if args.crop:
        left, top, right, bottom = [int(x) for x in args.crop.split(",")]
        try:
            from PIL import Image
            with Image.open(args.out) as im:
                im.crop((left, top, right, bottom)).save(args.out)
            gs.log("[procmon] cropped explicitly")
        except ImportError:
            gs.log("[procmon] PIL unavailable; screenshot left uncropped")
    elif not args.no_crop:
        if crop_to_status(Path(args.out), status, Path(args.out)):
            gs.log("[procmon] cropped to Procmon window")
        else:
            gs.log("[procmon] no WINDOW/PIL; screenshot left uncropped")

    if args.ensure_vm and not args.keep_vm:
        gs.log("[procmon] stopping and reverting")
        gs.vmrun("stop", VMX, "soft", timeout=600)
        gs.vmrun("revertToSnapshot", VMX, args.snapshot, timeout=900)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
