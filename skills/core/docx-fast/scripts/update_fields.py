#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Populate Word fields (TOC/page numbers) in a DOCX via Word COM.

The docx-fast renderer inserts placeholder TOC entries so the document has
something to show before Word updates fields. This helper turns those
placeholders into real page numbers and saves the DOCX, so the delivered
file and any PDF export are already correct without a manual "update field".

Usage:
    python update_fields.py report.docx
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    from word_guard import sweep_orphans, word_pids, kill_pids
except Exception:  # keep this helper usable on its own
    def sweep_orphans(*_a, **_k):
        return []

    def word_pids():
        return set()

    def kill_pids(*_a, **_k):
        return []

try:
    from word_settings import normalize as normalize_settings
except Exception:
    def normalize_settings(_p):
        return False


def ensure_update_fields(path: Path) -> None:
    """Keep Word's 'update fields on open' flag after Word rewrites settings."""
    import zipfile

    with zipfile.ZipFile(path, "r") as zf:
        items = [(info, zf.read(info.filename)) for info in zf.infolist()]
    changed = False
    out = []
    for info, data in items:
        if info.filename == "word/settings.xml":
            text = data.decode("utf-8")
            if "<w:updateFields" not in text:
                text = text.replace(
                    "</w:settings>",
                    '<w:updateFields w:val="true"/></w:settings>',
                )
                changed = True
            data = text.encode("utf-8")
        out.append((info, data))
    if not changed:
        return
    tmp = path.with_suffix(path.suffix + ".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
        for info, data in out:
            zf.writestr(info, data)
    tmp.replace(path)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: update_fields.py <docx>", file=sys.stderr)
        return 2
    path = Path(sys.argv[1]).expanduser().resolve()
    if not path.exists():
        print(f"not found: {path}", file=sys.stderr)
        return 2
    try:
        import win32com.client as win32  # type: ignore
    except Exception as exc:
        print(f"pywin32 unavailable: {exc}", file=sys.stderr)
        return 3

    # A leaked hidden WINWORD.EXE (from a previous interrupted run) turns
    # every later open into a no-op. Clear old ones, then track ours.
    sweep_orphans()
    normalize_settings(path)
    before = word_pids()

    word = None
    doc = None
    success = False
    try:
        word = win32.DispatchEx("Word.Application")
        word.Visible = False
        word.DisplayAlerts = 0
        doc = word.Documents.Open(str(path), ReadOnly=False,
                                  AddToRecentFiles=False)
        # Update all fields in the main story and every header/footer.
        doc.Fields.Update()
        for section in doc.Sections:
            for header in section.Headers:
                header.Range.Fields.Update()
            for footer in section.Footers:
                footer.Range.Fields.Update()
        try:
            if doc.TablesOfContents.Count > 0:
                doc.TablesOfContents(1).Update()
        except Exception:
            pass
        doc.Save()
        success = True
    except Exception as exc:
        print(f"update fields failed: {exc}", file=sys.stderr)
        return 3
    finally:
        try:
            if doc is not None:
                doc.Close(False)
        except Exception:
            pass
        try:
            if word is not None:
                word.Quit()
        except Exception:
            pass
        # Quit() can fail silently (modal state, killed parent); never leave
        # an invisible /Automation instance behind.
        leaked = word_pids() - before
        if leaked:
            kill_pids(leaked)

    if success:
        ensure_update_fields(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
