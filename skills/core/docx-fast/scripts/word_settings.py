#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Normalize DOCX settings so Word opens the file as a native document.

python-docx's default template carries no <w:compatSetting> for
compatibilityMode, so Word assumes Word 2010 mode and shows "[兼容模式]"
in the title bar (layout/typography fall back to the 2010 rules). It also
sets themeFontLang eastAsia="ja-JP", which makes Word pick Japanese font
fallbacks for Chinese text.

Usage:
    python word_settings.py report.docx [...]
"""
from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path

COMPAT_BLOCK = (
    '<w:compatSetting w:name="compatibilityMode" '
    'w:uri="http://schemas.microsoft.com/office/word" w:val="15"/>'
)
FONTLANG = (
    '<w:themeFontLang w:val="en-US" w:eastAsia="zh-CN"/>'
)


def _patch_settings(xml: str) -> tuple[str, bool]:
    changed = False

    # compatibilityMode -> 15 (Word 2013+ native)
    pat = re.compile(
        r'<w:compatSetting[^>]*w:name="compatibilityMode"[^>]*w:val="(\d+)"[^>]*/>'
    )
    m = pat.search(xml)
    if m:
        if m.group(1) != "15":
            xml = pat.sub(COMPAT_BLOCK, xml)
            changed = True
    else:
        if "<w:compat>" in xml:
            xml = xml.replace("<w:compat>", "<w:compat>" + COMPAT_BLOCK, 1)
            changed = True
        elif "<w:compat/>" in xml:
            xml = xml.replace("<w:compat/>", "<w:compat>" + COMPAT_BLOCK + "</w:compat>", 1)
            changed = True

    # East Asian language -> zh-CN
    if "<w:themeFontLang" in xml:
        new = re.sub(r"<w:themeFontLang[^>]*/>", FONTLANG, xml)
        if new != xml:
            xml, changed = new, True
    return xml, changed


def normalize(path: Path) -> bool:
    with zipfile.ZipFile(path, "r") as zf:
        items = [(info, zf.read(info.filename)) for info in zf.infolist()]

    out, changed = [], False
    for info, data in items:
        if info.filename == "word/settings.xml":
            xml, changed = _patch_settings(data.decode("utf-8"))
            data = xml.encode("utf-8")
        out.append((info, data))
    if not changed:
        return False

    tmp = path.with_suffix(path.suffix + ".tmp")
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zf:
        for info, data in out:
            zf.writestr(info, data)
    tmp.replace(path)
    return True


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    for arg in sys.argv[1:]:
        p = Path(arg).expanduser().resolve()
        if not p.exists():
            print(f"[skip] not found: {p}")
            continue
        print(f"[{'patched' if normalize(p) else 'ok'}] {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
