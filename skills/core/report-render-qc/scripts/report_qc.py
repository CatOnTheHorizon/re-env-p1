#!/usr/bin/env python3
"""One-shot DOCX/PDF render + layout QC for report deliverables.

Runs postcheck, exports DOCX->PDF, renders pages to PNG, and reports blank or
edge-overflow pages as compact JSON. Stdlib + PIL only; poppler tools are
discovered from PATH or Calibre's install directory.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image

CALIBRE_BIN = Path(r"C:\Program Files\Calibre2\app\bin")


def find_tool(name: str) -> str | None:
    # Prefer poppler from Calibre: Git's bundled Xpdf pdftotext lacks -bbox
    # and rejects "-" for stdout.
    p = CALIBRE_BIN / f"{name}.exe"
    if p.exists():
        return str(p)
    return shutil.which(name)


def run(cmd: list[str], timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout,
    )


def find_postcheck() -> str | None:
    root = Path.home() / ".zcode/cli/plugins/cache/zcode-plugins-official/documents"
    if not root.exists():
        return None
    cands = list(root.glob("*/skills/docx/scripts/postcheck.py"))
    if not cands:
        return None
    return str(max(cands, key=lambda p: p.stat().st_mtime))


def run_postcheck(docx: Path) -> dict | None:
    script = find_postcheck()
    if not script:
        return None
    cp = run([sys.executable, script, "--json", str(docx)], timeout=120)
    text = cp.stdout.strip()
    try:
        checks = json.loads(text)
    except json.JSONDecodeError:
        return {"error": (text or cp.stderr)[:500]}
    failed = [
        {"name": c.get("name"), "message": c.get("message"),
         "severity": c.get("severity", "warning")}
        for c in checks if not c.get("passed")
    ]
    return {
        "total": len(checks),
        "passed": len(checks) - len(failed),
        "failed": failed,
    }


def docx_to_pdf_word(docx: Path, pdf: Path) -> bool:
    try:
        import win32com.client as win32  # type: ignore
    except Exception:
        return False
    word = None
    doc = None
    try:
        word = win32.DispatchEx("Word.Application")
        word.Visible = False
        word.DisplayAlerts = 0
        doc = word.Documents.Open(
            str(docx.resolve()), ReadOnly=True, AddToRecentFiles=False
        )
        doc.ExportAsFixedFormat(str(pdf.resolve()), 17)  # wdExportFormatPDF
        return pdf.exists() and pdf.stat().st_size > 0
    except Exception:
        return False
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


def docx_to_pdf_soffice(docx: Path, outdir: Path) -> Path | None:
    # On this machine LibreOffice itself is broken; prefer the Word COM shim,
    # which accepts the same CLI arguments (see ~/bin/soffice).
    shim = Path.home() / "bin" / "winword_convert.py"
    if shim.exists():
        run([sys.executable, str(shim), "--headless", "--convert-to", "pdf",
             "--outdir", str(outdir), str(docx)], timeout=240)
        cand = outdir / (docx.stem + ".pdf")
        if cand.exists() and cand.stat().st_size > 0:
            return cand
    soffice = shutil.which("soffice") or str(Path(r"C:\Program Files\LibreOffice\program\soffice.exe"))
    if not Path(soffice).exists():
        return None
    run([soffice, "--headless", "--norestore", "--convert-to", "pdf",
         "--outdir", str(outdir), str(docx)], timeout=240)
    cand = outdir / (docx.stem + ".pdf")
    if cand.exists():
        return cand
    pdfs = sorted(outdir.glob("*.pdf"), key=lambda p: p.stat().st_mtime)
    return pdfs[-1] if pdfs else None


def pdf_pages(pdfinfo: str, pdf: Path) -> int:
    cp = run([pdfinfo, str(pdf)], timeout=60)
    m = re.search(r"^Pages:\s+(\d+)", cp.stdout, re.M)
    return int(m.group(1)) if m else 0


def page_texts(pdftotext: str, pdf: Path) -> list[str]:
    cp = run([pdftotext, "-layout", str(pdf), "-"], timeout=120)
    return cp.stdout.split("\f")[:-1] if cp.stdout else []


def edge_overflow(pdftotext: str, pdf: Path, edge: float) -> list[dict]:
    cp = run([pdftotext, "-bbox", str(pdf), "-"], timeout=120)
    pages = re.findall(r'<page width="([\d.]+)" height="([\d.]+)">(.*?)</page>',
                       cp.stdout, re.S)
    out = []
    for idx, (w, h, body) in enumerate(pages, 1):
        width, height = float(w), float(h)
        hits = []
        for m in re.finditer(
            r'<word xMin="([-\d.]+)" yMin="([-\d.]+)" xMax="([-\d.]+)" yMax="([-\d.]+)">(.*?)</word>',
            body,
        ):
            x0, y0, x1, y1 = map(float, m.groups()[:4])
            word = re.sub(r"\s+", " ", m.group(5)).strip()
            if not word:
                continue
            if x0 < edge or x1 > width - edge or y0 < edge or y1 > height - edge:
                hits.append({
                    "word": word[:40], "bbox": [round(x0, 1), round(y0, 1),
                                               round(x1, 1), round(y1, 1)],
                })
        if hits:
            out.append({"page": idx, "examples": hits[:3], "count": len(hits)})
    return out


def ink_ratio(png: Path) -> float:
    with Image.open(png) as im:
        g = im.convert("L")
        g.thumbnail((500, 700))
        px = list(g.getdata())
    if not px:
        return 1.0
    return sum(1 for v in px if v < 245) / len(px)


def render_pages(pdftoppm: str, pdf: Path, outdir: Path, dpi: int) -> list[Path]:
    for old in outdir.glob("page_*.png"):
        old.unlink()
    prefix = outdir / "page"
    run([pdftoppm, "-png", "-r", str(dpi), str(pdf), str(prefix)], timeout=240)
    pngs = sorted(outdir.glob("page-*.png"), key=lambda p: int(re.search(r"-(\d+)\.png$", p.name).group(1)))
    renamed = []
    for i, p in enumerate(pngs, 1):
        target = outdir / f"page_{i:02d}.png"
        p.replace(target)
        renamed.append(target)
    return renamed


def main() -> int:
    ap = argparse.ArgumentParser(description="One-shot DOCX/PDF render + layout QC")
    ap.add_argument("input", help=".docx or .pdf")
    ap.add_argument("--outdir", help="output directory (default <stem>_qc)")
    ap.add_argument("--dpi", type=int, default=150)
    ap.add_argument("--edge-pts", type=float, default=2.0)
    ap.add_argument("--no-postcheck", action="store_true")
    ap.add_argument("--json-only", action="store_true", help="print only JSON")
    ap.add_argument("--brief", action="store_true",
                    help="omit pages_detail from stdout (qc.json keeps it)")
    args = ap.parse_args()

    t0 = time.time()
    src = Path(args.input).resolve()
    if not src.exists():
        print(json.dumps({"error": f"not found: {src}"}, ensure_ascii=False))
        return 2

    outdir = Path(args.outdir).resolve() if args.outdir else src.with_name(src.stem + "_qc")
    outdir.mkdir(parents=True, exist_ok=True)

    pdfinfo = find_tool("pdfinfo")
    pdftotext = find_tool("pdftotext")
    pdftoppm = find_tool("pdftoppm")
    missing = [n for n, v in (("pdfinfo", pdfinfo), ("pdftotext", pdftotext),
                              ("pdftoppm", pdftoppm)) if not v]

    postcheck = None
    pdf = None
    if src.suffix.lower() == ".docx":
        if not args.no_postcheck:
            postcheck = run_postcheck(src)
        pdf = outdir / (src.stem + ".pdf")
        if pdf.exists():
            pdf.unlink()
        if not docx_to_pdf_word(src, pdf):
            pdf = docx_to_pdf_soffice(src, outdir)
        if not pdf or not pdf.exists():
            print(json.dumps({"error": "DOCX->PDF conversion failed",
                              "postcheck": postcheck}, ensure_ascii=False))
            return 3
    elif src.suffix.lower() == ".pdf":
        pdf = src
    else:
        print(json.dumps({"error": "input must be .docx or .pdf"}, ensure_ascii=False))
        return 2

    result: dict = {
        "input": str(src),
        "pdf": str(pdf),
        "outdir": str(outdir),
        "postcheck": postcheck,
        "missing_tools": missing,
    }
    if missing:
        result["verdict"] = "fail"
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 3

    pages = pdf_pages(pdfinfo, pdf)  # type: ignore[arg-type]
    texts = page_texts(pdftotext, pdf)  # type: ignore[arg-type]
    overflow = edge_overflow(pdftotext, pdf, args.edge_pts)  # type: ignore[arg-type]
    pngs = render_pages(pdftoppm, pdf, outdir, args.dpi)  # type: ignore[arg-type]

    blank, near_blank, details = [], [], []
    for i, png in enumerate(pngs, 1):
        ratio = ink_ratio(png)
        chars = len(texts[i - 1].strip()) if i - 1 < len(texts) else 0
        item = {"page": i, "chars": chars, "ink": round(ratio, 5)}
        if ratio < 0.0015:
            blank.append(i)
            item["flag"] = "blank"
        elif ratio < 0.008:
            near_blank.append(i)
            item["flag"] = "near_blank"
        details.append(item)

    failed_postcheck = (postcheck or {}).get("failed", [])
    hard_postcheck = [c for c in failed_postcheck if c.get("severity") == "error"]
    verdict = "fail" if (blank or overflow or hard_postcheck or pages == 0) else "pass"

    result.update({
        "pages": pages,
        "page_dir": str(outdir),
        "page_pngs": [str(p) for p in pngs],
        "blank_pages": blank,
        "near_blank_pages": near_blank,
        "edge_overflow_pages": overflow,
        "postcheck_failed_count": len(failed_postcheck),
        "pages_detail": details,
        "verdict": verdict,
        "elapsed_s": round(time.time() - t0, 1),
    })
    (outdir / "qc.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    printable = {k: v for k, v in result.items() if k != "pages_detail"} if args.brief else result
    print(json.dumps(printable, ensure_ascii=False, indent=2))
    return 0 if verdict == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
