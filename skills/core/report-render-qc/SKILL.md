---
name: report-render-qc
description: "One-shot DOCX/PDF render and layout QC for report deliverables: runs the docx skill's postcheck, exports the DOCX to PDF, renders every page to PNG, and returns one compact JSON report (page count, blank/near-blank pages, text touching or crossing page edges, postcheck failures, PNG paths). Use after generating or revising a DOCX report and before dispatching visual-judge, so page-level checks do not become one model round-trip per page."
---

# Report Render QC

## When to use

After generating or revising a DOCX/PDF report, run this **once** instead of
hand-writing separate "render → read page → check → adjust" loops.

It does four things in one process:

1. runs the bundled `docx` skill's `postcheck.py` (XML-level business rules);
2. exports the DOCX to PDF (Word COM, LibreOffice fallback);
3. renders every PDF page to PNG (poppler `pdftoppm`);
4. flags blank / near-blank pages and words touching or crossing the page edge
   (poppler `pdftotext -bbox`), and prints the page PNG paths for `visual-judge`.

## Command

```bash
python "skills/report-render-qc/scripts/report_qc.py" "path/to/report.docx" --brief
# PDF input:
python "skills/report-render-qc/scripts/report_qc.py" "path/to/report.pdf" --brief
```

Options: `--outdir DIR` (default `<stem>_qc` next to input), `--dpi 150`,
`--edge-pts 2` (page-edge tolerance), `--no-postcheck`, `--brief` (hide
per-page detail on stdout; `qc.json` keeps it).

## Agent model preflight

Before a report run, and after upgrading the `documents` / `pdf` /
`presentations` / `spreadsheets` plugins:

```bash
python "skills/report-render-qc/scripts/preflight.py"
```

It checks every `visual-judge.md` `model:` against the active provider registry
(`~/.zcode/v2/config.json`) and exits non-zero on `provider-not-found` or
`model-not-found` — the failure that otherwise only shows up when the subagent
is dispatched.

## Output contract

- stdout: one pretty-printed JSON object; the same object is written to
  `<outdir>/qc.json`.
- `verdict: "fail"` when a blank page, an edge-overflow page, or a postcheck
  check with severity `error` is found; otherwise `"pass"`.
- `page_pngs` is the exact list to hand to `visual-judge` — do **not** read the
  PNGs in the main session yourself.

## Working rule for report sessions

1. Generate the DOCX.
2. Run this script **once**; fix only what it flags.
3. Re-run after fixes; render once more.
4. Dispatch `visual-judge` **once** with `page_pngs` (or grouped page ranges),
   then fix only its evidence-backed failures.
5. Do not add a third render/review cycle for cosmetic-only changes.

If `documents:visual-judge` reports `provider-not-found`, the running process is
still holding the old agent profile: restart ZCode after the agent definition's
`model:` points at an available model. Do not silently replace the gate with
page-by-page image reads in the main session.
