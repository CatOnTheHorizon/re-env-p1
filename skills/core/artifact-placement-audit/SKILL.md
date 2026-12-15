---
name: artifact-placement-audit
description: Audit security-case files, prior analysis outputs, report drafts, scripts, screenshots, and temporary artifacts; propose a safe destination and conflict-aware mapping without moving or deleting anything. Use when reorganizing SR directories, project roots, Downloads, or analysis outputs.
---

# Artifact Placement Audit

## Inputs

Accept explicit roots and an optional target layout. Preserve original paths. Treat configuration, authentication images, archives, and unknown binaries as potentially sensitive.

## Workflow

1. Enumerate files and directories with size, timestamps, extension, and obvious case ID or project hints.
2. Group artifacts as original input, analysis output, evidence, report, delivery, reusable tool, configuration, temporary, or unknown.
3. Propose a destination using the case ID or project name; include source, target, confidence, collision risk, and reason.
4. Flag files with credentials, tokens, authentication QR images, large archives, unknown ownership, or referenced relative paths.
5. Produce `move`, `keep`, `link-only`, and `needs-confirmation` recommendations. Default all uncertain items to `needs-confirmation`.
6. Re-scan the proposed target for collisions and verify that no recommendation would break scripts, reports, or evidence links.

## Outputs

Return a CSV- or Markdown-compatible manifest and a short risk summary. Never execute the proposed move. The caller must explicitly approve any filesystem mutation.

## Validation and boundaries

Check for duplicate hashes and case IDs, but do not deduplicate by deleting files. Keep source evidence in place until the target is verified. Record unresolved mappings instead of guessing.
