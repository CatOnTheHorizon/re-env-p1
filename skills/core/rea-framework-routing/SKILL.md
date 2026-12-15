---
name: rea-framework-routing
description: Route shipped-artifact reverse engineering across REA MCP and the local IDA, dnSpy, triage, and isolated dynamic-analysis skills. Use when choosing between overlapping analysis tools or combining REA Evidence with an existing security workflow.
metadata:
  short-description: Route REA with local reverse-engineering skills
---

# REA Framework Routing

Use this skill for a shipped binary, package, application, firmware image,
browser target, or runtime behavior question. For an ordinary source
repository, use normal repository tools instead of REA.

## Capability boundaries

- **REA** is the cross-target inventory, trace, runtime-observation, comparison,
  and Evidence layer. Prefer it for JavaScript/Electron, browser, Android,
  firmware, EVM, archives, package graphs, and application-version comparison.
- **ida-skill / ida-mcp-analyze** remain the primary path for detailed native
  function work, malware call-chain reconstruction, IDA annotations, and IDA
  screenshots. Do not open a second analysis owner for the same IDA database.
- **dnspy-dotnet-analyze** remains the primary path for detailed .NET metadata,
  C# decompilation, IL inspection, and assembly patching. REA managed analysis
  is useful for static inventory, dependency checks, and cross-artifact context.
- **die-binary-triage**, **modified-upx-unpack**, and the existing PE triage
  skills run before deep analysis when format, packing, or architecture is
  unknown.
- **guest-malware-dynamic-analysis** and **vmware-dynamic-analysis** own
  malware execution, debugging, memory capture, Procmon, and network behavior.
  REA process/browser/Electron capture is supplementary and must not move
  malware execution onto the host.
- When an injection, APC, hollowing, remote-section, or redirected-thread path
  is found, invoke **remote-thread-analysis** and complete the full chain before
  making an injection claim.

## REA tool use

When the REA MCP server is available, inspect its live catalog and capability
availability before calling a target-specific tool. Use `binary_session` with
an empty object for discovery, then use the smallest useful operation:

- `analyze_javascript_application` for an extracted application or ASAR;
- `open_binary` followed by focused native analysis for a native target;
- `inspect_managed_artifact` for a managed artifact when dnSpy is unavailable;
- `inspect_android_package`, firmware, EVM, archive, browser, or capture
  operations for their matching target types.

For large results, request a summary or save/export the complete Evidence and
inspect a focused page. Preserve `evidence_id`, artifact identity, coverage,
limitations, and unresolved findings. Distinguish observations from inferred
behavior and unknowns; static analysis does not prove execution.

If REA MCP is not connected, use its CLI only for a bounded task. The static
JavaScript fallback is:

```powershell
npx -y rea-agents@latest analyze-javascript-application C:/path/to/app --json > app-evidence.json
```

Do not repeatedly run setup or diagnostics during an investigation. If the
server is absent, diagnose once and use the configured provider or CLI path.

## Safety and lifecycle

- REA analysis is local, but declared runtime operations can launch targets with
  the caller's permissions. Keep malware runtime work inside the approved VM.
- Treat REA mutation tools (native names/comments/bookmarks, extraction, and
  scenario capture) as explicit actions. Prefer read-only analysis for triage.
- Use one owner for each IDA, Ghidra, Hopper, dnSpy, browser, or VM session.
  Do not duplicate a live provider session merely to obtain the same facts.
- Close REA binary sessions after the investigation and preserve an Evidence
  bundle or report when later work depends on the findings.

## Reporting

Combine REA Evidence with the existing security report workflows. State the
target identity, evidence source, confidence, provider limitations, and the
specific gap that would require dynamic or provider-specific follow-up.
