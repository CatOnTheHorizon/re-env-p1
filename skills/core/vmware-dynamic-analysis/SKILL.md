---
name: vmware-dynamic-analysis
description: Controlled malware analysis in an isolated VMware Windows Debug VM, including x64dbg and ret-sync debugging, process-injection and memory capture, network simulation, evidence hashing, and reporting. Use when the agent needs to run or control a Windows malware-analysis session, inspect remote-thread injection, capture OEP or unpacked memory, operate x64dbg through the configured MCP gateway, or preserve dynamic-analysis evidence.
---

# VMware Dynamic Analysis

Use the configured `vmware-dynamic-analysis` MCP server and its hot actions. Do not
reimplement VM control in ad-hoc shell scripts when an MCP tool exists.

When the MCP server is NOT available in the current host (e.g. ZCode), do not write
ad-hoc orchestration from scratch either: run
`python -u scripts/vm_detonate.py --sample <path>` and follow
[references/vm-runbook.md](references/vm-runbook.md) for the vmrun-only startup and
teardown SOP (environment fact sheet, keyring credential lookup, mandatory end-of-session
teardown). Guest credentials are in Windows Credential Manager keyring service
`codex-vmware-analysis`, NOT in `~/.codex/memory/credentials.md`.

For custom guest operations beyond the standard detonate flow, import the reusable
session module `scripts/guest_session.py` (hang-proof vmrun with file-redirected output,
the only proven exec channels, health probe, snapshot switching, credential redaction,
service→PID mapping, pe-sieve wrapper). Do not re-implement vmrun wrappers with
pipe-based subprocess capture — VMware backend children inherit pipe handles and
`communicate()` hangs forever without ever firing the timeout (measured 2026-11-28).
Guest toolchain must be x64 (32-bit pe-sieve silently fails on x64 processes), and on
scenes where a sample deployed a WDAC policy, guest PowerShell drops to
ConstrainedLanguage — compile native helpers with the host csc.exe instead
(reference: tools/MemWalk.cs in the RONINGLOADER case).

## Safety gates

- Use the dedicated Debug VM and a clean run snapshot. Never use LowVis for debugging.
- The maintained Debug-v2 baseline has ethernet0 on host-only VMnet1 and ethernet1
  on NAT for agent/tool updates. Before a sample run, choose one explicitly: disable
  ethernet1 for isolated/host-only work, or retain NAT only when the job authorizes
  outbound access and the proxy capture gate passes. Never leave the choice implicit.
- For host-only work verify the guest has a 192.168.35.x address and no default route.
- Confirm the sample SHA-256 after transfer. Do not execute a desktop file solely by
  filename.
- Create and verify a run snapshot before staging. Capture pre-state and start Procmon,
  Sysmon, and bounded injection monitoring before execution.
- Stop and restore the snapshot on address-mapping errors, unexpected breakpoint
  counts, debugger/tool failure, network-route changes, or propagation indicators.
- Treat a breakpoint candidate as evidence of a transition, not proof of OEP. Require
  a runtime hit, mapped target, register and stack context, target bytes, screenshot,
  and repeatability.

## Standard workflow

1. Create a session, prepare the VM, verify containment, and stage the immutable sample.
2. Capture pre-state; start Procmon/Sysmon and bounded HollowsHunter/PE-sieve monitoring
   when injection or hollowing is in scope.
3. For x64dbg, start the gateway, connect host-only VMnet1 only when needed, and
   require `new_dbg`, `module`, and `sync` events before sending commands. For DLL
   samples loaded through `DLLLoader64`, use `sample_module+RVA`; never assume
   `mod.main()` is the sample module.
4. Install only an allowlisted breakpoint macro. Verify the expected count and every
   mapped address before running.
5. At each candidate hit record module base, source and target RVA, RIP, registers,
   stack values, target bytes, repeat count, and a guest desktop screenshot.
6. For every remote-thread, APC, context-hijack, hollowing, or remote-section event,
   invoke `remote-thread-analysis`. Capture creator/target PID and TID, session,
   integrity and architecture, handle path/rights, allocation or mapping
   base/size/type/protection transitions, exact written bytes and hash, creation
   mechanism/call site, start address/argument/new TID, registers, stack/call stack,
   timing, return/exit state, and success/failure cleanup. Dump the target region
   before first execution when possible, classify the start region, disassemble the
   start routine, and follow reachable callees to correlated effects.
7. Stop monitoring, collect PML/CSV/Sysmon, dumps and reconstructed artifacts, run
   `analyze_memory_artifact` or `analyze_reconstructed_artifact` for capa/FLOSS and
   the IDA handoff manifest, then mirror the run's key files/modules to the host with
   `scripts/collect_artifacts.py --profile ... --dest ...` (see "Host-side artifact
   mirror" below).
8. Run `audit_session_integrity` with full hashes, regenerate the report, build and
   verify the evidence ZIP, then restore the run snapshot.

Read [references/vm-readiness.md](references/vm-readiness.md) for the maintained
Debug-v2 paths, snapshot policy, dual-NIC gate, guest Codex bridge checks, and
preflight evidence schema.

## Procmon PML capture (no MCP)

For a completed Procmon `.pml`, do not drive the GUI ad hoc. Use:

```bash
python -u scripts/pml_event_index.py --pml <host.pml> --pid <pid> \
  --path-contains <substr> --operation WriteFile
python -u scripts/procmon_capture.py --pml-local <host.pml> --pid <pid> \
  --index <index> --out <host.png> --ensure-vm
```

The PMC has exactly one `PID is <pid> -> Include` rule (multiple Includes are ANDed),
the filter dialog is confirmed by button rect, the list jumps with
`LVM_ENSUREVISIBLE`, and the GUI work runs in an Interactive/Highest scheduled task
because `runProgramInGuest` is session 0. See
[references/procmon-capture.md](references/procmon-capture.md) for the failure matrix,
column/font defaults, and PML staging cache.

## Host-side artifact mirror

Samples leave their useful files inside the guest (dropped PEs, scripts, WDAC policy,
services, injected memory regions). Mirror them to the host while the snapshot is
still running, so later organization and reporting do not require booting the VM:

```
python -u scripts/collect_artifacts.py --profile profiles/<case>.json \
  --dest E:\virus\case\<YYYYMM>\<case>\analysis\artifacts\host_mirror\<run-id>
```

- Profiles are declarative JSON under `profiles/`: guest file patterns (expanded with
  `dir /s /b /a-d`), export commands (service list, 7045 events, Run keys, service
  registry), `skip_ext`, `skip_names`, and max file size. Start from
  `windows-common.json` or a case profile such as `roningloader.json`.
- Output layout: `files/<drive>/<path>` mirrors guest paths, `commands/<name>` holds
  exported text/registry files, and `manifest.json` records guest path, host path,
  size, SHA-256, skipped entries, and errors.
- The guest must already be running the target snapshot; the collector never boots,
  reverts, or stops the VM. Collect before `revertToSnapshot`.
- PML/VMDK/VMEM are skipped by default via `skip_ext`; add large captures explicitly
  only when needed.
- Run with `--dry-run` first when the patterns are broad (e.g. `C:\Users\Public\Downloads\*`).


## Hot actions

Use `run_hot_action` with JSON parameters. Discover the current allowlist first with
`list_actions`. Important actions include `session_overview`, `analyze_injection_events`,
`build_process_tree`, `analyze_memory_artifact`, `analyze_reconstructed_artifact`,
`audit_session_integrity`, `x64dbg_gateway_start`, `x64dbg_control`,
`register_x64dbg_evidence`, `regenerate_report`, `build_evidence_bundle`, and
`verify_evidence_bundle`.

## Evidence discipline

Register every collected file through the session store; never put credentials in
reports or logs. Preserve original artifacts and hashes. Distinguish observations,
tool errors, and analyst conclusions. A missing capture is a limitation, not evidence
that the behavior did not occur.

For time-sensitive conclusions, compare the event record timestamp with timestamps
inside its payload, normalize time zones, and correlate with the run timeline. If they
disagree, investigate clock or snapshot effects before labeling an event historical
or attributing it to the current run. Preserve both original fields in the evidence.

When retaining a VM snapshot or suspended-VM memory for offline forensics, keep the
`.vmem` **together with its `.vmss`/`.vmsn` metadata file in the same directory with the
same base name** — Volatility 3 (`E:\volatility3\vol.cmd -f <file> windows.info`) cannot
locate the kernel layer from a bare `.vmem`, making the whole image unusable (measured
2026-11-17 on Analysis-Debug-v2: Snapshot39 vmem-only failed, Snapshot6 vmem+vmsn worked).
Always validate with `windows.info` before running deeper plugins.

Before concluding that no other C2 exists, inventory every in-scope module and
payload, decoded configuration and address-construction paths, relevant memory
artifacts, and DNS/connection/packet records across the run window. Trace candidate
endpoints to their callers and distinguish configured addresses, attempted queries,
resolved addresses, and successful sessions. State which sources were checked and
which were unavailable; an incomplete search supports only "not yet observed," not
"no other C2."

Remote-thread findings are not complete until the start routine and its reachable
behavior are analyzed or the report names the exact missing artifact and next
capture. Separate debugger, EDR, PE-sieve, and other analyst-tool injection from
sample behavior; never use a generic injection alert or ATT&CK label as the finding.
