---
name: remote-thread-analysis
description: Analyze Windows remote-thread creation and related process-injection paths end to end across static reverse engineering, isolated dynamic execution, host logs, sandbox artifacts, and malware reports. Use whenever CreateRemoteThread, NtCreateThreadEx, APC injection, thread-context hijacking, process hollowing, remote section mapping, or an indirect equivalent is observed or suspected.
---

# Remote Thread Analysis

Use this Skill as the mandatory companion to any malware-analysis workflow that
observes or suspects a thread created, queued, redirected, or resumed in another
process. Do not stop at an API import, sandbox label, or ATT&CK `T1055` mapping.

## Trigger Conditions

Apply this workflow when evidence includes any direct, dynamically resolved,
wrapped, or syscall-level equivalent of:

- `CreateRemoteThread`, `CreateRemoteThreadEx`, `NtCreateThreadEx`,
  `ZwCreateThreadEx`, or `RtlCreateUserThread`;
- `QueueUserAPC`, `NtQueueApcThread`, early-bird APC execution, or alertable-thread
  delivery;
- `SuspendThread`, `GetThreadContext`, `SetThreadContext`, and `ResumeThread` used
  to redirect execution;
- process hollowing, remote section mapping, module stomping, or another technique
  that starts or redirects a thread in a different process;
- a sandbox, EDR, Sysmon, ETW, debugger, or memory scanner reporting a cross-process
  thread whose origin or start address has not yet been explained.

API presence alone is a lead, not proof. Resolve indirect imports, hashed APIs,
delegates, native wrappers, and direct syscalls before deciding the technique is
absent.

## Required Event Record

Create one record per remote thread or redirected-thread event. Record unknown
fields explicitly rather than omitting them.

1. Creating process, PID, TID, image/hash, call site, creation mechanism, and UTC
   timestamp.
2. Target process, PID, image/hash, parent, session, integrity level, user, and
   source/target architecture relationship.
3. Target-handle acquisition path, requested/granted access rights, duplicated or
   inherited handles, and failure branches.
4. Remote allocation or mapped-section base, size, type, backing object, initial
   protection, every protection transition, and the API/call site responsible.
5. Exact payload provenance: source buffer, resource/config/network origin,
   decode/decrypt/decompress routine, requested and actual byte count, offsets,
   and hashes of any reconstructed or dumped bytes.
6. Thread start address, thread argument, returned handle/new TID, creation flags,
   suspended/running state, and whether the address is in a loaded image, private
   allocation, mapped section, module slack, shellcode stub, or exported routine.
7. Disassembly or decompilation of the start routine and its reachable callees,
   including branch conditions, API arguments, resolved imports, decoded config,
   and resulting data structures or behaviors.
8. Runtime state when available: registers, stack, call stack, thread state,
   execution timing, return/exit status, exceptions, waits, and synchronization.
9. Success, failure, timeout, rollback, handle closing, remote-memory cleanup, and
   termination branches.
10. Correlated file, registry, child-process, module, network, credential, payload,
    persistence, or cleanup effects, joined by PID/TID/address and timestamp.

## Static Analysis Procedure

Start at the real entry path: OEP/TLS callback/export or managed entry point, then
follow reachable control flow through target selection, handle acquisition,
allocation or section mapping, payload construction, remote write/map, protection
change, thread creation or redirection, start routine, and cleanup. Use strings and
xrefs only to refine this established path; never infer injection from a string.

- Recover exact API arguments and branch conditions at every stage.
- Trace dynamically resolved APIs back to their resolver and decoded names/hashes.
- Reconstruct embedded or generated payload bytes when possible and analyze the
  recovered architecture with the appropriate disassembler.
- If the start address is an exported function, identify the exact module/export
  and analyze how the argument is interpreted.
- If the start address exists only at runtime, state that limitation and request a
  dump plus the base/size/protection metadata needed to map it correctly.

## Dynamic Analysis Procedure

Run only in an explicitly authorized isolated environment. Start monitoring before
execution and instrument both the thread-creation mechanism and its precursors:
process/handle open, allocation or section creation/mapping, cross-process write,
protection change, context/APC setup, and resume/creation.

At each event capture source/target PID and TID, all relevant arguments and return
values, buffer bytes and lengths, base addresses and protections, start address and
argument, new TID, UTC timestamp, registers, stack/call stack, and screenshots or
structured traces. Dump the target region after the final write and before first
execution when possible, then capture post-execution state. Hash every dump and map
its offsets back to the recorded remote base.

Follow the new or redirected thread until the start routine and reachable behavior
are understood, it exits, or a concrete capture limitation prevents progress. Do
not treat a debugger, sandbox helper, EDR component, or analyst tool's own injection
as sample behavior; identify signer/path/parent/timing and separate tool activity.

## Log and Sandbox Evidence

Correlate all available process-access, memory, thread, image-load, call-stack,
network, and file/registry events. A remote-thread alert without start-address and
memory provenance is incomplete. Preserve the alert but name the missing telemetry
and route the sample to static or isolated dynamic analysis.

Distinguish:

- `confirmed injection`: the cross-process chain and executable start region are
  supported by direct code or runtime evidence;
- `suspected injection`: partial chain or reliable alert, with named missing links;
- `API capability only`: imports, strings, dead code, or unresolved wrappers;
- `benign/tool activity`: security software, debugger, accessibility, updater, or
  other explained cross-process behavior.

## Reporting and Completion Gate

Every report that mentions remote-thread injection must include a compact chain:

`source process -> target/handle -> remote memory/write or map -> protection ->
thread start + argument -> start routine/callees -> observed effects -> cleanup`

Include addresses, sizes, APIs/call sites, process identities, payload hashes, and
evidence source where available. ATT&CK `T1055` is a classification, not an analysis.

The branch is complete only when the start routine and its reachable behavior have
been analyzed, or when the report explicitly lists the missing artifact and the
exact next capture needed. Never end with only "remote thread detected."
