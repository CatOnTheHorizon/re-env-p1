# Debug-v2 readiness

## vmrun-only quick start (no MCP host)

When the `vmware-dynamic-analysis` MCP server is NOT available in the current host,
do NOT write ad-hoc orchestration scripts. Use the runbook and template:

- Runbook (startup/detonation/teardown SOP + environment fact sheet):
  [vm-runbook.md](vm-runbook.md)
- One-command detonation: `python -u scripts/vm_detonate.py --sample <path>` (auto:
  isolation → revert baseline → boot → stage → non-blocking detonate → collect →
  stop + revert; progress heartbeat in `detonate_status.json`)
- Guest credentials: Windows Credential Manager keyring, service
  `codex-vmware-analysis` — entry `guest-user` stores the **username** (`amst`),
  entry `<username>` stores the **password**:
  `keyring.get_password('codex-vmware-analysis','guest-user')`. These are NOT in
  `~/.codex/memory/credentials.md` (that file holds the other VM, Win10-Sandbox).
- Whatever happens, the session must end with the teardown sequence (stop + revert
  baseline) — see "关闭序列" in vm-runbook.md. SR-206178 (2026-10-31) lost ~1h to
  credential archaeology, a deadlocked orchestrator, and a VM that was never shut down.

## Maintained VM

- VMX: `D:\VMwareLab\Analysis-Debug-v2\Analysis-Debug-v2.vmx`
- x64dbg path (guest): `<HOME>\Desktop\x64dbg_2022_09_04\release\x64\x64dbg.exe` (x64 debuggee) / `release\x32\x32dbg.exe` (x32). The root `release\x64dbg.exe` does NOT exist; the launcher is `release\x96dbg.exe`. Plugin dir: `release\x64\plugins` (has `x64dbg_sync.dp64`); `release\x32\plugins` is empty.
- Single maintained baseline: `Debug-v2-Base-20261025` (flattened 2026-10-25 from the
  old 36-snapshot chain; historical snapshot names no longer exist — SR-198109 and
  other case evidence lives in `artifacts\sr198109*` and case directories, not in
  snapshots).
- Ordinary tool updates and repeated runs do NOT create snapshots: run inside a
  session snapshot and restore it, then the VM returns to the baseline.
- Create a new named baseline only for a materially distinct tool or network state,
  with explicit user approval, replacing the previous baseline one-for-one.
- Control-plane rules: see `GOVERNANCE.md` in the project root (`vmware-dynamic-analysis`).

## Network gate

The baseline has two adapters:

- `ethernet0`: host-only VMnet1, normally `192.168.35.0/24`, for ret-sync, bridge,
  x64dbg control, and evidence transfer.
- `ethernet1`: NAT, for temporary agent/tool installation and authorized outbound
  traffic. It normally supplies the default route.

Before a sample:

1. Record `ipconfig /all`, route table, DNS, proxy settings, and adapter state.
2. Explicitly select `host-only` or `host-only+NAT` in the job record.
3. For host-only, disconnect ethernet1 and require no default route.
4. For NAT, keep host-only reachable, record the NAT gateway and Clash listener,
   and require HTTP Debugger readiness before relying on plaintext HTTPS evidence.
5. Stop immediately on an unexpected route, adapter, DNS, or proxy change.

## Guest Codex bridge gate

The guest bridge is expected to listen on TCP `9235` at the guest. A readiness result
must include bridge health, worker health, Codex CLI version, active user/session,
and the path used for the job. Do not put API keys in the result or bridge logs.

## Evidence preflight

Record before execution:

- UTC timestamp and job ID
- sample path, SHA-256, size
- VMX and snapshot name
- VM power state and VMware version
- adapter/IP/route/proxy state
- x64dbg, ScyllaHide, Procmon, ProcDump, PE-sieve, HTTP Debugger, Clash versions
- active monitoring processes and output directories

The guest must write a `result.json` containing status, observations, limitations,
next action, and an artifact list with guest path, size, SHA-256, category, timestamp,
and description. The host must independently hash copied artifacts.

## HTTP Debugger note

Use the desktop interactive instance, not `HTTPDebuggerUI.exe /?` from a guest service
session. Validate capture with a benign HTTPS request before sample execution; preserve
the session XML and JSON/TSV export where available.

## Debug-job mode (preferred for deep debugging)

Deep debugging goes through the debug-job pipeline, not per-step MCP round trips:
author one `debug-job/v1` plan (see `vmware-dynamic-analysis\debug_orchestrator.py`
compile_plan for the schema) → `start_debug_job` → poll `get_debug_job` →
`collect_debug_job` for the hashed evidence summary. Design and operational
semantics: `deepseek-harness\default-workspace\vm-env-audit\04_调试自动化架构.md`.

User-facing direct console: `python debug_console.py` (chat with the in-guest
Codex agent over the interactive channel; `!`-commands for zero-LLM raw access).

## Hard-won troubleshooting lessons (2026-10-25)

- **VIX single-arg limit**: `runProgramInGuest` with one big `-EncodedCommand`
  hangs in Tools at ~6-8KB and fails host-side at ~15.5KB (WinError 206).
  Deliver scripts by file transfer and execute with `-File`.
- **cmd.exe hangs in vmrun (2026-10-28)**: `runProgramInGuest cmd.exe /c <any command>`
  hangs indefinitely (timeout 124) when VMware Tools is "running" but the guest
  has an interactive console session issue. Direct .exe invocation works fine
  (hostname.exe, tasklist.exe). **Fix: always use PowerShell with `-File` to
  execute `.ps1` scripts** — write the script locally, CopyFileFromHostToGuest,
  then `runProgramInGuest powershell.exe -NoProfile -ExecutionPolicy Bypass -File <path>`.
  Inline `-Command` with complex escaping is unreliable in vmrun. This is a
  permanent workflow rule, not a transient bug.
- **vmvss (Volume Shadow Copy) Stopped is normal**: `vmvss` service shows Stopped
  on Debug-v2 even when vmtools is Running — this does not affect vmrun guest
  operations or file transfer.
- **Guest Codex bridge on TCP 9235 is separate from vmrun**: bridge health
  (`http://192.168.35.128:9235/jobs`) can return 200 while vmrun guest ops are
  broken. Bridge and vmrun are independent transport layers.
- **Black screenshots**: `vmrun captureScreen` returns a byte-identical black
  frame when the Workstation UI has no tab open for the VM. Fix on the host:
  `vmware.exe <vmx>` to reopen the console tab; guest-side wake cannot fix it.
- **Focus before evidence screenshots**: run the focus step (guest PowerShell
  ShowWindowAsync+SetForegroundWindow on x64dbg) or the debugger may be
  backgrounded in the capture.
- **@rip breakpoints are one-shot**: after a hit resumes, the address usually
  never executes again (GUI apps block in message loops). For repeat hits,
  resolve module+RVA at planning time.
- **stop_vm confirmation** must be exactly `'STOP VM'`.

## No-debugger unpacking route for 32-bit VMP (validated 2026-10-25, SR-205242)

The debug-job pipeline only controls x64 debuggees: the custom codex_breakpoint_v1
gateway plugin is deployed as `x64dbg_sync.dp64` only; `x32\plugins` is empty, so
x32dbg has no bridge. For 32-bit VMP-family samples do NOT fight this — use the
session pipeline with live memory forensics instead:

1. `create_analysis_session` → `prepare_analysis_session(network_mode="host-only")`
   (if the VM is in host-only+nat, stop VM with STOP VM, flip
   `ethernet1.startConnected` in the VMX, boot, verify observed mode, then prepare).
2. `capture_session_state(pre)` → start Procmon directly (unfiltered, /BackingFile)
   → `execute_staged_sample(confirmation=sha12, wait=False)`.
3. One guest PowerShell pass (~90s): find PID → Sleep 45 → pe-sieve twice —
   `/dmode 3` (realigned+IAT) and `/dmode 0` (virtual) — args `/json /jlvl 2
   /threads /shellc 1 /data 3 /iat 2 /imp 4`; then `procdump64 -ma`.
   This pe-sieve build has NO `/dmp` flag; dumping is automatic for detected modules.
4. Ransomware note: samples often stall on a DNS connectivity check
   (`microsoft.com` loop) before encrypting under host-only — the stall IS the
   expected behavior evidence; scan while the process is alive, it keeps sleeping.
5. Collect: pesieve zip + full dmp + PML (500MB copies need direct vmrun with
   timeout 900, not collect_from_guest's 180s) → CSV export via
   `Procmon64 /OpenLog <pml> /SaveAs <csv>` → dropped persistence copy.
6. Implant analysis: pe-sieve REALIGNED dumps of MEM_PRIVATE implanted PEs load
   straight into IDA (`idat.exe -A -S"script"`) even with imp_rec IMP_NOT_FOUND —
   TeslaCrypt-style shells resolve APIs dynamically (ROT13 module names + ROL7
   hash resolver), so reconstruct imports manually from the decompilation.
7. Register evidence via sessions.register_artifact (hashed filenames get a
   `_xxxxxxx` suffix — map relative_paths from the manifest when adding findings),
   `add_session_finding` → `finalize_analysis_session` → `restore_analysis_session`
   (revert re-boots into the snapshot's NIC state; power-cycle the VM after
   restoring the VMX adapter line to return to host-only+nat default).

## Long-term VM optimization checklist (2026-10-28)

1. **All guest commands via PowerShell `-File`**: Never use `cmd.exe /c` inline —
   it hangs under vmrun regardless of Tools state. Write `.ps1` scripts to host,
   CopyFileFromHostToGuest, then `runProgramInGuest powershell.exe -NoProfile
   -ExecutionPolicy Bypass -File <path>`.
2. **vmvss service**: Set to Manual + start it once. Stopped vmvss doesn't block
   vmrun but may affect VSS-based evidence collection.
3. **VMPrep scheduled task**: A SYSTEM scheduled task can pre-create working
   directories and set up environment on each boot (not yet configured — create
   when needed).
4. **x64dbg location**: `<HOME>\Desktop\x64dbg_2022_09_04\release\x64\x64dbg.exe`.
   Launcher `x96dbg.exe` at `release\` root. Plugin `x64dbg_sync.dp64` in
   `release\x64\plugins\` only (x32 has no bridge plugin).
5. **vmrun inline limits**: Single-argument `-EncodedCommand` hangs at 6-8KB;
   fails at 15.5KB. All complex guest operations go through script files.
6. **ret-sync bridge**: Guest bridge at TCP 9235 (host 192.168.35.128) and
   x64dbg ret-sync listener at host 192.168.35.1:9234 are independent from vmrun.
   Bridge can be healthy while vmrun is broken and vice versa.
7. **Guest credentials**: `codex-vmware-analysis` in Windows Credential Manager
   (keyring), username `amst`. Full lookup pattern and the complete vmrun-only
   startup/teardown SOP live at the TOP of this file and in
   [vm-runbook.md](vm-runbook.md) — entry `guest-user` stores the username, the
   password is stored under the username entry.

## x64dbg breakpoints for Silver Fox NSec toolkit (SR-205197, 2026-10-28)

For stage-3 (wsmsvc.dll) C2 config extraction:
1. Load `wsmsvc_loadable.dll` (reconstructed from LZSS output, standard PE, entry=0x91CA8, ImageBase=0x180000000)
2. Set breakpoint at RVA `0x1DB60` (ChaCha20 core — "expand 32-byte k" constant confirmed)
3. DllMain(base, 1, 0) triggers CRT static constructor → key material container populated
4. Config decrypt function 0x1ECC0 → 0x1EBF0 → 0x1DB60 (ChaCha20)
5. At breakpoint: key32 = [rcx], nonce = [rdx] (12 bytes, counter included)
6. Config ciphertext: RVA 0xB6059, 0xA94 bytes (in .data section)
7. Known prior campaign C2: `18.167.217.149:8080` (SR-199054, 2026-09); current config is per-chain encrypted
