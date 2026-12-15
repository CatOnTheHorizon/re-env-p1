"""guest_session.py — reusable Debug-v2 guest session helper (2026-11-28, distilled from the
RONINGLOADER-rehunt session's 5 environment-level failures).

Import and use instead of hand-rolling vmrun/subprocess drivers:

    import sys
    sys.path.insert(0, r"C:\\Users\\amst\\.agents\\skills\\vmware-dynamic-analysis\\scripts")
    from guest_session import GuestSession
    gs = GuestSession()                      # creds from keyring
    gs.ensure_snapshot(gs.SCENE_RONING)      # or gs.BASELINE
    gs.cmd("dir C:\\evidence > C:\\evidence\\x.txt 2>&1")
    gs.ps_enc("Get-Process | ... | Out-File C:\\evidence\\y.txt")
    rc, out = gs.pull("C:\\evidence\\y.txt", r"E:\\case\\y.txt")

Encoding facts this module encodes (all measured 2026-11-28):
1. subprocess pipes hang forever on vmrun stop/revert: VMware backend children inherit the
   pipe handles, communicate() never sees EOF, and subprocess.run(timeout=) NEVER fires.
   -> ALL vmrun invocations redirect stdout/stderr to temp files.
2. PowerShell direct via runProgramInGuest (-File / EncodedCommand) exits 1 on both
   20261025 and 20261118 snapshots.  The working channel is
   `cmd.exe /c powershell -NoProfile -EncodedCommand <b64>` (cmd /c itself works;
   runScriptInGuest and wscript.exe hang -> never use).
3. revertToSnapshot restores the .vmx too: NIC isolation edits must be done AFTER revert,
   BEFORE start (ethernet1.present=FALSE for host-only work).
4. Guest toolchain must be x64: the shipped pe-sieve.exe / hollows_hunter.exe are 32-bit
   and silently fail on x64 processes.  x64 pe-sieve lives at
   C:\\Tools\\CodexLab\\pe-sieve\\pe-sieve64.exe (latest zip via
   https://github.com/hasherezade/pe-sieve/releases/latest/download/pe-sieve64.zip).
   No x64 hollows-hunter zip exists -> all-process survey = loop pe-sieve64 over PIDs.
5. Service name != process name (MicrosoftEdgeElevationService -> elevation_service.exe).
   Always build the mapping with `tasklist /svc /fo csv` first.
6. vmrun TimeoutExpired tracebacks echo -gp values -> every string this module returns is
   passed through redact().
7. AntiAnti snapshot (Debug-v2-Base-20261118-AntiAnti) has a broken vmtoolsd exec RPC
   (file ops fine, ALL program exec fails) and no AV running -> do not use it.
"""
import base64
import datetime
import hashlib
import keyring
import os
import re
import subprocess
import tempfile
import time

VMRUN = r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"
VMX = r"D:\VMwareLab\Analysis-Debug-v2\Analysis-Debug-v2.vmx"
SERVICE = "codex-vmware-analysis"
CMD = r"C:\Windows\System32\cmd.exe"
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
BASELINE = "Debug-v2-Base-20261128-Tools64"          # x64 pe-sieve 0.4.1.1 + dirs + UAC preset (2026-11-28)
LEGACY_BASELINE = "Debug-v2-Base-20261025"           # fallback, kept
SCENE_RONING = "run-20261128T2017-roningloader-fullchain"
EVID = "C:\\evidence"
SAMPLES = "C:\\samples"
TOOLS_PESIEVE64 = r"C:\Tools\CodexLab\pe-sieve\pe-sieve64.exe"


def _ts():
    return datetime.datetime.now().strftime("%H:%M:%S")


def _redact(s):
    """Scrub -gp credential values from any vmrun output/traceback text."""
    if s is None:
        return ""
    s = re.sub(r"('-gp',\s*)'[^']*'", r"\1***", s)
    s = re.sub(r"(-gp\s+)[^\s]+", r"\1***", s)
    return s


class GuestSession:
    def __init__(self, log=print, user=None, pwd=None):
        self.log = log
        self.user = user or keyring.get_password(SERVICE, "guest-user")
        self.pwd = pwd or keyring.get_password(SERVICE, self.user)
        if not self.user or not self.pwd:
            raise SystemExit(f"guest credentials unavailable in keyring service {SERVICE}")
        self.auth = ["-gu", self.user, "-gp", self.pwd]
        self._task_seq = 0

    # ---------- core vmrun (file-redirected, hang-proof) ----------
    def vmrun(self, *args, timeout=180):
        """Run vmrun with stdout/stderr redirected to temp files (pipe handles from
        VMware backend children make pipe-based communicate() hang forever)."""
        self._task_seq += 1
        out_f = os.path.join(tempfile.gettempdir(), f"vmrun_out_{os.getpid()}_{self._task_seq}.txt")
        err_f = os.path.join(tempfile.gettempdir(), f"vmrun_err_{os.getpid()}_{self._task_seq}.txt")
        try:
            with open(out_f, "wb") as fo, open(err_f, "wb") as fe:
                p = subprocess.Popen([VMRUN] + self.auth + list(args),
                                     stdout=fo, stderr=fe, stdin=subprocess.DEVNULL)
                try:
                    p.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=30)
                    return -99, f"TIMEOUT after {timeout}s: {_redact(' '.join(args[:2]))}"
            out = _redact(open(out_f, encoding="utf-8", errors="replace").read().strip())
            err = _redact(open(err_f, encoding="utf-8", errors="replace").read().strip())
            text = (out + (" " + err if err and err not in out else "")).strip()
            return p.returncode, text[:400]
        finally:
            for f in (out_f, err_f):
                try:
                    os.remove(f)
                except OSError:
                    pass

    # ---------- exec channels (only the proven ones) ----------
    def cmd(self, expr, timeout=120):
        """cmd.exe /c <expr> — the always-working channel. Append your own redirections."""
        return self.vmrun("runProgramInGuest", VMX, CMD, "/c " + expr + " & exit /b 0", timeout=timeout)

    def ps_enc(self, ps_body, timeout=200):
        """PowerShell via cmd /c + EncodedCommand (utf-16-le b64). Direct PowerShell
        invocation is broken on current snapshots — always go through this."""
        enc = base64.b64encode(ps_body.encode("utf-16-le")).decode("ascii")
        return self.cmd("powershell -NoProfile -EncodedCommand " + enc, timeout=timeout)

    def ps_file(self, local_ps1, guest_name=None, args="", timeout=200):
        """Copy a .ps1 to C:\\evidence and run with -File through the cmd wrapper."""
        name = guest_name or os.path.basename(local_ps1)
        rc, out = self.push(local_ps1, EVID + "\\" + name)
        if rc != 0:
            return rc, out
        return self.cmd(f"powershell -NoProfile -ExecutionPolicy Bypass -File {EVID}\\{name} {args}".strip(),
                        timeout=timeout)

    # ---------- file ops ----------
    def push(self, local, guest, timeout=300):
        return self.vmrun("CopyFileFromHostToGuest", VMX, local, guest, timeout=timeout)

    def pull(self, guest, local, timeout=300):
        os.makedirs(os.path.dirname(local) or ".", exist_ok=True)
        return self.vmrun("CopyFileFromGuestToHost", VMX, guest, local, timeout=timeout)

    def pull_text(self, guest, encodings=None):
        """Pull to a temp file and return decoded text. Auto-sniffs BOM/encoding:
        PS Out-File default is UTF-16LE (no BOM until PS7), -Encoding utf8 writes BOM."""
        tmp = os.path.join(tempfile.gettempdir(), "gs_pull_" + hashlib.md5(guest.encode()).hexdigest()[:8] + ".txt")
        rc, out = self.pull(guest, tmp, timeout=180)
        if rc != 0:
            return None
        raw = open(tmp, "rb").read()
        if raw.startswith(b"\xef\xbb\xbf"):
            return raw.decode("utf-8-sig", "replace")
        if raw.startswith(b"\xff\xfe"):
            return raw.decode("utf-16", "replace")
        if len(raw) >= 2 and raw[1] == 0 and raw[0] != 0:
            return raw.decode("utf-16-le", "replace")
        return raw.decode("utf-8", "replace")

    def ls(self, guest_dir):
        return self.vmrun("listDirectoryInGuest", VMX, guest_dir)

    # ---------- lifecycle ----------
    def tools_state(self):
        return self.vmrun("checkToolsState", VMX, timeout=120)[1]

    def wait_tools(self, max_wait=240):
        for _ in range(max_wait // 10):
            if self.tools_state() == "running":
                return True
            time.sleep(10)
        return False

    def ensure_snapshot(self, snapshot=BASELINE, timeout=900):
        """Stop (if running) -> revert -> start -> wait tools. Remember: revert restores
        the .vmx too; do NIC edits AFTER this call and BEFORE detonating."""
        rc, out = self.vmrun("list", timeout=60)
        running = "Analysis-Debug-v2" in out
        if running:
            self.log(f"[{_ts()}] stopping VM")
            self.vmrun("stop", VMX, "hard", timeout=600)
        self.log(f"[{_ts()}] reverting to {snapshot}")
        self.vmrun("revertToSnapshot", VMX, snapshot, timeout=timeout)
        self.log(f"[{_ts()}] booting")
        self.vmrun("-T", "ws", "start", VMX, timeout=300)
        ok = self.wait_tools()
        self.log(f"[{_ts()}] tools={'running' if ok else 'NOT READY'}")
        self.ensure_dirs()
        return self.health_check()

    def ensure_dirs(self):
        self.ps_enc("foreach ($d in 'C:\\evidence','C:\\samples') { "
                    "New-Item -ItemType Directory -Force -Path $d | Out-Null }; exit 0", timeout=60)

    def health_check(self):
        """Roundtrip probe: guest write -> host pull -> content match."""
        stamp = str(time.time())
        rc, _ = self.cmd(f"echo {stamp} > {EVID}\\health.txt 2>&1")
        text = self.pull_text(EVID + "\\health.txt") or ""
        ok = stamp in text
        self.log(f"[{_ts()}] health_check: {'OK' if ok else 'FAIL'}")
        return ok

    def set_uac_silent(self):
        return self.ps_enc(
            r"Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' "
            "-Name ConsentPromptBehaviorAdmin -Value 0 -Type DWord; exit 0", timeout=60)

    def containment_check(self):
        """Return (ok, detail). ok=True when no default route (host-only isolation)."""
        t = self.pull_text_enc(self.cmd_route()) or ""
        isolated = "0.0.0.0" not in t
        return isolated, ("isolated" if isolated else "DEFAULT ROUTE PRESENT")

    def cmd_route(self):
        self.cmd(f"route print > {EVID}\\route_now.txt 2>&1", timeout=90)
        return EVID + "\\route_now.txt"

    def pull_text_enc(self, guest_path):
        return self.pull_text(guest_path)

    def capture_screen(self, path):
        return self.vmrun("captureScreen", VMX, path, timeout=120)

    # ---------- interactive session (GUI) ----------
    def wait_guest_file(self, guest_path, timeout=300, poll=3):
        """Poll FileExistsInGuest until the file appears. Returns True/False."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            rc, out = self.vmrun("fileExistsInGuest", VMX, guest_path, timeout=30)
            if rc == 0 and "exists" in out.lower():
                return True
            time.sleep(poll)
        return False

    def run_interactive_ps(self, local_ps1, guest_name=None, args="", task_name=None,
                           timeout=600, poll=3):
        """Run a PowerShell script in the logged-on desktop (session 1), elevated.

        ``runProgramInGuest`` runs in session 0 and cannot see or drive GUI windows
        (Procmon, dialogs, screenshots). This registers an Interactive/Highest
        scheduled task instead. The guest script MUST write ``<script>.done`` as its
        last action and SHOULD write progress to ``<script>.log``; this method waits
        for the done marker and returns the log text.

        The script path is C:\\evidence\\<guest_name>; args are appended verbatim to
        the -File command line, so keep them simple (paths without spaces or quote
        them yourself).
        """
        name = guest_name or os.path.basename(local_ps1)
        guest = EVID + "\\" + name
        rc, out = self.push(local_ps1, guest)
        if rc != 0:
            return rc, out
        task = task_name or ("CodexInteractive_" + re.sub(r"\W+", "_", name))
        done = guest + ".done"
        # Clear stale completion/progress markers before starting.
        self.cmd(f'del /f /q "{done}" "{guest}.log" >nul 2>&1', timeout=30)
        ps = (
            "$act=New-ScheduledTaskAction -Execute "
            "'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' "
            f"-Argument '-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"{guest}\" {args}'; "
            "$pr=New-ScheduledTaskPrincipal -UserId ($env:USERDOMAIN+'\\'+$env:USERNAME) "
            "-LogonType Interactive -RunLevel Highest; "
            f"Register-ScheduledTask -TaskName '{task}' -Action $act -Principal $pr -Force | Out-Null; "
            f"Start-ScheduledTask -TaskName '{task}';"
        )
        rc, out = self.ps_enc(ps, timeout=120)
        if rc != 0:
            return rc, out
        if not self.wait_guest_file(done, timeout=timeout, poll=poll):
            return -98, f"interactive task timeout ({timeout}s): {task}"
        text = self.pull_text(guest + ".log") or ""
        return 0, text

    # ---------- large-file staging ----------
    def push_if_changed(self, local, guest, force=False, timeout=900):
        """Copy a large file only when the guest copy's size differs.

        Procmon PMLs are 0.5-5 GB; re-copying on every capture costs minutes. Size is
        a cheap cache key for immutable run logs; pass force=True for mutable files.
        """
        if not force:
            try:
                size = os.path.getsize(local)
                rc, out = self.cmd(f'for %I in ("{guest}") do @echo %~zI', timeout=60)
                m = re.search(r"\b(\d+)\b", out or "")
                if m and int(m.group(1)) == size:
                    return 0, f"unchanged ({size} bytes)"
            except OSError:
                pass
        return self.push(local, guest, timeout=timeout)

    def ensure_dir(self, guest_dir):
        return self.ps_enc(
            f"New-Item -ItemType Directory -Force -Path '{guest_dir}' | Out-Null; exit 0",
            timeout=60)

    # ---------- intel helpers ----------
    def service_pid_map(self):
        """tasklist /svc /fo csv -> {service_name_lower: (pid, process_name)}"""
        self.ps_enc("tasklist /svc /fo csv | Out-File C:\\evidence\\tasklist_svc.csv -Encoding utf8; exit 0",
                    timeout=120)
        t = self.pull_text(EVID + "\\tasklist_svc.csv") or ""
        m = {}
        import csv as _csv
        for row in _csv.reader(t.splitlines()):
            if len(row) >= 3 and row[1].strip().isdigit():
                for svc in row[2].split(","):
                    m[svc.strip().lower()] = (row[1].strip(), row[0].strip())
        return m

    def pesieve(self, pid, outdir_guest, scan_dir=None, exe=None, flags="/shellc /imp 3 /json /quiet"):
        """Run x64 pe-sieve on a PID via the cmd channel, JSON to stdout file."""
        exe = exe or TOOLS_PESIEVE64
        scan_dir = scan_dir or (EVID + "\\pesieve\\" + str(pid))
        self.ps_enc(f"New-Item -ItemType Directory -Force -Path '{scan_dir}' | Out-Null; exit 0", timeout=60)
        return self.cmd(f'"{exe}" /pid {pid} /dir "{scan_dir}" {flags}', timeout=180)


if __name__ == "__main__":
    gs = GuestSession()
    print("state:", gs.tools_state())
    print("health:", gs.health_check())
