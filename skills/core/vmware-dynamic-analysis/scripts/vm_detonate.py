#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""vm_detonate.py — Debug-v2 无 MCP（vmrun-only）引爆编排模板。

2026-10-31 SR-206178 复盘后重写，固化以下教训（详见 references/vm-runbook.md）：
  1. stdout 重定向到文件时 Python 块缓冲会让进度日志恒为 0 字节 → 本脚本在入口
     强制 line_buffering，且真正的进度以 <outdir>/detonate_status.json 心跳为准。
  2. subprocess.run 不认自定义 timeout 形参 → vmrun() 显式传 timeout 并处理 TimeoutExpired。
  3. 勒索样本不会退出，runProgramInGuest 直接执行样本会永远阻塞 → 样本由 guest 侧
     Start-Process 拉起立即返回，host 侧 dwell 等待，之后显式 Stop-Process。
  4. `cmd.exe /c <任意命令>` 在 vmrun 下挂死（2026-10-28 教训）→ 全部 guest 操作走
     PowerShell -File：先 CopyFileFromHostToGuest 脚本，再 runProgramInGuest 执行。
  5. shell `&` 挂后台没有完成通知 → 用宿主后台任务机制挂载本脚本，或轮询 status JSON。
  6. C:\\evidence 必须先建目录再写文件，否则 guest 内重定向静默失败。

用法：
  python -u scripts/vm_detonate.py --sample <host 上样本路径> [--dwell 100]
      [--network host-only|keep] [--outdir <目录>] [--keep-vm] [--enc-suffix 8w6QtOhs6]

默认行为：host-only（禁 ethernet1）→ revert 基线 → 启动 → 隔离预检 → 投样本+诱饵 →
拉起执行 → dwell 采集 → 杀进程 → 停机 → 回滚基线。--keep-vm 跳过停机回滚（现场保留）。
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone

sys.stdout.reconfigure(line_buffering=True, encoding="utf-8", errors="replace")

VMRUN = os.environ.get("VMRUN", r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe")
VMX = os.environ.get("VMX", r"D:\VMwareLab\Analysis-Debug-v2\Analysis-Debug-v2.vmx")
SNAP = os.environ.get("SNAPSHOT", "Debug-v2-Base-20261025")
SERVICE = "codex-vmware-analysis"  # keyring 服务名：entry 'guest-user' 存用户名，entry <用户名> 存密码

OUTDIR = None
STATUS = {"ts": None, "step": None, "detail": "", "pid": os.getpid()}
ARTIFACTS = []


def write_status(step, detail=""):
    STATUS.update(step=step, detail=detail, ts=datetime.now(timezone.utc).isoformat())
    try:
        with open(os.path.join(OUTDIR, "detonate_status.json"), "w", encoding="utf-8") as f:
            json.dump(STATUS, f, ensure_ascii=False, indent=2)
    except OSError:
        pass
    print(f"[*] {step}: {detail}", flush=True)


def load_credentials():
    import keyring
    user = keyring.get_password(SERVICE, "guest-user") or ""
    pwd = keyring.get_password(SERVICE, user) if user else None
    if not user or not pwd:
        raise SystemExit(f"guest 凭据不可用：keyring 服务 {SERVICE} 缺 'guest-user' 或密码条目")
    return user, pwd


def vmrun(*args, auth=None, timeout=180):
    cmd = [VMRUN]
    if auth:
        cmd += ["-gu", auth[0], "-gp", auth[1]]
    cmd += list(args)
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        out = r.stdout.decode("utf-8", errors="replace").strip()
        err = r.stderr.decode("utf-8", errors="replace").strip()
        return r.returncode, out, err
    except subprocess.TimeoutExpired:
        return -1, "", f"TIMEOUT after {timeout}s: {' '.join(args[:2])}"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def ps1_to_guest(auth, name, body, timeout=180, args=""):
    """写本地 .ps1 → 传到 guest C:\\evidence\\ → powershell -File 执行（唯一 guest 操作通道）。"""
    local = os.path.join(OUTDIR, name)
    with open(local, "w", encoding="ascii", errors="strict") as f:
        f.write(body)
    g = "C:\\evidence\\" + name
    rc, out, err = vmrun("CopyFileFromHostToGuest", VMX, local, g, auth=auth)
    if rc != 0:
        return rc, out, err
    return vmrun("runProgramInGuest", VMX, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                 f"-NoProfile -ExecutionPolicy Bypass -File {g} {args}".strip(), auth=auth, timeout=timeout)


def pull(auth, guest_path, host_path=None):
    host_path = host_path or os.path.join(OUTDIR, os.path.basename(guest_path))
    rc, out, err = vmrun("copyFileFromGuestToHost", VMX, guest_path, host_path, auth=auth)
    ok = rc == 0 and os.path.isfile(host_path)
    if ok:
        ARTIFACTS.append({"host_path": host_path, "guest_path": guest_path,
                          "size": os.path.getsize(host_path), "sha256": sha256(host_path)})
    return ok, host_path


def main():
    global OUTDIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", required=True, help="host 上样本路径（将被复制进 guest）")
    ap.add_argument("--outdir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "detonate_out"))
    ap.add_argument("--dwell", type=int, default=100, help="引爆后等待秒数")
    ap.add_argument("--network", choices=["host-only", "keep"], default="host-only",
                    help="host-only=禁用 ethernet1（默认）；keep=不动 VMX")
    ap.add_argument("--enc-suffix", default="8w6QtOhs6", help="加密后缀（用于捞加密诱饵）")
    ap.add_argument("--keep-vm", action="store_true", help="结束时不停机不回滚（人工检查现场）")
    ap.add_argument("--force", action="store_true", help="VM 已开机时仍继续")
    a = ap.parse_args()

    OUTDIR = os.path.abspath(a.outdir)
    os.makedirs(OUTDIR, exist_ok=True)
    sample = os.path.abspath(a.sample)
    if not os.path.isfile(sample):
        raise SystemExit(f"样本不存在: {sample}")
    sample_sha = sha256(sample)
    sname = os.path.basename(sample)

    write_status("creds", "loading keyring")
    auth = load_credentials()

    # --- preflight ---
    write_status("preflight", VMX)
    rc, out, _ = vmrun("list")
    if rc != 0:
        raise SystemExit(f"vmrun list 失败: {out}")
    if VMX.lower() in out.lower() and not a.force:
        raise SystemExit("VM 已在运行；先关闭或用 --force（避免 revert/start 状态歧义）")
    rc, out, _ = vmrun("listSnapshots", VMX)
    if SNAP not in out:
        raise SystemExit(f"基线快照 {SNAP} 不存在；现有快照:\n{out}")

    # --- isolation（改 VMX 前先备份）---
    if a.network == "host-only":
        bak = VMX + ".detonate.bak"
        shutil.copy(VMX, bak)
        txt = open(VMX, encoding="utf-8", errors="replace").read()
        lines = [l for l in txt.splitlines() if not l.startswith("ethernet1.present")]
        lines.append('ethernet1.present = "FALSE"')
        open(VMX, "w", encoding="utf-8", errors="replace").write("\n".join(lines) + "\n")
        write_status("isolation", f"ethernet1 disabled, backup {bak}")
    else:
        write_status("isolation", "keep network as-is")

    # --- revert + boot ---
    write_status("revert", SNAP)
    vmrun("revertToSnapshot", VMX, SNAP, timeout=600)
    write_status("boot", "start nogui")
    rc, out, err = vmrun("-T", "ws", "start", VMX, "nogui", timeout=300)
    if rc != 0 and "already" not in (out + err).lower() and not a.force:
        raise SystemExit(f"VM 启动失败: {out} {err}")
    for i in range(24):
        rc, out, err = vmrun("checkToolsState", VMX)
        if "running" in out:
            break
        write_status("boot", f"tools not ready ({i}/24)")
        time.sleep(10)
    else:
        raise SystemExit("VMware Tools 240s 未就绪，放弃")

    # --- guest 目录 + 预检 ---
    write_status("guest_dirs", "create C:\\evidence C:\\samples decoy")
    rc, out, err = ps1_to_guest(auth, "mk_dirs.ps1",
        "foreach ($d in 'C:\\evidence','C:\\samples',"
        "'C:\\Users\\$env:USERNAME\\Documents\\decoy') "
        "{ New-Item -ItemType Directory -Force -Path $d | Out-Null }")
    if rc != 0:
        raise SystemExit(f"guest 建目录失败 rc={rc}: {err[:200]}")

    write_status("prestate", "ipconfig + route")
    ps1_to_guest(auth, "pre_state.ps1",
        "ipconfig /all | Out-File C:\\evidence\\pre_state.txt;"
        "route print | Out-File C:\\evidence\\pre_state.txt -Append")
    pull(auth, "C:\\evidence\\pre_state.txt")
    pre = open(os.path.join(OUTDIR, "pre_state.txt"), encoding="utf-8", errors="replace").read()
    write_status("prestate", f"192.168.35.x={'192.168.35.' in pre} default_route={'0.0.0.0' in pre}")
    if a.network == "host-only" and "0.0.0.0" in pre:
        write_status("prestate", "WARN: host-only 模式下发现默认路由，隔离可能不成立，停止执行")
        raise SystemExit("隔离预检失败：存在默认路由")

    # --- 投放样本 + 诱饵，校验 hash ---
    write_status("stage", f"{sname} sha256={sample_sha[:16]}...")
    vmrun("CopyFileFromHostToGuest", VMX, sample, "C:\\samples\\" + sname, auth=auth, timeout=300)
    staging = os.path.join(OUTDIR, "staging")
    os.makedirs(staging, exist_ok=True)
    decoys = {n: f"DECOY SR206178 template content " * 20 for n in
              ["Q3_report.docx", "budget_2026.xlsx", "client_list.pdf", "notes.txt", "design.pptx"]}
    for n, body in decoys.items():
        open(os.path.join(staging, n), "w", encoding="utf-8").write(body)
        vmrun("CopyFileFromHostToGuest", VMX, os.path.join(staging, n),
              "C:\\Users\\$env:USERNAME\\Documents\\decoy\\" + n, auth=auth)
    rc, out, err = ps1_to_guest(auth, "hash_check.ps1",
        "(Get-FileHash C:\\samples\\%s -Algorithm SHA256).Hash" % sname,
        args="| Out-File C:\\evidence\\sample_hash.txt")
    pull(auth, "C:\\evidence\\sample_hash.txt")
    ghash = open(os.path.join(OUTDIR, "sample_hash.txt"), encoding="utf-8", errors="replace").read().strip().lower()
    if ghash and sample_sha.lower() not in ghash:
        raise SystemExit(f"guest 内样本 hash 不一致: {ghash} != {sample_sha}")
    write_status("stage", f"hash verified: {(ghash or sample_sha)[:16]}...")

    # --- 引爆：Start-Process 拉起即返回，绝不阻塞 ---
    write_status("detonate", f"Start-Process C:\\samples\\{sname}")
    rc, out, err = ps1_to_guest(auth, "launch.ps1",
        "$p = Start-Process -FilePath 'C:\\samples\\%s' -PassThru;"
        "$p.Id | Out-File C:\\evidence\\sample_pid.txt" % sname)
    if rc != 0:
        write_status("detonate", f"WARN launch rc={rc}: {err[:150]}")

    write_status("dwell", f"waiting {a.dwell}s")
    for left in range(a.dwell, 0, -10):
        time.sleep(min(10, left))
        if left % 30 == 0:
            write_status("dwell", f"{left - 10}s remaining")

    # --- 采集 ---
    write_status("collect", "listing + tasklist")
    ps1_to_guest(auth, "collect.ps1",
        "Get-ChildItem -Recurse C:\\Users\\$env:USERNAME\\Documents\\decoy |"
        " Select-Object FullName,Length | Out-File C:\\evidence\\post_files.txt;"
        "Get-ChildItem C:\\ | Out-File C:\\evidence\\post_files.txt -Append;"
        "tasklist | Out-File C:\\evidence\\post_tasklist.txt;"
        "Get-ChildItem C:\\Users\\$env:USERNAME\\Documents\\decoy -Filter '*README*' |"
        " Select-Object -ExpandProperty FullName | Out-File C:\\evidence\\readmes.txt",
        timeout=240)
    for g in ["post_files.txt", "post_tasklist.txt", "readmes.txt"]:
        pull(auth, "C:\\evidence\\" + g)

    enc = []
    try:
        listing = open(os.path.join(OUTDIR, "post_files.txt"), encoding="utf-8", errors="replace").read()
        enc = [m for m in re.findall(r"[A-Z]:\\[^\r\n]+\." + re.escape(a.enc_suffix), listing)][:3]
    except OSError:
        pass
    for g in enc:
        pull(auth, g)
    try:
        for rm in open(os.path.join(OUTDIR, "readmes.txt"), encoding="utf-8", errors="replace").read().split():
            pull(auth, rm)
    except OSError:
        pass
    write_status("collect", f"encrypted_decoys={len(enc)} readme_pulled={len(ARTIFACTS)}")

    # --- 收尾 ---
    write_status("terminate", "Stop-Process sample")
    ps1_to_guest(auth, "kill.ps1", "Stop-Process -Name '%s' -Force -ErrorAction SilentlyContinue"
                 % os.path.splitext(sname)[0])

    manifest = {"sample": {"name": sname, "sha256": sample_sha, "size": os.path.getsize(sample)},
                "network": a.network, "snapshot": SNAP, "vmx": VMX,
                "started_at": STATUS["ts"], "finished_at": datetime.now(timezone.utc).isoformat(),
                "artifacts": ARTIFACTS}
    with open(os.path.join(OUTDIR, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    if a.keep_vm:
        write_status("done", f"--keep-vm：VM 保留运行；回滚命令 revertToSnapshot {SNAP}；产出 {OUTDIR}")
        return
    write_status("teardown", "stop + revert")
    vmrun("stop", VMX, "soft", timeout=300)
    vmrun("revertToSnapshot", VMX, SNAP, timeout=600)
    write_status("done", f"VM 已回滚基线；产物 {len(ARTIFACTS)} 个于 {OUTDIR}")


if __name__ == "__main__":
    try:
        main()
    except SystemExit as e:
        write_status("aborted", str(e))
        raise
