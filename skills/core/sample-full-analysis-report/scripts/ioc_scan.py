#!/usr/bin/env python3
"""ioc_scan.py — 静态字符串提取与 IOC 扫描，输出 markdown（报告第 3 章字符串分析 + 第 5 章 IOC 数据源）。

用法: python ioc_scan.py <file> [--min-len 6] [--limit 40]
提取 ASCII + UTF-16LE 字符串，按类别输出：网络指标（URL/IP/域名/邮箱）、
路径与持久化、注册表、可疑 API/命令、互斥体线索、其他高价值串。
纯静态读取，不执行样本。
"""
import sys, os, re, argparse
from collections import Counter

RE_URL = re.compile(r"(?:(?:https?|ftp)://|www\.)[^\s\"'<>|]{4,120}", re.I)
RE_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
RE_DOMAIN = re.compile(r"(?<![\w.@-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+(?:cc|top|xyz|com|net|org|cn|info|biz|ru|su|tk|ml|ga|cf|gq|pw|icu|online|site|shop|club|link|click|vip|win|loan|party|science|stream|download|racing|review)(?![\w.-])", re.I)
RE_EMAIL = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12}")
RE_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\|%(?:APPDATA|TEMP|SYSTEMROOT|PROGRAMDATA|WINDIR|LOCALAPPDATA|PROGRAMFILES)[^%]*%)[^\s\"'<>|]{3,100}", re.I)
RE_REG = re.compile(r"(?:HKLM|HKCU|HKEY_[A-Z_]+|SOFTWARE\\\\?|System\\\\?CurrentControlSet)[^\s\"'<>|]{3,110}")
RE_CMD = re.compile(r"(?:cmd\.exe|powershell|rundll32|regsvr32|mshta|wscript|cscript|schtasks|sc\s+create|netsh|certutil|bitsadmin|msiexec|wevtutil\s+cl|vssadmin|bcdedit)[^\s\"'<>|]{0,90}", re.I)
RE_MUTANT = re.compile(r"(?:Global\\\\|Local\\\\)?[A-Za-z0-9_!$]{6,40}(?=(?:Mutex|Mutant))|(?:Mutex|Mutant)[A-Za-z0-9_!$]{2,40}", re.I)

def extract_strings(data, min_len):
    out = []
    # ASCII
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append(m.group().decode("ascii", errors="replace"))
    # UTF-16LE
    for m in re.finditer((rb"(?:[\x20-\x7e]\x00){%d,}" % min_len), data):
        out.append(m.group().decode("utf-16-le", errors="replace"))
    return out

def uniq_keep_order(items, cap=4000):
    seen, out = set(), []
    for x in items:
        if x not in seen:
            seen.add(x); out.append(x)
            if len(out) >= cap: break
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--min-len", type=int, default=6); ap.add_argument("--limit", type=int, default=40)
    a = ap.parse_args()
    if not os.path.isfile(a.file):
        print(f"错误：文件不存在 {a.file}"); return 1
    data = open(a.file, "rb").read()
    strs = uniq_keep_order(extract_strings(data, a.min_len))
    print(f"# IOC 扫描：{os.path.basename(a.file)}（{len(data):,} B，提取字符串 {len(strs)} 条）\n")

    def pick(rx, src=None, tag_version=False):
        hits = []
        for s in (src or strs):
            for m in rx.finditer(s):
                v = m.group().rstrip(".,;:)]>\n")
                if tag_version and re.search(r"[Vv]ersion|文件版本|产品版本", s):
                    v = f"{v}（疑似版本号，低置信度）"
                hits.append(v)
        return uniq_keep_order(hits)

    sections = [
        ("网络指标", [
            ("URL", pick(RE_URL)), ("IP", pick(RE_IP, tag_version=True)), ("域名", pick(RE_DOMAIN)), ("邮箱", pick(RE_EMAIL)),
        ]),
        ("路径与持久化", [
            ("文件路径", pick(RE_PATH)), ("注册表", pick(RE_REG)), ("命令行", pick(RE_CMD)), ("互斥体线索", pick(RE_MUTANT)),
        ]),
    ]
    ioc_total = 0
    for title, groups in sections:
        print(f"## {title}\n")
        for gname, items in groups:
            if not items: continue
            ioc_total += len(items)
            print(f"### {gname}（{len(items)}）\n")
            for x in items[:a.limit]: print(f"- `{x}`")
            if len(items) > a.limit: print(f"- …其余 {len(items) - a.limit} 条见完整字符串")
            print()
    if ioc_total == 0:
        print("未提取到结构化 IOC（若样本含运行时解密，需动态/逆向获取——写进报告限制）。\n")

    # 可疑关键词命中（固定词表，大小写敏感 + 词边界，避免 Bottom 匹配 Bot 类误报）
    KW = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
          "ZwUnmapViewOfSection", "SetThreadContext", "NtSetInformationProcess", "IsDebuggerPresent",
          "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "WinExec", "ShellExecute",
          "CryptEncrypt", "CryptDecrypt", "WinHttpOpen", "InternetOpen", "WSAStartup", "GetAsyncKeyState",
          "SetWindowsHookEx", "RunMRU", "CurrentVersion\\Run", "schtasks", "GetForegroundWindow"]
    counts = Counter()
    for s in strs:
        for kw in KW:
            if re.search(rf"\b{re.escape(kw)}", s): counts[kw] += 1
    if counts:
        print("## 可疑关键词命中\n")
        print("| 关键词 | 次数 |\n| --- | --- |")
        for k, n in counts.most_common(20): print(f"| {k} | {n} |")
        print()
    print("> 注：字符串为静态明文提取；解密型样本（隐式字符串/配置加密）需结合逆向与动态通道。IOC 入报告前过 defang_ioc.py。")
    return 0

if __name__ == "__main__":
    sys.exit(main())
