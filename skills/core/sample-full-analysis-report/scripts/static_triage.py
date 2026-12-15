#!/usr/bin/env python3
"""static_triage.py — PE 静态体检，输出 markdown 报告片段。

用法: python static_triage.py <file>
非 PE 文件也能输出哈希与基础信息，并提示走 type-routing 对应分支。
"""
import sys, os, re, zlib, hashlib, struct, datetime

def fmt_size(n):
    if n >= 1024 * 1024: return f"{n:,} B（≈{n/1024/1024:.2f} MB）"
    if n >= 1024: return f"{n:,} B（≈{n/1024:.1f} KB）"
    return f"{n} B"

def hashes(path):
    md5, sha1, sha256, sha512 = hashlib.md5(), hashlib.sha1(), hashlib.sha256(), hashlib.sha512()
    crc = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            md5.update(chunk); sha1.update(chunk); sha256.update(chunk); sha512.update(chunk)
            crc = zlib.crc32(chunk, crc)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest(), sha512.hexdigest(), f"{crc:08x}"

MACHINE = {0x14c: "x86 (i386)", 0x8664: "x64", 0x1c0: "ARM", 0xAA64: "ARM64", 0x1c4: "ARMNT"}
SUBSYS = {1: "Native", 2: "GUI", 3: "Console", 9: "Windows CE", 14: "Xbox"}
RES_TYPE = {1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU", 5: "RT_DIALOG", 6: "RT_STRING",
            7: "RT_FONTDIR", 8: "RT_FONT", 9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE",
            12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON", 16: "RT_VERSION", 23: "RT_HTML", 24: "RT_MANIFEST"}
NET_MODULES = re.compile(r"(wininet|winhttp|ws2_32|wsock32|winsock|winldap|windns|dnsapi|urlmon|webio)", re.I)
NET_FUNCS = re.compile(r"(Internet[A-Z]|WinHttp|WSAStartup|WSASocket|URLDownload|DnsQuery|getaddrinfo|gethostby|inet_addr|\bsocket\b|\bconnect\b|\bsend\b|\bsendto\b|\brecv\b|\brecvfrom\b|\bbind\b|\blisten\b|\baccept\b)", re.I)

def esc(s):
    return str(s).replace("|", "\\|").replace("\n", " ")

def main(path):
    if not os.path.isfile(path):
        print(f"错误：文件不存在 {path}"); return 1
    data = open(path, "rb").read()
    md5, sha1, sha256, sha512, crc = hashes(path)
    print(f"# 静态体检：{os.path.basename(path)}\n")
    print("## 哈希与标识\n")
    print("| 字段 | 值 |\n| --- | --- |")
    print(f"| 文件名 | {esc(os.path.basename(path))} |")
    print(f"| 文件大小 | {fmt_size(len(data))} |")
    print(f"| MD5 | {md5} |")
    print(f"| SHA1 | {sha1} |")
    print(f"| SHA256 | {sha256} |")
    print(f"| SHA512 | {sha512} |")
    print(f"| CRC32 | {crc} |")

    if len(data) < 64 or data[:2] != b"MZ":
        magic = data[:8].hex() if data else "(空)"
        print(f"\n**非 PE 文件**（magic: {magic}）。按 type-routing.md 分支处理，不执行样本。\n")
        return 0

    import pefile
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as e:
        print(f"\n**PE 解析失败**：{e}（可能损坏或构造）\n"); return 0

    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    machine = MACHINE.get(fh.Machine, hex(fh.Machine))
    subsys = SUBSYS.get(oh.Subsystem, str(oh.Subsystem))
    ts = fh.TimeDateStamp
    tdt = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if ts else "0"
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        warn_ts = ""
        if ts and (datetime.datetime.fromtimestamp(ts, datetime.timezone.utc) > now + datetime.timedelta(days=30)
                   or datetime.datetime.fromtimestamp(ts, datetime.timezone.utc) < datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)):
            warn_ts = "（⚠ 时间戳异常：早于 2000 或超前——注意现代 MS 可复现构建常见固定旧值，需结合签名/PDB 判断真实性）"
    except Exception:
        warn_ts = ""

    print(f"| ImportHash | {pe.get_imphash() or '无导入'} |")
    try:
        ah = pe.generate_authentihash()
        print(f"| authentihash-SHA256 | {hashlib.sha256(ah).hexdigest()} |")
    except Exception:
        pass
    ep = oh.AddressOfEntryPoint
    print()
    print("## PE 头\n")
    net = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].Size > 0
    print(f"- 架构：{machine}，subsystem={oh.Subsystem}（{subsys}）{ '，.NET 程序集' if net else '' }")
    print(f"- 编译时间戳：{tdt}{warn_ts}")
    print(f"- 入口点：RVA 0x{ep:X}（VA 0x{oh.ImageBase + ep:X}）")
    print(f"- ImageBase：0x{oh.ImageBase:X}")

    print("\n## 节区与熵\n")
    print("| 节区 | VirtualAddress | RawSize | 熵 | 特征 |\n| --- | --- | --- | --- | --- |")
    high_ent = []
    end_of_raw = 0
    for s in pe.sections:
        name = s.Name.decode(errors="replace").rstrip("\x00") or "(未命名)"
        ent = s.get_entropy()
        flag = "⚠ 高熵（可能加密/打包内容）" if ent > 7.0 else ""
        if ent > 7.0: high_ent.append(name)
        print(f"| {esc(name)} | 0x{s.VirtualAddress:X} | {s.SizeOfRawData:,} | {ent:.2f} | {flag} |")
        end_of_raw = max(end_of_raw, s.PointerToRawData + s.SizeOfRawData)
    overlay = len(data) - end_of_raw if end_of_raw else 0

    print("\n## 目录与安全\n")
    sig = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    print(f"- 数字签名目录：{'有（大小 ' + format(sig.Size, ',') + ' B，未验证有效性）' if sig.VirtualAddress and sig.Size else '无'}")
    tls_n = 0
    if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
        try: tls_n = len(pe.DIRECTORY_ENTRY_TLS.struct.Callbacks or [])
        except Exception: tls_n = 0
    print(f"- TLS 回调：{tls_n} 个" if tls_n else "- TLS 回调：无")
    print(f"- .NET：{'是（走 dnspy-dotnet-analyze 分支）' if net else '否'}")
    pdb = None
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for d in pe.DIRECTORY_ENTRY_DEBUG:
            try:
                p = getattr(d.entry, "PdbFileName", None) or getattr(d.entry, "pdbFileName", None)
                if p: pdb = p.rstrip(b"\x00").decode(errors="replace"); break
            except Exception: pass
    print(f"- PDB 路径：{pdb}" if pdb else "- PDB 路径：无（strip 过或未含 debug 目录）")
    print(f"- Overlay：{fmt_size(overlay) if overlay > 0 else '无'}" + (" ⚠ 附加数据" if overlay > 0 else ""))

    print("\n## 导入表\n")
    net_hits = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        print("| 模块 | 函数数 | 关键函数 |\n| --- | --- | --- |")
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="replace")
            names = []
            for imp in entry.imports:
                n = imp.name.decode(errors="replace") if imp.name else f"#{imp.ordinal}"
                names.append(n)
                if NET_FUNCS.search(n): net_hits.append(f"{dll}!{n}")
            key = names if len(names) <= 25 else names[:25] + [f"…共 {len(names)}"]
            print(f"| {esc(dll)} | {len(names)} | {esc(', '.join(key))} |")
            if NET_MODULES.search(dll): net_hits.append(dll)
        if net_hits:
            print(f"\n**网络相关导入：有**（{', '.join(sorted(set(net_hits)))}）")
        else:
            print("\n**网络相关导入：无**（无 WinInet / WinHttp / WS2_32 等模块与网络 API）—— 若运行期外联，则网络能力在注入载荷或二阶段，属重要结论。")
    else:
        print("无导入表（⚠ 高度可疑：加壳/手工构造的常见特征）")

    print("\n## 导出表\n")
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        syms = [s.name.decode(errors="replace") if s.name else f"#{s.ordinal}" for s in pe.DIRECTORY_ENTRY_EXPORT.symbols]
        print(f"- 导出函数 {len(syms)} 个：{esc(', '.join(syms[:40]))}{' …' if len(syms) > 40 else ''}")
        print("- 该文件为 DLL，可被侧加载（白加黑场景需记录导出序号与名字）" if subsys != "GUI" or syms else "")
    else:
        print("- 无导出函数（EXE 或无导出 DLL）")

    print("\n## 资源\n")
    if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        from collections import Counter
        cnt = Counter()
        for rt in pe.DIRECTORY_ENTRY_RESOURCE.entries:
            tname = RES_TYPE.get(rt.id, rt.name.string.decode(errors="replace") if rt.name else str(rt.id))
            leaves = 0
            try:
                for rn in rt.directory.entries:
                    leaves += len(rn.directory.entries)
            except Exception: pass
            cnt[tname] = leaves
        total = sum(cnt.values())
        print(f"- 共 {total} 个资源对象：{', '.join(f'{k}×{v}' for k, v in cnt.most_common())}")
        vi = {}
        try:
            for blocks in pe.FileInfo:
                for fi in blocks:
                    if fi.Key == b"StringFileInfo":
                        for st in fi.StringTable:
                            for k, v in st.entries.items():
                                vi[k.decode(errors="replace")] = v.decode(errors="replace")
        except Exception: pass
        if vi:
            print("\n### 版本资源\n")
            print("| 字段 | 值 |\n| --- | --- |")
            for k, v in vi.items(): print(f"| {k} | {esc(v)} |")
            rnd = [k for k, v in vi.items() if re.search(r"[A-Za-z]{8,}", str(v)) and re.search(r"(?=[A-Za-z]{10,}\d|\d{6,})", str(v))]
            if rnd: print(f"\n⚠ 疑似随机化字段：{', '.join(rnd)}（版本资源伪装/免杀指纹，需在报告中标注）")
            moji = [k for k, v in vi.items() if any(ch in str(v) for ch in "漏庐锟斤拷")]
            if moji: print(f"\n⚠ 版本资源含编码错乱字符（©/® 等符号错编码）：{', '.join(moji)} —— 伪造版本资源的强指纹，可直接作 YARA 特征")
    else:
        print("- 无资源节区")

    return 0

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__); sys.exit(2)
    sys.exit(main(sys.argv[1]))
