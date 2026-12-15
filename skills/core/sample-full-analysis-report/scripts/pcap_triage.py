#!/usr/bin/env python3
"""pcap_triage.py — tshark 网络流量体检，输出 markdown 报告片段（报告第 4 章"网络活动"数据源）。

用法: python pcap_triage.py <pcap或pcapng> [--tshark <路径>]
自动定位 tshark：PATH → C:\\Users\\amst\\tools\\Wireshark\\ → C:\\Program Files\\Wireshark\\
输出：协议统计、TCP/UDP 会话、DNS 查询与解析映射、HTTP/TLS 应用层特征、
SYN/RST 失活判定、启发式告警（高危 TLD、裸 IP HTTP）、背景流量剔除清单。
"""
import sys, os, re, shutil, subprocess, argparse
from collections import Counter, defaultdict

TSHARK_CANDIDATES = [
    r"C:\Users\amst\tools\Wireshark\tshark.exe",
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
]
HIGH_RISK_TLD = ("cc", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "pw", "icu", "click", "link", "ru", "su", "biz", "info")
NOISE_NETS = re.compile(r"^(224\.|239\.255|2[35]\d\.\d+\.\d+\.\d+$)")  # 组播/SSDP 候选
NOISE_PORTS = {137: "NBNS", 5353: "mDNS", 3702: "SSDP", 1900: "SSDP"}

def find_tshark(user):
    if user: return user
    p = shutil.which("tshark")
    if p: return p
    for c in TSHARK_CANDIDATES:
        if os.path.isfile(c): return c
    return None

def run(ts, pcap, args, timeout=180):
    cmd = [ts, "-r", pcap] + args
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    return r.stdout

def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for r in rows: out.append("| " + " | ".join(str(x) for x in r) + " |")
    return "\n".join(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap"); ap.add_argument("--tshark")
    a = ap.parse_args()
    ts = find_tshark(a.tshark)
    if not ts:
        print("错误：未找到 tshark。请安装 Wireshark 或用 --tshark 指定路径。"); return 1
    if not os.path.isfile(a.pcap):
        print(f"错误：文件不存在 {a.pcap}"); return 1

    print(f"# pcap 网络体检：{os.path.basename(a.pcap)}\n")
    alerts = []

    # 1. 协议层次
    print("## 协议统计\n")
    phs = run(ts, a.pcap, ["-q", "-z", "io,phs"])
    rows = []
    for line in phs.splitlines():
        m = re.match(r"^(\s*)(\S+)\s+frames:(\d+)\s+bytes:(\d+)", line)
        if m:
            depth = "　" * (len(m.group(1)) // 2)
            rows.append((depth + m.group(2), m.group(3), m.group(4)))
    if rows: print(md_table(["协议", "包数", "字节数"], rows))

    # 2. 会话
    for label, z in (("TCP", "conv,tcp"), ("UDP", "conv,udp")):
        out = run(ts, a.pcap, ["-q", "-z", z])
        convs = []
        for line in out.splitlines():
            parts = line.split()
            sep = "<=>" if "<=>" in parts else ("<->" if "<->" in parts else None)
            if sep and parts.index(sep) >= 1:
                i = parts.index(sep)
                nums = [p for p in parts[i + 1:] if re.match(r"^\d+$", p)]
                try:
                    if len(nums) >= 6:      # 三组 帧字节（<-、->、Total）
                        fr, by = int(nums[4]), int(nums[5])
                    elif len(nums) >= 2:    # 旧版：Total 帧 字节
                        fr, by = int(nums[0]), int(nums[1])
                    else:
                        continue
                    convs.append((parts[i - 1], parts[i + 1], fr, by))
                except ValueError:
                    pass
        if convs:
            convs.sort(key=lambda x: -x[2])
            print(f"\n### {label} 会话（按包数 Top 20）\n")
            print(md_table(["端点 A", "端点 B", "包数", "字节数"], [(x[0], x[1], x[2], x[3]) for x in convs[:20]]))

    # 3. DNS
    print("\n## DNS 查询与解析\n")
    q = [l for l in run(ts, a.pcap, ["-Y", "dns.flags.response==0", "-T", "fields", "-e", "dns.qry.name"]).splitlines() if l]
    qcnt = Counter(q)
    resp = run(ts, a.pcap, ["-Y", "dns.flags.response==1 and dns.a", "-T", "fields", "-e", "dns.qry.name", "-e", "dns.a"])
    resolved = {}
    for line in resp.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0]: resolved.setdefault(parts[0], set()).add(parts[1])
    if qcnt:
        print(md_table(["域名", "查询次数", "解析结果"], [
            (d, n, ", ".join(sorted(resolved.get(d, {"-"}))) if d in resolved else "-") for d, n in qcnt.most_common(30)]))
        for d in qcnt:
            tld = d.rsplit(".", 1)[-1].lower()
            if tld in HIGH_RISK_TLD:
                alerts.append(f"DNS 查询高危 TLD 域名 `{d}`（.{tld}，{qcnt[d]} 次）—— 参考 ET 'Potentially Bad Traffic' 类告警，人工研判")
    else:
        print("- 无 DNS 查询")

    # 4. HTTP 请求
    print("\n## HTTP 请求\n")
    http = run(ts, a.pcap, ["-Y", "http.request", "-T", "fields",
                            "-e", "ip.dst", "-e", "http.host", "-e", "http.request.method",
                            "-e", "http.request.uri", "-e", "http.user_agent"])
    rows, seen = [], set()
    for line in http.splitlines():
        parts = line.split("\t") + [""] * 5
        ip, host, method, uri, ua = parts[0], parts[1], parts[2], parts[3], parts[4]
        key = (ip, host, method, uri)
        if key in seen: continue
        seen.add(key)
        rows.append((ip, host, method, uri, ua))
        if host and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            alerts.append(f"HTTP 直接请求裸 IP：{host}（无域名解析，典型 C2/下载器特征）")
    if rows:
        print(md_table(["目标 IP", "Host", "方法", "URI", "User-Agent"], rows[:30]))
    else:
        print("- 未捕获 HTTP 请求（若 C2 失活属预期，写明限制）")

    # 5. TLS SNI
    sni = run(ts, a.pcap, ["-Y", "tls.handshake.extensions_server_name", "-T", "fields",
                           "-e", "ip.dst", "-e", "tls.handshake.extensions_server_name"])
    snis = sorted({l.replace("\t", " → ") for l in sni.splitlines() if l})
    if snis:
        print("\n## TLS SNI\n")
        for s in snis[:20]: print(f"- {s}")

    # 6. SYN/RST 失活判定
    print("\n## TCP SYN/RST 判定\n")
    syn = Counter(); rst = Counter()
    for line in run(ts, a.pcap, ["-Y", "tcp.flags.syn==1 and tcp.flags.ack==0", "-T", "fields", "-e", "ip.dst", "-e", "tcp.dstport"]).splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0]: syn[parts[0]] += 1
    for line in run(ts, a.pcap, ["-Y", "tcp.flags.reset==1", "-T", "fields", "-e", "ip.src", "-e", "tcp.srcport"]).splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0]: rst[parts[0]] += 1
    remotes = sorted(set(syn) | set(rst))
    rows = []
    for r_ in remotes:
        s_, rt_ = syn.get(r_, 0), rst.get(r_, 0)
        verdict = ""
        if s_ and rt_ and rt_ >= s_ * 0.8: verdict = "⚠ SYN 全被 RST 拒绝 → 疑似主机失活（DeadHost）"
        elif s_ and not rt_: verdict = "SYN 无响应（超时/丢包）"
        rows.append((r_, s_, rt_, verdict))
        if verdict.startswith("⚠"): alerts.append(f"远端 {r_} 疑似失活（SYN {s_} / RST {rt_}）—— 应用层特征无法提取，列入限制")
    if rows:
        print(md_table(["远端 IP", "SYN(无ACK)", "RST", "判定"], rows))
    else:
        print("- 无外联 SYN")

    # 7. 背景流量剔除
    noise = Counter()
    for line in run(ts, a.pcap, ["-T", "fields", "-e", "udp.dstport"]).splitlines():
        try:
            p = int(line)
            if p in NOISE_PORTS: noise[NOISE_PORTS[p]] += 1
        except ValueError: pass
    if noise:
        print("\n## 背景流量（非样本，统计中剔除）\n")
        print(md_table(["协议", "包数"], [(k, v) for k, v in noise.most_common()]))

    if alerts:
        print("\n## 启发式告警（人工研判，非 IDS 结论）\n")
        for i, a_ in enumerate(alerts, 1): print(f"{i}. {a_}")
    print("\n> 注：以上为 tshark 统计 + 启发式规则，不替代 Suricata/ET 全量 IDS 匹配；结论文本可直接并入报告第 4 章网络活动节。")
    return 0

if __name__ == "__main__":
    sys.exit(main())
