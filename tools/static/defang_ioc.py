#!/usr/bin/env python3
"""defang_ioc.py — IOC 去敏（defang），stdout 输出，不修改原文件。

用法: python defang_ioc.py <file>        # 处理文件全文
      some_command | python defang_ioc.py  # 处理 stdin

规则：http(s)→hxxp(s)；域名最后一个点前加 [.]；IP 每个点 [.]；邮箱 @ → [@]。
"""
import sys, re

URL = re.compile(r"\b(h(?:tt)?ps?)://", re.I)
IP = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.])")
DOMAIN = re.compile(r"(?<![\w.@-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+)([a-zA-Z]{2,24})(?![\w.-])")
EMAIL = re.compile(r"([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})")

def defang_line(line):
    line = URL.sub(lambda m: f"hxxp{'s' if m.group(1).lower().endswith('s') else ''}://", line)
    line = EMAIL.sub(lambda m: f"{m.group(1)}[@]{m.group(2)}", line)
    line = IP.sub(lambda m: f"{m.group(1)}[.]{m.group(2)}[.]{m.group(3)}[.]{m.group(4)}", line)
    # 域名：排除已是 hxxp 内部、已是 IP、已 defang 的
    def dom(m):
        head, tld = m.group(1), m.group(2)
        if head.endswith("[.]"): return m.group(0)
        return head[:-1] + "[.]" + tld
    line = DOMAIN.sub(dom, line)
    return line

def main():
    if len(sys.argv) > 1:
        text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
    else:
        text = sys.stdin.read()
    print("\n".join(defang_line(l) for l in text.splitlines()))
    return 0

if __name__ == "__main__":
    sys.exit(main())
