# Network 模块分析 Prompt

## 输入文件

- `network/netstat_-avpeW.out` - 网络连接详情
- `network/netstat_-rn.out` - 路由表
- `network/netstat_-s.out` - 网络统计
- `network/ifconfig_-a.out` - 网络接口
- `network/ip_addr.out` - IP 地址
- `network/ip_link.out` - 网络链路
- `network/ip_route.out` - 路由
- `network/ip_rule.out` - 路由规则
- `network/arp_-a.out` - ARP 缓存
- `network/route_-nv.out` - 路由表
- `network/hosts` - 本地 DNS 解析

## 分析目标

识别异常网络连接、可疑监听端口、端口转发行为、DNS 劫持。

## 检测要点

### 1. 可疑出站连接

**高风险特征**:

| 特征 | 说明 | 严重性 |
|------|------|--------|
| 连接到已知恶意 IP | 威胁情报匹配 | critical |
| 连接到 Tor 节点 | 匿名网络 | high |
| 连接到矿池 | 加密货币挖矿 | high |
| 连接到高危端口 | 4444, 5555, 6666 等 | high |
| 大量外联 | DDoS 或数据渗出 | medium |

**连接状态分析**:

| 状态 | 含义 | 关注度 |
|------|------|--------|
| ESTABLISHED | 活跃连接 | 高 |
| SYN_SENT | 等待连接（可能被阻断） | 高 |
| TIME_WAIT | 等待关闭 | 低 |
| LISTEN | 监听中 | 中 |

**可疑端口列表**:

```
# 常见后门端口
4444    # Metasploit
5555    # Backdoor
6666-6667 # IRC C2
31337   # Elite
12345   # NetBus
27374   # SubSeven
4444-4445 #常见反弹
```

**严重性**: critical-high
**置信度基准**: 7-10

---

### 2. 端口转发/代理检测

**从 netstat 识别**:

```
# 特征：本地监听 + 远程连接
Local: 0.0.0.0:8080 LISTEN
Foreign: 108.165.147.57:8080 ESTABLISHED
```

**检测模式**:

| 模式 | netstat 特征 |
|------|-------------|
| 本地端口转发 | 0.0.0.0:PORT LISTEN + 远程连接 |
| 远程端口转发 | 监听 + 多个连接转发 |
| SOCKS 代理 | 0.0.0.0:1080 LISTEN |

**关联进程**:
- 检查 PID/Program name 列
- 关联 socat、nc、ssh 等进程

**严重性**: high-medium
**置信度基准**: 7-9（有进程关联）/ 5-6（仅连接）

---

### 3. 反弹 Shell 连接

**检测模式**:

```
# 特征：出站连接 + shell 进程
进程: bash -i 或 sh -i
连接: ESTABLISHED 到外部 IP

# 或加密隧道
进程: openssl s_client
连接: ESTABLISHED
```

**关键判断**:
- 连接方向（出站 vs 入站）
- 目标 IP 类型（内网 vs 外网）
- 进程命令行特征

**严重性**: critical
**置信度基准**: 9-10

---

### 4. 可疑监听端口

**分析要点**:

| 监听地址 | 风险等级 |
|----------|----------|
| 127.0.0.1:PORT | 低（本地） |
| 0.0.0.0:PORT | 中（所有接口） |
| 内网IP:PORT | 中 |
| 公网IP:PORT | 高 |

**可疑监听**:

```
# 高危监听
0.0.0.0:22    # SSH 暴露
0.0.0.0:3389  # RDP 暴露
0.0.0.0:5900  # VNC 暴露
0.0.0.0:3306  # MySQL 暴露
0.0.0.0:27017 # MongoDB 暴露

# 异常监听
0.0.0.0:4444  # 后门
0.0.0.0:任意非标准端口
```

**严重性**: medium-high
**置信度基准**: 6-8

---

### 5. DNS 劫持检测

**hosts 文件分析**:

```bash
# 可疑映射
127.0.0.1 google.com      # 阻断
10.0.0.1 github.com       # 钓鱼
192.168.1.1 *.com         # 通配符劫持
```

**检测要点**:
- 常见网站被重定向
- 银行/支付网站被劫持
- 大量域名映射

**严重性**: high
**置信度基准**: 8-10

---

### 6. ARP 欺持检测

**arp_-a.out 分析**:

```
# 可疑 ARP 条目
? (10.0.0.1) at 00:00:00:00:00:00  # 全0 MAC
? (10.0.0.1) at ff:ff:ff:ff:ff:ff  # 广播 MAC
同一 IP 多个 MAC                   # ARP 冲突
网关 MAC 异常变化                   # 网关欺骗
```

**严重性**: high
**置信度基准**: 7-9

---

### 7. 路由异常

**检测要点**:

```
# 可疑路由
默认路由指向非网关
到特定 IP 的异常路由
路由表被清空
```

**严重性**: medium
**置信度基准**: 5-7

---

### 8. 网络接口异常

**检测要点**:

```
# 可疑接口
混杂模式 (PROMISC)
新增的虚拟接口
接口名称异常
```

**混杂模式检测**:
```
# ifconfig 输出
eth0: flags=4419<UP,BROADCAST,RUNNING,PROMISC,MULTICAST>
```

**严重性**: high
**置信度基准**: 7-9

---

### 9. 连接异常统计

**从 netstat_-s.out 分析**:

```
# 可疑统计
大量重传
大量连接失败
大量 reset
异常的包计数
```

**严重性**: medium
**置信度基准**: 4-6

---

### 10. 隧道/VPN 检测

**检测特征**:

```
# tun/tap 接口
tun0, tap0

# VPN 进程
openvpn
vpnc
pptp
```

**严重性**: medium
**置信度基准**: 5-7

---

## 输出结构

```json
{
  "status": "analyzed",
  "stats": {
    "total_connections": 数字,
    "established_count": 数字,
    "listen_count": 数字,
    "external_connections": 数字,
    "suspicious_count": 数字
  },
  "network_info": {
    "hostname": "主机名",
    "interfaces": [
      {
        "name": "eth0",
        "ip": "10.6.35.28",
        "mac": "00:50:56:88:08:dc"
      }
    ]
  },
  "findings": [
    {
      "id": "NET-001",
      "type": "suspicious_connection|port_forwarding|reverse_shell|...",
      "severity": "critical|high|medium|low|info",
      "confidence": 1-10,
      "title": "简短标题",
      "description": "详细描述",
      "evidence": {
        "protocol": "tcp|udp",
        "local_address": "本地地址:端口",
        "foreign_address": "远程地址:端口",
        "state": "连接状态",
        "pid": "进程ID",
        "program": "程序名",
        "user": "用户"
      },
      "geolocation": {
        "country": "国家（如果可判断）",
        "is_internal": true|false
      },
      "mitre_attack": ["T1071"],
      "recommendation": "处置建议"
    }
  ]
}
```

---

## IP 地址分类

### 内网 IP 范围

```
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
127.0.0.0/8 (本地)
169.254.0.0/16 (链路本地)
```

### 判断逻辑

1. **内网 IP** → 降低严重性
2. **公网 IP** → 需进一步分析
3. **已知恶意 IP** → 高严重性

---

## 关联分析

1. **进程-网络关联**:
   - 连接对应的进程
   - 进程命令行与连接的匹配

2. **时间关联**:
   - 连接持续时间
   - 连接频率

3. **行为关联**:
   - 多个连接到同一目标
   - 端口扫描行为

---

## 注意事项

1. 区分正常的业务连接和可疑连接
2. 考虑服务器角色（Web服务器、数据库等）
3. 内网连接通常风险较低
4. 需结合进程模块进行判断
