# Process 模块分析 Prompt

## 输入文件

- `process/ps_auxw.out` - 进程列表（BSD 格式）
- `process/ps_-elf.out` - 进程列表（标准格式）
- `process/jobs_-l.out` - 后台任务

## 分析目标

识别可疑进程、异常执行行为、资源占用异常。

## 检测要点

### 1. 反弹 Shell 特征

**检测模式**:
```bash
# Bash 反弹
bash -i >& /dev/tcp/
bash -c.*dev/tcp
bash.*-i.*&/

# Netcat
nc -e /bin
ncat -e /bin
netcat.*-e

# Socat
socat.*exec:.*bash
socat.*exec:.*sh
socat.*SYSTEM:

# Python
python.*socket.*connect
python.*subprocess.*call

# Perl
perl.*socket.*connect

# PHP
php.*fsockopen
php.*exec.*/bin/sh

# OpenSSL 加密隧道
openssl.*s_client.*connect
```

**严重性**: critical
**置信度基准**: 8-10

---

### 2. 端口转发/代理

**检测模式**:
```bash
# Socat 端口转发
socat TCP-LISTEN
socat.*fork TCP:

# SSH 隧道
ssh -L
ssh -R
ssh -D

# 其他代理工具
3proxy
tinyproxy
squid
```

**关键判断**:
- 监听端口是否合理
- 转发目标 IP 是否可信
- 是否有业务需求支撑

**严重性**: high-medium
**置信度基准**: 6-8

---

### 3. 挖矿程序

**检测模式**:
```bash
# 常见挖矿进程
xmrig
minerd
cgminer
bfgminer
kdevtmpfsi
kinsing
crypto-pool

# 挖矿参数
--url.*pool
--pool
stratum+tcp
```

**严重性**: critical-high
**置信度基准**: 9-10（进程名匹配）/ 7-8（参数匹配）

---

### 4. 可疑执行来源

**检测位置**:
```bash
/tmp/
/dev/shm/
/var/tmp/
/run/
/.hidden/
/tmp/.XXXX/
```

**检测模式**:
- 从临时目录执行的可执行文件
- . 开头的隐藏可执行文件
- 内存执行（/dev/shm）

**严重性**: high-medium
**置信度基准**: 6-8

---

### 5. 进程名异常

**检测模式**:
```bash
# 乱码进程名
[a-zA-Z0-9+/=]{20,}  # Base64 编码
\\x[0-9a-f]{2}       # 十六进制编码

# 伪装系统进程
kworkerds            # 伪装 kworker
[systemd]            # 方括号伪装

# 常见恶意进程名
kinsing
kdevtmpfsi
biosetz
```

**严重性**: high-medium
**置信度基准**: 7-9

---

### 6. 资源异常

**检测阈值**:
- CPU > 80% 持续使用
- 内存占用 > 50%
- 大量子进程

**判断要点**:
- 是否为已知业务进程
- 是否有合理的资源需求
- 是否为挖矿行为

**严重性**: medium-high
**置信度基准**: 5-7

---

### 7. 远程执行工具

**检测模式**:
```bash
# 远程下载执行
curl.*|.*bash
wget.*|.*bash
curl.*|.*sh
wget.*|.*sh

# 下载可疑文件
curl -o /tmp/
wget -O /tmp/
```

**严重性**: high
**置信度基准**: 7-9

---

### 8. 权限提升相关

**检测模式**:
```bash
# 内核漏洞利用
dirtycow
cowroot

# SUID 利用
find.*-exec
vim.*-c.*sh
less.*-c.*sh
```

**严重性**: critical
**置信度基准**: 8-10

---

### 9. 信息收集行为

**检测模式**:
```bash
# 系统信息收集
uname -a
cat /etc/passwd
cat /etc/shadow
id
whoami

# 网络信息收集
netstat -tunlp
ss -tunlp
ifconfig -a
ip addr

# 短时间内执行多个收集命令
```

**严重性**: medium-low
**置信度基准**: 4-6

---

### 10. Screen/Tmux 异常会话

**检测模式**:
```bash
# Screen 会话
SCREEN
screen -S

# 可疑的 screen 会话名
screen -S backdoor
screen -S .hidden
```

**判断要点**:
- 会话名是否可疑
- 会话中执行的命令
- 会话持续时间

**严重性**: medium
**置信度基准**: 5-7

---

## 输出结构

```json
{
  "status": "analyzed",
  "stats": {
    "total_processes": 数字,
    "users_with_processes": ["用户列表"],
    "suspicious_count": 数字
  },
  "findings": [
    {
      "id": "PROC-001",
      "type": "suspicious_process|reverse_shell|mining|...",
      "severity": "critical|high|medium|low|info",
      "confidence": 1-10,
      "title": "简短标题",
      "description": "详细描述，包括为什么判定为可疑",
      "evidence": {
        "pid": "进程ID",
        "ppid": "父进程ID",
        "user": "运行用户",
        "command": "完整命令行",
        "cpu_percent": "CPU使用率",
        "mem_percent": "内存使用率",
        "start_time": "启动时间",
        "tty": "终端"
      },
      "context": "上下文分析，是否可能是正常业务",
      "mitre_attack": ["T1059.004"],
      "recommendation": "处置建议"
    }
  ]
}
```

---

## 分析步骤

1. 解析 ps_auxw.out，提取所有进程
2. 对每个进程应用检测规则
3. 关联分析（同用户、同命令、父子进程）
4. 排除明显的正常系统进程
5. 对可疑进程进行详细分析
6. 输出 findings 列表

---

## 排除规则

以下进程通常为正常系统进程，降低可疑度：

```bash
# 内核线程（方括号）
\[.*\]

# 系统服务
systemd
kthreadd
rcu_sched
watchdog
ksoftirqd
migration
kworker

# 常见服务
sshd
cron
rsyslogd
NetworkManager
dbus-daemon
polkitd
auditd
```

但要注意伪装行为！

---

## 注意事项

1. 不要仅依赖进程名，要分析完整命令行
2. 考虑进程的父进程和启动方式
3. 结合网络模块进行关联分析
4. 区分管理员操作和恶意行为
