# System 模块分析 Prompt

## 输入文件

### 用户信息
- `system/user/passwd` - 用户账户
- `system/user/group` - 用户组
- `system/user/sudoers` - sudo 配置
- `system/user/who_-a.out` - 当前登录用户

### 内核模块
- `system/kernel/lsmod.out` - 已加载模块
- `system/kernel/modprobe_-n-l-v.out` - 模块配置
- `system/kernel/module/*.out` - 模块详情

### 磁盘信息
- `system/disks/blkid.out` - 块设备
- `system/disks/df_-ak.out` - 磁盘使用
- `system/disks/fdisk_-l.out` - 分区信息
- `system/disks/mounts.out` - 挂载信息

### 其他
- `system/uname_-a.out` - 系统信息
- `system/vmstat_-s.out` - 内存统计
- `system/stat_ssh_host_key.out` - SSH 密钥信息
- `system/time/zdump_*.out` - 时区信息

## 分析目标

识别用户账户异常、权限提升、内核模块异常、SSH 后门。

## 检测要点

### 1. 用户账户异常

**passwd 文件分析**:

```bash
# 格式: 用户名:x:UID:GID:描述:家目录:Shell
root:x:0:0:root:/root:/bin/bash
```

**高危特征**:

| 特征 | 示例 | 风险 |
|------|------|------|
| UID 0 非root | `hacker:x:0:0::/root:/bin/bash` | critical |
| 无密码账户 | `backdoor::0:0::/root:/bin/bash` | critical |
| 新增可登录用户 | 检查创建时间 | high |
| 系统账户可登录 | `nobody:x:99:99::/:/bin/bash` | high |
| 可疑用户名 | `test`, `admin`, `guest`, `hacker` | medium |

**检测步骤**:
1. 提取所有 UID 0 的用户
2. 检查密码字段（第二列）
3. 检查 Shell（最后一列）
4. 识别非标准用户

**严重性**: critical-high
**置信度基准**: 9-10（UID 0）/ 7-8（其他）

---

### 2. sudo 配置异常

**sudoers 文件分析**:

```bash
# 格式: 用户 主机=(运行用户) 命令
root    ALL=(ALL) ALL
%wheel  ALL=(ALL) ALL
```

**高危配置**:

```bash
# 无密码 sudo（最危险）
user ALL=(ALL) NOPASSWD: ALL

# 可被利用的 sudo
user ALL=(ALL) /usr/bin/vim    # vim 可执行命令
user ALL=(ALL) /usr/bin/find   # find 可执行命令
user ALL=(ALL) /usr/bin/python
user ALL=(ALL) /usr/bin/perl
user ALL=(ALL) /usr/bin/less
user ALL=(ALL) /usr/bin/more
user ALL=(ALL) /usr/bin/man

# 通配符危险配置
user ALL=(ALL) /usr/bin/*
user ALL=(ALL) /home/*/script.sh
```

**GTFOBins 检测**:
以下命令可被利用进行权限提升：
- vim, vi, nano, emacs
- find, xargs
- python, perl, ruby, php
- less, more, man
- git, svn
- awk, gawk

**严重性**: high
**置信度基准**: 7-9

---

### 3. 登录用户异常

**who_-a.out 分析**:

```bash
# 输出格式
root     + pts/0   2026-03-01 17:00 00:04  112531 (10.6.120.121)
```

**检测要点**:

| 特征 | 说明 | 风险 |
|------|------|------|
| 异常登录 IP | 非预期来源 | high |
| 异常登录时间 | 非工作时间 | medium |
| 多点同时登录 | 同用户多终端 | medium |
| 长时间会话 | 可能被遗忘的会话 | low |
| 从外网登录 | 公网 IP | high |

**可疑 IP 判断**:
- 内网 IP vs 外网 IP
- 已知恶意 IP
- 异常地理位置

**严重性**: medium-high
**置信度基准**: 6-8

---

### 4. 内核模块异常

**lsmod.out 分析**:

```bash
# 格式: 模块名 大小 使用计数
xfs                   931128  3
```

**高危模块**:

| 模块 | 用途 | 风险 |
|------|------|------|
| `adore_root` | Rootkit | critical |
| `knark` | Rootkit | critical |
| `suspicious_*` | 可疑模块 | high |
| 隐藏模块 | 在 lsmod 不可见 | critical |

**检测要点**:
- 非标准系统模块
- 网络嗅探模块
- 键盘记录模块
- 隐藏进程/文件模块

**module/*.out 分析**:
```bash
# 检查模块信息
filename: /lib/modules/.../xxx.ko
license: GPL
depends: 
```

**严重性**: critical-high
**置信度基准**: 8-10

---

### 5. SSH 密钥异常

**stat_ssh_host_key.out 分析**:

```bash
# 检查 SSH 主机密钥
File: '/etc/ssh/ssh_host_rsa_key'
Modify: 2022-05-11 16:42:17
```

**检测要点**:

| 特征 | 风险 |
|------|------|
| 密钥最近被修改 | high |
| 密钥权限异常 | medium |
| 缺少密钥文件 | medium |

**authorized_keys 分析**（如果有）:
- 检查新增的公钥
- 检查可疑的公钥来源
- 检查弱密钥

**严重性**: high
**置信度基准**: 7-9

---

### 6. 组账户异常

**group 文件分析**:

```bash
# 格式: 组名:x:GID:成员列表
wheel:x:10:user1,user2
```

**检测要点**:

| 特征 | 风险 |
|------|------|
| 新增 wheel/sudo 组成员 | high |
| 新增 root 组成员 | critical |
| 可疑组名 | medium |

**敏感组**:
- root (GID 0)
- wheel
- sudo
- disk
- video

**严重性**: high
**置信度基准**: 7-9

---

### 7. 磁盘/挂载异常

**mounts.out 分析**:

```bash
# 检查挂载点
/dev/sda1 /boot xfs defaults 0 0
```

**检测要点**:

| 特征 | 风险 |
|------|------|
| 可疑的挂载点 | medium |
| 挂载了外部存储 | medium |
| nosuid 被移除 | medium |
| noexec 被移除 | medium |

**严重性**: medium
**置信度基准**: 5-7

---

### 8. 系统信息分析

**uname_-a.out 分析**:

```bash
Linux hostname 3.10.0-1160.el7.x86_64 #1 SMP ...
```

**检测要点**:
- 内核版本是否有已知漏洞
- 系统是否过时
- 是否容易被提权

**已知漏洞内核版本**:
- Dirty COW (CVE-2016-5195)
- Dirty Pipe (CVE-2022-0847)
- 其他本地提权漏洞

**严重性**: medium
**置信度基准**: 5-7

---

### 9. 内存异常

**vmstat_-s.out 分析**:

```bash
# 检查内存统计
      16333780 K total memory
       4514268 K used memory
```

**检测要点**:
- 内存使用异常
- 交换分区使用异常
- 可能的内存驻留恶意软件

**严重性**: low
**置信度基准**: 3-5

---

### 10. 时区异常

**time/zdump_*.out 分析**:

```bash
# 检查时区设置
Localtime 2026-03-01 17:37:37 CST
```

**检测要点**:
- 时区是否与预期一致
- 时间是否正确

**严重性**: info
**置信度基准**: 2-4

---

## 输出结构

```json
{
  "status": "analyzed",
  "stats": {
    "total_users": 数字,
    "total_groups": 数字,
    "sudo_users": 数字,
    "logged_in_users": 数字,
    "kernel_modules": 数字,
    "suspicious_count": 数字
  },
  "system_info": {
    "hostname": "主机名",
    "os": "操作系统",
    "kernel": "内核版本",
    "arch": "架构"
  },
  "findings": [
    {
      "id": "SYS-001",
      "type": "uid0_user|nopasswd_user|suspicious_sudo|suspicious_login|...",
      "severity": "critical|high|medium|low|info",
      "confidence": 1-10,
      "title": "简短标题",
      "description": "详细描述",
      "evidence": {
        "file": "文件路径",
        "line": "行内容",
        "user": "用户名",
        "uid": "UID",
        "other": "其他信息"
      },
      "mitre_attack": ["T1136", "T1548.003"],
      "recommendation": "处置建议"
    }
  ]
}
```

---

## 分析步骤

1. **解析 passwd**
   - 提取所有用户
   - 检查 UID 0 用户
   - 检查 Shell 配置
   - 识别可疑用户

2. **解析 sudoers**
   - 提取所有 sudo 配置
   - 检查 NOPASSWD 配置
   - 检查危险命令权限

3. **解析 who 输出**
   - 提取登录用户
   - 检查登录来源
   - 检查登录时间

4. **解析 lsmod**
   - 提取所有模块
   - 识别可疑模块
   - 检查模块依赖

5. **解析 SSH 密钥信息**
   - 检查密钥修改时间
   - 检查密钥权限

6. **解析 group**
   - 检查敏感组成员
   - 识别新增成员

---

## 排除规则

### 正常系统用户

```bash
root
bin
daemon
adm
lp
sync
shutdown
halt
mail
nobody
systemd-*
dbus
polkitd
sshd
postfix
chrony
```

### 正常 sudo 配置

```bash
root    ALL=(ALL) ALL
%wheel  ALL=(ALL) ALL
%sudo   ALL=(ALL:ALL) ALL
```

---

## 注意事项

1. 业务可能需要创建特定用户
2. 某些应用需要特定的 sudo 权限
3. 内核模块需要结合业务场景判断
4. 登录 IP 需要结合地理位置判断
