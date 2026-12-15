# ATTK Linux 数据结构知识库

本文档记录 ATTK (Anti-Threat Toolkit) Linux 版本收集的完整数据结构。

---

## 目录结构概览

```
解压后根目录/
├── SUMMARY                    # 系统概要
├── command_not_found.out      # 未找到的命令记录
├── autorun/                   # 启动项模块
├── process/                   # 进程模块
├── network/                   # 网络模块
├── system/                    # 系统模块
├── filescan/                  # 文件扫描模块
└── enum/                      # 枚举模块
```

---

## 1. SUMMARY（系统概要）

**文件位置**: `./SUMMARY`

**原始命令**: 多个命令组合输出

**内容格式**: 文本格式，包含多个区块

**关键字段**:

| 字段 | 说明 | 示例 |
|------|------|------|
| Date | 收集时间 | 2026.03.01.03.17.37 |
| Hostname | 主机名 | localhost.localdomain |
| Host Id | 主机ID | 007f0100 |
| System platform | 系统架构 | x86_64 |
| Kernel Version | 内核版本 | 3.10.0-1160.el7.x86_64 |
| Memory | 内存大小 | 16 GB |
| Release | 系统版本 | CentOS Linux release 7.9.2009 |
| Network IP | 网络地址 | 10.6.35.28 |
| Network MAC | MAC地址 | 00:50:56:88:08:dc |

**区块结构**:
1. 头部信息（主机、内核、内存）
2. Release（系统版本详情）
3. Statistics（vmstat 输出）
4. Swap（交换分区信息）
5. Disk（磁盘使用情况）
6. Network（网络接口信息）

---

## 2. autorun（启动项模块）

### 2.1 定时任务

| 文件 | 原始命令/来源 | 说明 |
|------|---------------|------|
| `etc/crontab` | /etc/crontab | 系统定时任务配置 |
| `etc/cron.d/*` | /etc/cron.d/ | 系统级定时任务目录 |
| `etc/cron.daily/*` | /etc/cron.daily/ | 每日执行的任务 |
| `etc/cron.hourly/*` | /etc/cron.hourly/ | 每小时执行的任务 |
| `etc/cron.monthly/*` | /etc/cron.monthly/ | 每月执行的任务 |
| `etc/cron.weekly/*` | /etc/cron.weekly/ | 每周执行的任务 |
| `etc/cron.deny` | /etc/cron.deny | 禁止使用 cron 的用户 |
| `var/log/cron` | /var/log/cron | cron 执行日志 |

**crontab 格式**:
```
# 分钟 小时 日 月 星期 用户 命令
* * * * * user command
```

**检测要点**:
- 包含 curl/wget/bash 的命令
- 执行远程脚本
- 指向 /tmp、/dev/shm 的脚本
- cron.deny 被清空

### 2.2 启动脚本

| 文件 | 原始命令/来源 | 说明 |
|------|---------------|------|
| `etc/rc.local` | /etc/rc.local | 本地启动脚本 |
| `etc/rc.d/rc.local` | /etc/rc.d/rc.local | rc.local 副本 |
| `etc/inittab` | /etc/inittab | init 配置文件 |

**检测要点**:
- rc.local 中的可疑命令
- inittab 中的异常配置

### 2.3 服务脚本

| 文件 | 原始命令/来源 | 说明 |
|------|---------------|------|
| `etc/init.d/*` | /etc/init.d/ | SysV init 脚本 |
| `etc/rc.d/init.d/*` | /etc/rc.d/init.d/ | init 脚本目录 |
| `etc/rc0-6.d/*` | /etc/rc[0-6].d/ | 各运行级别脚本 |
| `etc/rc.d/rc0-6.d/*` | /etc/rc.d/rc[0-6].d/ | 运行级别脚本链接 |

**命名规则**:
- `K##name` - Kill 脚本（停止服务）
- `S##name` - Start 脚本（启动服务）
- ## 为优先级数字

**检测要点**:
- 非标准的服务脚本
- 可疑的服务名称
- 脚本中的异常命令

---

## 3. process（进程模块）

| 文件 | 原始命令 | 说明 |
|------|----------|------|
| `ps_auxw.out` | ps auxw | 所有进程详情（BSD格式） |
| `ps_-elf.out` | ps -elf | 所有进程详情（标准格式） |
| `jobs_-l.out` | jobs -l | 当前 shell 后台任务 |

### 3.1 ps_auxw.out 字段

```
USER  PID  %CPU  %MEM  VSZ  RSS  TTY  STAT  START  TIME  COMMAND
```

| 字段 | 说明 |
|------|------|
| USER | 进程所有者 |
| PID | 进程ID |
| %CPU | CPU使用率 |
| %MEM | 内存使用率 |
| VSZ | 虚拟内存大小(KB) |
| RSS | 物理内存大小(KB) |
| TTY | 终端 |
| STAT | 进程状态 |
| START | 启动时间 |
| TIME | CPU时间 |
| COMMAND | 命令行 |

**STAT 状态码**:
- `S` - 睡眠
- `R` - 运行
- `Z` - 僵尸
- `T` - 停止
- `I` - 空闲
- `s` - 会话领导者
- `+` - 前台进程组
- `<` - 高优先级
- `N` - 低优先级
- `L` - 锁定内存

**检测要点**:
- 从 /tmp、/dev/shm 执行的进程
- 名称为乱码或 `.` 开头的进程
- CPU/内存异常高的进程
- 可疑的命令行参数（如 bash -i、nc -e）
- socat、nc、ncat 等网络工具

---

## 4. network（网络模块）

| 文件 | 原始命令 | 说明 |
|------|----------|------|
| `netstat_-avpeW.out` | netstat -avpeW | 所有网络连接详情 |
| `netstat_-rn.out` | netstat -rn | 路由表 |
| `netstat_-s.out` | netstat -s | 网络统计 |
| `ifconfig_-a.out` | ifconfig -a | 所有网络接口 |
| `ip_addr.out` | ip addr | IP地址信息 |
| `ip_link.out` | ip link | 网络链路信息 |
| `ip_route.out` | ip route | 路由信息 |
| `ip_rule.out` | ip rule | 路由规则 |
| `arp_-a.out` | arp -a | ARP缓存 |
| `route_-nv.out` | route -nv | 路由表（数字格式） |
| `hosts` | /etc/hosts | 本地DNS解析 |
| `dhcp/*` | DHCP相关 | DHCP信息（通常为空） |

### 4.1 netstat_-avpeW.out 字段

```
Proto Recv-Q Send-Q Local Address Foreign Address State User Inode PID/Program
```

| 字段 | 说明 |
|------|------|
| Proto | 协议（tcp/udp/unix） |
| Recv-Q | 接收队列 |
| Send-Q | 发送队列 |
| Local Address | 本地地址:端口 |
| Foreign Address | 远程地址:端口 |
| State | 连接状态 |
| User | 所属用户 |
| Inode | Inode号 |
| PID/Program | 进程ID/程序名 |

**TCP 状态**:
- `LISTEN` - 监听中
- `ESTABLISHED` - 已建立连接
- `SYN_SENT` - SYN已发送（等待响应）
- `SYN_RECV` - SYN已接收
- `FIN_WAIT1/2` - 等待关闭
- `TIME_WAIT` - 等待足够时间确保关闭
- `CLOSE_WAIT` - 等待应用关闭
- `LAST_ACK` - 等待最后的ACK

**检测要点**:
- ESTABLISHED 连接到公网可疑IP
- SYN_SENT 状态的连接（可能被防火墙阻断）
- 0.0.0.0 监听的异常端口
- socat/nc 进程的网络连接
- 连接到高危端口（4444、5555、6666等）
- 反向 shell 特征连接

### 4.2 hosts 文件格式

```
IP地址    主机名    [别名]
```

**检测要点**:
- 已知恶意域名映射
- 常见网站被重定向（如 google.com、github.com）

---

## 5. system（系统模块）

### 5.1 用户信息

| 文件 | 原始命令/来源 | 说明 |
|------|---------------|------|
| `user/passwd` | /etc/passwd | 用户账户信息 |
| `user/group` | /etc/group | 用户组信息 |
| `user/sudoers` | /etc/sudoers | sudo配置 |
| `user/who_-a.out` | who -a | 当前登录用户 |

**passwd 格式**:
```
用户名:密码占位:UID:GID:描述:家目录:Shell
```

**检测要点**:
- UID 0 的非 root 用户
- 新增的可登录用户
- 可疑的 shell（如 /bin/bash 替换 /sbin/nologin）
- sudoers 中的 NOPASSWD 配置
- 异常的登录来源IP

### 5.2 内核模块

| 文件 | 原始命令 | 说明 |
|------|----------|------|
| `kernel/lsmod.out` | lsmod | 已加载内核模块 |
| `kernel/modprobe_-n-l-v.out` | modprobe -n -l -v | 模块配置 |
| `kernel/module/*.out` | modinfo | 各模块详细信息 |
| `kernel/module/Module.out` | - | 模块汇总 |

**检测要点**:
- Rootkit 相关模块
- 隐藏进程/文件的模块
- 网络嗅探模块
- 键盘记录模块

### 5.3 磁盘信息

| 文件 | 原始命令 | 说明 |
|------|----------|------|
| `disks/blkid.out` | blkid | 块设备UUID |
| `disks/df_-ak.out` | df -ak | 磁盘使用情况 |
| `disks/fdisk_-l.out` | fdisk -l | 分区信息 |
| `disks/mounts.out` | /proc/mounts | 挂载信息 |

### 5.4 其他

| 文件 | 原始命令/来源 | 说明 |
|------|---------------|------|
| `uname_-a.out` | uname -a | 系统信息 |
| `vmstat_-s.out` | vmstat -s | 内存统计 |
| `stat_ssh_host_key.out` | stat | SSH主机密钥信息 |
| `time/zdump_*.out` | zdump | 时区信息 |

---

## 6. filescan（文件扫描模块）

| 文件 | 说明 |
|------|------|
| `quarantine_report.xml` | 病毒扫描隔离报告（XML格式） |
| `tmbrfix_ptn.log` | 修复模式日志 |
| `tmbrfix_scan.log` | 扫描日志 |

### 6.1 quarantine_report.xml 结构

```xml
<?xml version="1.0" encoding="utf-8"?>
<RescueDiskQuarantineReport 
    rescue_disk_version="3.00" 
    vsapi_version="9.895.1017" 
    vsapi_pattern_internal_version="2079360">
  <Entries>
    <!-- 被隔离的威胁项 -->
  </Entries>
</RescueDiskQuarantineReport>
```

**检测要点**:
- Entries 中的威胁项
- 被隔离文件的路径和类型
- 病毒/恶意软件检测结果

---

## 7. enum（枚举模块）

| 文件 | 原始命令 | 说明 |
|------|----------|------|
| `enum_file.out` | - | 枚举的文件列表 |
| `file_info.out` | stat + sha1sum + md5sum | 文件详细信息 |
| `rpm/crontabs.out` | rpm -V crontabs | RPM包验证 |
| `rpm/kernel.out` | rpm -V kernel | 内核包验证 |

### 7.1 file_info.out 格式

```
File: '/path/to/file'
  Size: 1234        Blocks: 8          IO Block: 4096   regular file
Device: fd00h/64768d    Inode: 134423161   Links: 1
Access: (0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (    0/    root)
Access: 2026-03-01 17:37:36.900592118 +0800
Modify: 2020-10-20 00:30:49.000000000 +0800
Change: 2026-03-01 17:29:24.302249399 +0800
 Birth: -
   SHA1: 7bbc7208ff74561f7ad1006228242e4f5ffbd82f
    MD5: ad8a419624f90ac22f21bdc4e8fd6e5d
 Package: kernel
    Type: XZ compressed data
```

**检测要点**:
- 文件被修改但 Package 验证失败
- 可疑的文件类型
- 异常的权限设置
- 最近修改的系统文件

### 7.2 RPM 验证

**rpm -V 输出格式**:
```
S.5....T.  c /etc/crontab
```

| 字符 | 含义 |
|------|------|
| S | 大小改变 |
| 5 | MD5校验失败 |
| L | 符号链接改变 |
| T | 修改时间改变 |
| D | 设备改变 |
| U | 用户改变 |
| G | 组改变 |
| M | 模式/权限改变 |
| c | 配置文件 |
| d | 文档文件 |

---

## 8. command_not_found.out

**文件位置**: `./command_not_found.out`

**说明**: 记录收集过程中未找到的命令

**示例**:
```
Command not found: lsof
Command not found: at
Command not found: apt-cache
Command not found: dpkg
```

**检测要点**:
- lsof 未安装（可能被卸载以隐藏痕迹）
- at 未安装（可能禁用了定时任务）

---

## 文件统计

| 模块 | 文件数 | 说明 |
|------|--------|------|
| 根目录 | 2 | SUMMARY, command_not_found.out |
| autorun | 46 | 启动项和定时任务 |
| process | 3 | 进程信息 |
| network | 11 | 网络信息 |
| system | 80 | 系统信息（含68个内核模块详情） |
| filescan | 3 | 文件扫描结果 |
| enum | 4 | 枚举信息 |
| **总计** | **148** | - |

---

## 数据格式汇总

| 格式 | 文件类型 |
|------|----------|
| 文本 | .out 文件、配置文件 |
| XML | quarantine_report.xml |
| 无扩展名 | 配置文件（crontab, passwd等） |

---

## 版本兼容性

- 支持 ATTK 1.5 版本
- 目标系统：CentOS/RHEL 7.x（当前样本）
- 理论支持其他 Linux 发行版
