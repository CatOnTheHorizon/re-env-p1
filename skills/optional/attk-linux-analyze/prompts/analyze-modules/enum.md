# Enum 模块分析 Prompt

## 输入文件

- `enum/enum_file.out` - 枚举的文件列表
- `enum/file_info.out` - 文件详细信息（stat + hash）
- `enum/rpm/crontabs.out` - crontabs RPM 验证
- `enum/rpm/kernel.out` - kernel RPM 验证

## 分析目标

识别文件完整性异常、RPM 包篡改、可疑文件属性。

## 检测要点

### 1. 文件信息分析

**file_info.out 格式**:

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

**检测维度**:

#### 1.1 文件权限异常

| 权限 | 风险 |
|------|------|
| 0777 (rwxrwxrwx) | 可写可执行 |
| 04755 (rwsr-xr-x) | SUID |
| 02755 (rwxr-sr-x) | SGID |
| 0755 对系统文件 | 可疑 |

**严重性**: medium-high
**置信度基准**: 6-8

---

#### 1.2 修改时间异常

**检测要点**:

| 特征 | 说明 | 风险 |
|------|------|------|
| 系统文件最近修改 | 可能被篡改 | high |
| Modify != Change | 内容被修改 | medium |
| 未来时间戳 | 时间戳伪造 | high |

**可疑模式**:
```bash
# 系统文件被修改
/bin/ls  Modify: 2026-03-01  应该是安装时间
/usr/bin/ps Modify: 2026-03-01  可疑
```

**严重性**: high
**置信度基准**: 7-9

---

#### 1.3 文件所有者异常

**检测要点**:

| 特征 | 风险 |
|------|------|
| 系统文件非 root 所有 | high |
| 系统文件组异常 | high |
| SUID 文件所有者异常 | critical |

**严重性**: high
**置信度基准**: 7-9

---

#### 1.4 文件哈希异常

**检测要点**:

| 特征 | 说明 |
|------|------|
| 与已知恶意哈希匹配 | critical |
| 系统文件哈希与预期不符 | critical |

**IoC 匹配**:
- SHA1/MD5 与威胁情报匹配
- 已知恶意软件哈希

**严重性**: critical
**置信度基准**: 9-10

---

### 2. RPM 包验证

**rpm -V 输出格式**:

```
S.5....T.  c /etc/crontab
```

**字段含义**:

| 字符 | 含义 | 风险 |
|------|------|------|
| S | 大小改变 | medium |
| 5 | MD5 校验失败 | critical |
| L | 符号链接改变 | medium |
| T | 修改时间改变 | low |
| D | 设备改变 | medium |
| U | 用户改变 | high |
| G | 组改变 | high |
| M | 模式/权限改变 | high |
| c | 配置文件 | 预期可变 |
| d | 文档文件 | 预期可变 |

**高危模式**:

```
# 二进制文件被修改
S.5....T.    /bin/ls
S.5....T.    /usr/bin/ps
S.5....T.    /usr/bin/netstat

# 配置文件异常修改
S.5....T.  c /etc/passwd     # 配置文件但可疑
S.5....T.  c /etc/shadow     # 高危
```

**严重性**: critical-high
**置信度基准**: 8-10

---

### 3. 可疑文件位置

**enum_file.out 分析**:

**可疑路径**:

```bash
/tmp/
/dev/shm/
/var/tmp/
/root/.hidden/
/home/*/.cache/
/.hidden/
```

**检测要点**:
- 临时目录中的可执行文件
- 隐藏目录中的文件
- 设备目录中的异常文件

**严重性**: high
**置信度基准**: 6-8

---

### 4. 文件类型异常

**检测要点**:

| 文件位置 | 正常类型 | 可疑类型 |
|----------|----------|----------|
| /bin/ | ELF | 脚本 |
| /tmp/ | 临时文件 | ELF、脚本 |
| /dev/shm/ | 无 | 任何可执行 |
| /etc/ | 配置 | ELF |

**严重性**: medium-high
**置信度基准**: 6-8

---

### 5. 特殊权限文件

**SUID/SGID 文件检测**:

```bash
# 危险的 SUID 文件
/usr/bin/passwd    # 正常
/usr/bin/sudo      # 正常
/usr/bin/vim       # 可疑
/usr/bin/find      # 可疑
/usr/bin/python    # 可疑
/tmp/xxx           # 危险
```

**可被利用的 SUID 程序**:
- nmap (旧版本)
- vim, vi
- find
- bash
- less, more
- nano
- cp
- python, perl, ruby

**严重性**: high
**置信度基准**: 7-9

---

### 6. 文件名异常

**检测模式**:

```bash
# 隐藏文件
.*

# 伪装系统文件
\systemd
\crondd
\systemdd

# 乱码文件名
[a-zA-Z0-9+/=]{20,}

# 特殊字符
空格开头
- 开头（命令注入）
```

**严重性**: medium
**置信度基准**: 5-7

---

### 7. 内核模块文件

**enum_file.out 中的内核模块**:

```
/lib/modules/3.10.0-1160.el7.x86_64/kernel/...
```

**检测要点**:
- 非标准内核模块
- 最近添加的模块
- 可疑模块路径

**严重性**: high
**置信度基准**: 7-9

---

## 输出结构

```json
{
  "status": "analyzed",
  "stats": {
    "files_enumerated": 数字,
    "rpm_verified_packages": 数字,
    "rpm_failed_packages": 数字,
    "suspicious_count": 数字
  },
  "findings": [
    {
      "id": "ENUM-001",
      "type": "rpm_tampered|suspicious_permission|suspicious_mtime|suspicious_location|...",
      "severity": "critical|high|medium|low|info",
      "confidence": 1-10,
      "title": "简短标题",
      "description": "详细描述",
      "evidence": {
        "file_path": "文件路径",
        "permission": "权限",
        "owner": "所有者",
        "mtime": "修改时间",
        "sha1": "SHA1",
        "md5": "MD5",
        "rpm_status": "RPM 验证状态",
        "package": "所属包"
      },
      "mitre_attack": ["T1228", "T1564.001"],
      "recommendation": "处置建议"
    }
  ]
}
```

---

## 分析步骤

1. **解析 enum_file.out**
   - 提取所有文件路径
   - 识别可疑位置

2. **解析 file_info.out**
   - 提取每个文件的详细信息
   - 检查权限、时间、哈希
   - 识别异常属性

3. **解析 rpm/*.out**
   - 提取 RPM 验证结果
   - 识别验证失败的文件
   - 分析失败原因

4. **综合分析**
   - 关联文件信息与 RPM 验证
   - 识别篡改模式

---

## 排除规则

### 正常可变的配置文件

```bash
/etc/passwd          # 用户管理
/etc/shadow          # 密码更新
/etc/group           # 组管理
/etc/hosts           # 网络配置
/etc/resolv.conf     # DNS 配置
/etc/crontab         # 定时任务
```

这些文件的 S.5....T. c 标记可能是正常的。

### 正常的 SUID 文件

```bash
/usr/bin/passwd
/usr/bin/sudo
/usr/bin/su
/usr/bin/gpasswd
/usr/bin/newgrp
/usr/bin/chsh
/usr/bin/chfn
```

---

## 注意事项

1. **RPM 验证失败不一定是恶意**:
   - 可能是合法的系统更新
   - 可能是管理员修改
   - 需要结合上下文判断

2. **配置文件修改预期**:
   - c 标记的配置文件修改可能是正常的
   - 但需要检查修改内容

3. **哈希比对**:
   - 需要可靠的哈希源
   - 系统版本需匹配

4. **时间戳可伪造**:
   - touch 命令可修改时间戳
   - 不能完全依赖时间戳判断
