# Filescan 模块分析 Prompt

## 输入文件

- `filescan/quarantine_report.xml` - 病毒扫描隔离报告
- `filescan/tmbrfix_ptn.log` - 修复模式日志
- `filescan/tmbrfix_scan.log` - 扫描日志

## 分析目标

识别被隔离的恶意文件、文件篡改、扫描发现的威胁。

## 检测要点

### 1. 隔离报告分析

**quarantine_report.xml 结构**:

```xml
<?xml version="1.0" encoding="utf-8"?>
<RescueDiskQuarantineReport 
    rescue_disk_version="3.00" 
    vsapi_version="9.895.1017" 
    vsapi_pattern_internal_version="2079360">
  <Entries>
    <Entry>
      <File>文件路径</File>
      <Virus>病毒名称</Virus>
      <Status>状态</Status>
    </Entry>
  </Entries>
</RescueDiskQuarantineReport>
```

**检测要点**:

| 字段 | 说明 | 风险 |
|------|------|------|
| Entries 非空 | 发现威胁 | critical |
| Virus 字段 | 病毒/恶意软件名称 | critical |
| File 字段 | 被感染的文件路径 | high |
| Status 字段 | 处理状态 | info |

**常见病毒类型**:

| 类型 | 说明 |
|------|------|
| Trojan | 木马程序 |
| Backdoor | 后门程序 |
| Worm | 蠕虫 |
| Virus | 病毒 |
| Ransomware | 勒索软件 |
| Miner | 挖矿程序 |
| Rootkit | Rootkit |
| PUA | 潜在不需要程序 |

**严重性**: critical（如果有 Entries）
**置信度基准**: 10（扫描器确认）

---

### 2. 扫描日志分析

**tmbrfix_scan.log 内容**:

```
扫描结果日志
发现的威胁
处理记录
```

**检测要点**:
- 扫描发现的威胁数量
- 威胁类型分布
- 处理状态

**严重性**: high-critical
**置信度基准**: 8-10

---

### 3. 修复日志分析

**tmbrfix_ptn.log 内容**:

```
修复操作日志
MBR 修复记录
系统修复记录
```

**检测要点**:

| 特征 | 风险 |
|------|------|
| MBR 被修复 | critical |
| 系统文件被修复 | high |
| 启动项被修复 | high |

**严重性**: high-critical
**置信度基准**: 8-10

---

### 4. 空报告判断

**当 Entries 为空时**:

```xml
<Entries>
</Entries>
```

**说明**:
- 未检测到恶意文件
- 但不代表系统绝对安全
- 需结合其他模块分析

**严重性**: info
**置信度基准**: N/A

---

## 输出结构

```json
{
  "status": "analyzed",
  "stats": {
    "quarantined_files": 数字,
    "scan_completed": true|false,
    "repairs_made": 数字
  },
  "scanner_info": {
    "rescue_disk_version": "版本号",
    "vsapi_version": "版本号",
    "pattern_version": "版本号"
  },
  "findings": [
    {
      "id": "FILE-001",
      "type": "quarantined_malware|scan_threat|repair_action|...",
      "severity": "critical|high|medium|low|info",
      "confidence": 1-10,
      "title": "简短标题",
      "description": "详细描述",
      "evidence": {
        "file_path": "被隔离文件路径",
        "virus_name": "病毒名称",
        "status": "处理状态",
        "scanner": "扫描器名称"
      },
      "mitre_attack": ["T1203", "TA0005"],
      "recommendation": "处置建议"
    }
  ]
}
```

---

## 分析步骤

1. **解析 quarantine_report.xml**
   - 提取版本信息
   - 解析 Entries
   - 提取每个威胁详情

2. **解析 tmbrfix_scan.log**
   - 提取扫描结果
   - 统计威胁数量
   - 记录处理状态

3. **解析 tmbrfix_ptn.log**
   - 提取修复记录
   - 识别关键修复

4. **综合评估**
   - 统计威胁数量
   - 评估整体风险

---

## 注意事项

1. **空报告不等于安全**:
   - 扫描器可能无法检测所有威胁
   - 需结合其他模块分析
   - 0day 恶意软件无法检测

2. **误报可能**:
   - 某些合法工具可能被误报
   - 需要人工确认
   - 结合文件路径判断

3. **报告版本**:
   - 检查扫描器版本是否最新
   - 旧版本可能漏检

4. **隔离状态**:
   - 确认威胁是否已被隔离
   - 未隔离的威胁更危险
