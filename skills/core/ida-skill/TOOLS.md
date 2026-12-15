# IDA 内置工具参考

## reai.py - AI 辅助分析

使用 LLM 分析函数语义，支持递归分析调用链。
使用check查看调用链函数总数，如果调用链函数大于40个，不可以使用reai analyze。
```powershell
# 检查异常代码 查看调用链函数个数（必须先执行）
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool reai.py 0x401000 check

# 分析函数并递归处理子函数
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool reai.py 0x401000 analyze

# 分析时跳过异常代码继续处理
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool reai.py 0x401000 analyze --skip-error

# 打印调用关系图
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool reai.py 0x401000 topology
```

---

## findcrypt.py - 加密算法识别

通过特征常量识别加密算法（AES, DES, RC4, MD5, SHA1, SHA256, CRC32, Base64 等）。

```powershell
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool findcrypt.py
```

---

## export_check.py - 导出函数大小检查

分析 DLL/EXE 的导出函数大小，小字节导出函数序列出现大字节导出函数，需要重点分析。

```powershell
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool export_check.py
```

---

## write_unicode_comments.py - 安全写入中文注释

中文必须使用 ASCII 形式的 Unicode 转义，避免 MCP、PowerShell、输入法和 IDA 代码页造成乱码。脚本会在写入后从 IDA 回读，校验文本，刷新伪代码缓存并保存 IDB。

```powershell
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool write_unicode_comments.py --ea 0x401000 --scope line --text-escaped "\u68c0\u67e5\u5bc6\u7801"
python <HOME>\.dsh\skills\IDA-Skill\tools\exec_ida.py target.i64 --tool write_unicode_comments.py --ea 0x401000 --scope pseudocode --text-escaped "\u8be5\u5206\u652f\u8bfb\u53d6 C2 \u914d\u7f6e" --name decode_c2_config
```

批量写入时传入 `--manifest manifest.json`。manifest 可以是数组，也可以是 `{"items": [...]}`；每项至少包含 `ea` 和 `text_escaped`，并可包含 `scope`、`func_ea`、`name`、`append`、`repeatable`。
