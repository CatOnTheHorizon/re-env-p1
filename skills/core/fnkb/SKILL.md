---
name: fnkb
description: 函数级样本归因知识库。分析任何 PE 恶意样本前先用 fnkb match 匹配已有函数簇获得归因与已知能力，分析后用 fnkb ingest 入库、fnkb label 回写语义，让逆向成果跨会话复用。适用于样本分析、家族归因、版本演变追踪。
---

# fnkb：函数级归因知识库

位置：`<HOME>\Documents\fnkb\`（知识库 `kb\fnkb.db`，SQLite）。
调用方式：`python <HOME>/Documents/fnkb/fnkb.py <子命令>`（依赖已装好：angr/capstone/pefile/tlsh）。

## 硬性流程

1. **拿到任何二进制样本（PE）先跑**：
   `python .../fnkb.py match <样本路径>`
   - 判定 likely/high-confidence 某家族 → 直接引用报告中的命中簇、语义标签、首末出现时间作为分析起点，优先只逆向"新函数清单"里的函数
   - 判定 novel → 正常分析，结束后必须 ingest，成为后续样本的参照物
2. **分析结束必须回写**（这是知识库增值的唯一途径）：
   `python .../fnkb.py ingest <样本路径> --family <家族> --source work_order:SR-xxx --role payload|loader`
3. **逆向确认某函数语义后**：
   `python .../fnkb.py label --cluster-id <id> --label <如 credential_harvesting> --confidence manual`
   标注自动传播给簇内所有函数和未来所有命中样本。

## 判读规则（不要过度解读）

- 家族判定只看非公共簇投票；"公共代码命中"是 Rust/CRT 运行时，**不是**家族证据
- 字符串命中不是能力证据；能力结论只引用带 semantic_label 的簇或独立分析
- 报告分 exact（规范化哈希一致）/ fuzzy（TLSH 近邻+规模校验）两级
- 加壳样本先脱壳再 match/ingest；匹配报告里 novel 比例高且 match_ratio 低通常意味着没脱壳或真·新家族

## 输出物

- `fnkb_match_<sha前12>.md/.json`：归因判定、家族票表、命中簇、新函数清单（分析工作量的直接依据）
- `fnkb.py stats` / `report --family X`：语料规模与家族视图
