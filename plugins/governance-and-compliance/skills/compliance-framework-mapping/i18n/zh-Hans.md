<!-- translation: lang=zh-Hans source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 合规框架映射

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

本技能用通俗的语言说明某个发现项与哪些框架控制措施相关，以及哪些控制措施是扫描根本无法给出任何结论的。它绝不对某个框架给出通过或未通过的结论，也绝不说某个控制措施已满足。只有经认可的审计人员（对于 PCI DSS，则是 QSA 或 ASV）才能给出这类意见。

每份输出都带有 **“Alignment indicator, not certification”**（对齐指标，而非认证）标签。为用户总结结果时，请保留这一措辞。

## 可以如实说的话

- “这些发现项与这些控制措施相关”（一种映射）。
- “对于这个控制措施，评估发现了差距”或“在所测试的范围内未发现差距”。
- “扫描无法测试这个控制措施；需要由贵组织为其提供证据。”
- “本次评估项目没有评估这个控制措施。”

## 绝不能说的话

- “合规（compliant）”“通过（passed）”“已满足（met）”“已认证（certified）”“已鉴证（attested）”“可迎接审计（audit-ready）”“SOC 2 报告”“适用性声明（Statement of Applicability）”“ASV 扫描”或“QSA 评估”。
- 合规百分比。差距视图有一个**技术覆盖率（technical coverage）** 数字：在可进行技术测试的控制措施中，实际测试过的比例。给出它时务必带上标签，并解释它不是得分。

## 自带的框架

目录位于 `data/controls/`（结构为 `axoltek.control-catalog/2`；CIS v8、Essential Eight、NZ PSR 和 AI 目录为 `/1`）。每个目录包含控制措施 ID，以及 **Axoltek 自己编写的简短标题**（最多 90 个字符）。不随附任何来自 ISO、AICPA、PCI SSC 或 CIS 的文本。如果用户需要官方措辞，必须查阅自己持有的标准正式授权副本。

| 框架键（请严格使用） | 是什么 | 说明 |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022，全部 93 项附录 A 控制以及第 4-10 条 | 各条款只是指引（扫描无法测试） |
| `SOC2-TSC` | AICPA SOC 2 信任服务标准（2017 年版，关注要点于 2022 年修订） | 准备情况证据，绝不是 SOC 2 报告 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | 许多控制措施只适用于持卡人数据环境（见下文）。部分要求编号标注为 *（reference to be verified，参考编号待核实）* |
| `NIST-CSF-2.0` | NIST 网络安全框架 2.0 | 所有其他目录都指向的**枢纽** |
| `NZ-Privacy-Act-2020` | 新西兰《2020 年隐私法》：IPP1-13、IPP3A 以及第 6 部分的数据泄露义务 | 在条款编号得到确认之前，数据泄露义务的 ID 带有 `ref_status: "verify"` |
| `GDPR` | 欧盟 GDPR 中关于安全、问责、数据泄露和数据传输的条款 | 第 32(1)(d) 条只算 `partial`（部分）：一个评估项目只是一次测试，而不是定期流程 |
| `MX-LFPDPPP-2025` | 墨西哥 LFPDPPP（DOF 2025-03-20），基于原则的 ID | 条款编号仍待核实。务必注明 DOF 日期，因为 2010 年的法律名称相同 |
| `NZISM-NZPA`、`NZ-PSR`、`HIPAA-Security`、`ASD-Essential-Eight`、`CIS-Controls-v8` | 其他带有差距视图的框架 | CIS 行只随附编号和我们自己编写的简短名称 |

`ISO-IEC-42001-2023`、`NIST-AI-RMF-1.0`、`OWASP-LLM-Top10-2025`、`OWASP-Agentic-Threats`、`MITRE-ATLAS` 和 `Google-SAIF` 是 AI 治理目录；这些请使用 `ai-governance-admin-pack` 技能。

**翻译**。控制措施标题目前是英文数据。计划在以后的版本中为目录文件提供按语言的标题映射。在此之前，请为用户翻译解释性内容，但控制措施 ID 和框架键保留英文。

## 映射如何运作

1. **检查到控制措施的映射**（`data/check-control-map.json`，结构为 `axoltek.check-control-map/2`）。每个检查 ID（精确 ID，或 `vuln-osv-*` 这样的通配模式）按框架列出它为哪些控制措施提供证据，类型为 `direct`（直接）或 `supporting`（支持性）。每个条目都映射到 NIST CSF 2.0，并映射到 ISO、SOC 2 和 PCI，或者如实给出 `na`（不适用）的理由。
2. **只有直接证据才能设定状态。**`supporting` 映射以及仅“possibly related (via NIST CSF hub)”（可能相关，经由 NIST CSF 枢纽）的控制措施，只作为背景显示，绝不改变状态。
3. **未映射的发现项会列为未映射**。工具绝不会猜测控制措施。

### 差距视图状态（每个控制措施一个，取第一条匹配的规则）

| 状态 | 通俗含义 |
|---|---|
| `not_assessable` | 扫描无法测试（策略、人员、合同）。必须由组织提供证据。 |
| `out_of_cde_scope` | 仅限 PCI：适用于持卡人数据环境，但没有范围内的主机被标记为其一部分。 |
| `gap_observed` | 有一个（仍未解决的）发现项或一项未通过的检查直接对应到该控制措施。 |
| `partial_evidence` | 有检查通过，但扫描只能覆盖该控制措施的一部分。 |
| `no_gap_observed` | 每一项直接映射且已运行的检查都通过了。这**不是**“合规”：它只涵盖测试过的内容。 |
| `coverage_unknown` | 已映射检查，但它们都没有留下结果记录。 |
| `not_assessed` | 没有直接映射，或者映射的检查出错或被跳过。 |

### PCI DSS：持卡人数据环境（CDE）

标记为仅限 CDE 的控制措施会显示 `out_of_cde_scope`，除非范围文件把范围内的主机标记为 CDE。请询问用户哪些主机存储、处理或传输卡数据，然后由用户把这些信息记录到 `scope.json` 的 `reporting.cde.hosts`（IP 地址）或 `reporting.cde.cidrs` 下。CDE 主机只有在同时位于范围内时才计入。绝不要猜测哪些主机属于 CDE。

## 使用 Axoltek 运行

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`），选择评估项目，进入**交付物**卡片（标签键 `gui.card_deliverables`，帮助 ID `deliverables`）。在 **“Frameworks in the report”**（报告中的框架；`wiz.fw_title`，帮助 ID `frameworks`）中：

1. 勾选用户所遵循的框架。列表会显示每个目录的版本，以及有多少控制措施可以通过扫描测试。
2. 按 **“Save framework choice”**（保存框架选择；`wiz.fw_save`）。这只会写入评估项目 `scope.json` 中的 `reporting.frameworks`。
3. 照常生成报告。报告中现在会为每个所选框架增加一个差距视图部分。

如果用户什么都没有保存，报告会使用其组织配置档案（`data/org-profiles.json`）中的默认值，或者不显示任何框架部分。

**CLI**。在 `tools/` 文件夹（Python 导入根目录）中运行，或在仓库根目录中设置 `PYTHONPATH=tools`。

| 任务 | 命令 |
|---|---|
| 生成带有所选框架差距视图的报告 | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| 同上，使用另一种语言 | 加上 `--lang de`（en、es、fr、de、it、pt、ja、ko、zh-Hans、zh-Hant） |
| 同时生成董事会或监管机构视图 | 加上 `--variant board` 或 `--variant regulator` |
| 维护者：建议新的映射供审阅 | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

`--frameworks` 的键必须与已加载的目录完全一致（见上表）；其他任何值都会被拒绝。`suggest_mappings` 只会写出一份审阅用 CSV，列出经由 NIST CSF 枢纽找到的候选映射。它绝不会编辑 `data/check-control-map.json`：由人逐行审阅并手工编辑映射。

**输出位置**。差距视图位于 `<engagement>/report/posture-report.html` 和 `.md` 中（以及任何读者版本文件中）。框架选择保存在 `scope.json` 中。

**层级**。第 1 级。这只读取本地文件（目录、映射、报告模型和检查结果）。它绝不接触网络或任何目标。

**如何检查结果**。打开报告的框架部分并确认：有“Alignment indicator, not certification”标签；扫描无法测试的控制措施显示 `not_assessable`；覆盖率数字带有标签；如果有发现项没有映射，会出现一个“Findings not mapped to a framework control”（未映射到框架控制措施的发现项）列表。

## 规则

- 映射是以 Axoltek 自己的话写成的指导。每当结果要交给客户、审计人员或董事会时，都要说明这一点。
- 绝不把标准中的文本复制到发现项、映射、目录或聊天回答中，即使用户持有正式授权副本也不行。请改为引用控制措施 ID。
- 如实对待 *（reference to be verified，参考编号待核实）*：告诉用户该 ID 可能还会变化。
- 如需正式意见，请引导用户联系经认可的审计人员（ISO 27001 认证机构、SOC 2 的注册会计师事务所、PCI DSS 的 QSA 或 ASV，或隐私法律方面的隐私律师）。
- 要把证据交给审计人员，请使用 `auditor-evidence-pack` 技能。
- 关于评估项目数据本身的隐私请求，请使用 `privacy-dsar-pii-retention` 技能。

更多详情：[docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) 和 [docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md)。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付物（报告） |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 报告中的框架 |
| `wiz.fw_save` | Save framework choice | 保存框架选择 |
<!-- labels:end -->
