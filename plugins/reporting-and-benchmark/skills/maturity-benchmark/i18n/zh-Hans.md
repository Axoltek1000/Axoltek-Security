<!-- translation: lang=zh-Hans source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 成熟度基准评估

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

发现项列表告诉您哪里出了问题。基准评估则告诉管理层**组织相对于公认标准处在什么位置，以及弥补差距需要做什么**——这是管理者可以据此行动、并能长期跟踪的东西。

## 用于对照的框架

使用与组织相关的框架。对于新西兰政府机构，优先使用前两个：

- **NZISM**（新西兰信息安全手册）——新西兰政府信息安全控制措施的基线。
- **NZ PSR**（保护性安全要求）——涵盖治理、人员、物理和信息安全的强制要求。
- **CIS Controls v8**——18 项控制，适合作为具体、有优先级的技术基线（实施组 IG1–IG3）。
- **ASD Essential Eight**——八项缓解措施，配有 0–3 级成熟度模型；是一张出色、直白、董事会也看得懂的计分卡（打补丁、MFA、应用控制、限制管理员权限、宏/Office 加固、备份）。
- **NIST CSF 2.0**——六项职能（治理、识别、保护、检测、响应、恢复），适合管理层面的叙述。

把每个发现项至少映射到所用框架中的一个控制措施 ID（记录在发现项的 `framework_refs` 中）。缺失同样重要：标准要求、但您没有找到任何证据的控制措施，本身就是一个缺口。

### 框架差距视图（对齐指标，而非认证）

除了领域成熟度得分之外，Axoltek 还可以把发现项和检查结果映射到某个框架的控制措施，并为每个框架显示一个**差距视图**。确切的框架键如下：

| 键 | 框架 |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022（附录 A 以及第 4-10 条） |
| `SOC2-TSC` | SOC 2 信任服务标准 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0（也是其他框架相互关联所经过的“枢纽”） |
| `NZ-Privacy-Act-2020` | 新西兰《2020 年隐私法》（隐私原则已从 `NZISM-NZPA` 移到这里） |
| `GDPR` | 欧盟 GDPR |
| `MX-LFPDPPP-2025` | 墨西哥 LFPDPPP 2025 |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA 安全规则 |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | 新西兰保护性安全要求 |

每一行控制措施只有一个状态。请用通俗的话向用户解释：

- **Gap observed（发现差距）**：有发现项或未通过的检查直接指向该控制措施。
- **No gap observed in tested scope（在测试范围内未发现差距）**：映射的检查已运行并通过。这并不表示整个组织都“满足”了该控制措施。
- **Technical evidence only（仅有技术证据）**：控制措施中可以测试的部分已通过。其余部分需要人员、策略或文件来证明。
- **No finding recorded (coverage unknown)（无发现项记录，覆盖情况未知）**：已映射检查，但没有记录表明它们运行过。
- **Not assessed（未评估）**：本次运行中没有任何检查测试过它。
- **Outside technical scan, organisation to evidence（不在技术扫描范围内，由组织提供证据）**：扫描器无法测试它（例如一项策略或一把实体锁）。
- **Not evaluated: no in-scope host is tagged as cardholder data environment（未评估：没有范围内的主机被标记为持卡人数据环境）**（仅限 PCI）：没有范围内的主机被标记为持卡人数据环境的一部分（`scope.json` 中的 `reporting.cde`）。

工具会强制执行、您在自己的表述中也必须遵守的如实原则：

- 只有**直接**证据才能设定状态。“Possibly related (via NIST CSF hub)”（可能相关，经由 NIST CSF 枢纽）的行只作为背景显示，绝不改变状态。
- **没有合规百分比**。唯一的数字是*技术覆盖率*：在可进行技术测试的控制措施中，实际测试过的比例。
- 绝不要写“compliant”（合规）、“certified”（已认证）、“attestation”（鉴证）、“SOC 2 report”（SOC 2 报告）、“ASV scan”（ASV 扫描）或“SoA”（适用性声明）。差距视图是一种对齐指标，不是审计、认证或合规结论。PCI 视图还会注明它们不是 ASV 扫描或 QSA 评估。
- 控制措施标题和规则文本目前是英文数据。计划在数据文件中逐项提供翻译后的标题；在此之前，报告会在已翻译的界面文字旁显示英文标题。

## 领域成熟度评分

为每个领域按一个简单、站得住脚的 0–5 级标准打分（适合时也可沿用 Essential Eight 的 0–3 级）。把评分标准写进报告，使得分可以复现：

| 等级 | 含义 |
|---|---|
| 0 | 缺失——没有该控制措施。 |
| 1 | 初始——临时、不一致、没有书面记录。 |
| 2 | 发展中——部分部署，仍有缺口。 |
| 3 | 已定义——已在大部分环境中实施并有书面记录。 |
| 4 | 已管理——一致地执行、可度量，例外情况有跟踪。 |
| 5 | 已优化——持续改进、经过测试（例如红队/紫队）、已自动化。 |

建议的领域：身份与访问、网络与分段、漏洞与补丁管理、终端与设备、云与 SaaS、外部暴露与 DDoS/机器人防护韧性、日志/检测与响应、备份与恢复、治理与策略。每个领域的得分根据其发现项（一个严重级发现项会把该领域的得分压得很低）以及控制措施确实有效的正面证据得出。

## 输出

1. **计分卡**——一张“领域 × 当前等级 × 目标等级”的表格，另加 Essential Eight 0–3 那一行和 CIS IG 覆盖情况。这就是管理层每个季度跟踪的基准。
2. **达到企业级水平的主要差距**——提升最弱领域的具体、按优先级排列的行动，并对应到作为证据的发现项和某个框架控制措施。表述为“要把身份领域从 2 提升到 3，请做 X、Y、Z”。
3. **理想状态是什么样子**——为每个薄弱领域写一段简短的目标状态说明，让团队知道终点在哪里，而不只是下一步。

## 规则

- 如实说明覆盖范围：只为评估项目实际评估过的领域打分；其余标记为“未评估”，不要暗示一个您无法支撑的分数。
- 基准评估是某一时间点的快照——请注明日期并记录其反映的范围，以便下一次评估能公平比较。
- 把每一项改进建议都对应到一个控制措施和一个发现项；避免团队无法追溯到证据的泛泛建议。
- 凭证检查结果（第 2 级，通过 WinRM 或 SSH 登录收集）比根据服务横幅的推测更有说服力。标记为 *confirmed (credentialed)*（已确认，凭证检查）的发现项可以压低一个领域的上限；*potential*（潜在，基于版本横幅）的匹配在被确认或排除之前，应描述为“可能”。

## 使用 Axoltek 运行

- **图形界面**：成熟度计分卡是每份报告的一部分。运行评估（`gui.btn_run`，“运行安全评估”；帮助 ID `run.controls`），然后打开卡片 `gui.card_deliverables`（“04 · 交付物与管理层中心”；帮助 ID `deliverables`）。要选择哪些框架生成差距视图，请使用同一卡片中的 `wiz.fw_title` 部分（“Frameworks in the report”，报告中的框架；帮助 ID `frameworks`），勾选框架，按 `wiz.fw_save`（“Save framework choice”，保存框架选择），然后运行或重新生成报告。选择会以 `reporting.frameworks` 保存到 `scope.json`。范围一经签署，图形界面就不会再更改它；请在签署前选好框架，或在命令行中传入 `--frameworks`。
- **CLI**（PowerShell，在仓库根目录中，先执行 `$env:PYTHONPATH = 'tools'`）：

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  未知的框架键会让命令以退出代码 2 停止，并指出是哪个键。
- **结果存放位置：**`report/posture-report.html` 和 `.md`（计分卡、Essential Eight 那一行、每个框架一个差距视图），以及 `report/report-model.json`（`maturity_scorecard`、`gap_views`、`selected_frameworks`）。
- **层级**：不需要。评分只读取评估项目文件夹中已有的文件，绝不接触任何目标。
- **检查结果**：打开 `report/report-model.json`，确认本次运行未测试的领域得分为 null（“未评估”），每个差距视图都带有“Alignment indicator, not certification”（对齐指标，而非认证）标签，并且 `selected_frameworks` 列出了您要求的框架。
- **已知限制：**`tools/Compare-Engagement.ps1` 仍从 `report/maturity.json` 读取成熟度，而当前的报告生成器不会写出这个文件。在修复之前，比较结果中逐季度的成熟度一行会显示“n/a”；请改为引用 `report/report-model.json` 中的成熟度。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 运行、紧急停止与重新开始 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付物（报告） |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 报告中的框架 |
| `wiz.fw_save` | Save framework choice | 保存框架选择 |
<!-- labels:end -->
