<!-- translation: lang=zh-Hans source=plugins/reporting-and-benchmark/skills/posture-report-generator/SKILL.md source-sha256=60b288f2917d status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 安全状况报告生成器

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

这里产出的是整个评估项目存在的意义所在的交付物：一份部长/首席执行官/董事会五分钟就能读完、系统工程师可以逐行落实的报告。请使用 `templates/report-template.md` 中的模板。

**输入**：已打分的发现项（`engagement/findings/`，按 `risk-scoring`）、`maturity-benchmark` 计分卡、来自 `engagement-orchestrator` 的覆盖矩阵，以及范围文件。

## 报告结构

1. **执行摘要（1 页，非技术性）**。用通俗语言说明整体安全状况、核心数字（例如“3 个严重、9 个高”）、成熟度计分卡概览、最重要的 3–5 件事，并用一句话如实回答“我们还好吗？”。不使用行话。
2. **风险登记册**。每个发现项一行，按严重 → 低排序，列出严重度、受影响资产（数量/已脱敏）、业务影响，以及修复负责人和工作量。这是日常操作的待办清单。
3. **攻击路径叙述**。把最重要的 2–4 条攻击链讲成故事（“一台未打补丁的边界设备 → 一个被重复使用的本地管理员 → 整个域被攻陷”），因为攻击链远比平铺的列表更能说服管理层。
4. **成熟度计分卡与基准评估**。来自 `maturity-benchmark`：各领域得分、Essential Eight 0–3、框架覆盖情况、目标状态。
5. **按优先级排列的修复路线图**。分为**现在（0–30 天）**、**接下来（1–3 个月）**、**以后（3–12 个月）**，每一项都对应到发现项和某个框架控制措施，并给出大致工作量。单独标出速效措施。
6. **范围与覆盖声明**。哪些在范围内、测试了什么，以及同样重要的——**没有**测试什么，这样就不会有人误以为覆盖了实际并未覆盖的内容。
7. **附录**。每个发现项的详细信息、方法论、工具/版本、证据索引（已清理）及每个文件的 SHA-256（在生成报告时重新验证；见 `engagement-orchestrator` 中的“证据处理”），以及一段数据处理说明：评估项目数据存放在哪里、保留期限和销毁日期（`docs/DATA-HANDLING.md`）。

## 报告约定（`tools/build-report.ps1` 产出什么）

无论是用 `tools/build-report.ps1` 生成还是手工撰写，都请按以下规则编写或检查报告：

- **未评估即不打分**。本次运行中没有证据的领域为 **Not assessed（未评估）**：它的得分为 null（不是 0，也不是目标值），没有 Essential Eight 等级，整体成熟度只对已评估的领域取平均（如果一个都没有评估，也是“未评估”）。覆盖部分会列出所有未评估的领域。
- **成熟度的唯一可信来源。**`report/report-model.json`（`maturity_scorecard`）保存真实运行的成熟度结果。请引用它，而不是重新计算。`tools/Compare-Engagement.ps1` 仍会查找 `report/maturity.json`，而当前的报告生成器不会写出这个文件，因此在这一缺口修复之前，比较结果中的成熟度显示为“n/a”。请如实说明，而不是编造趋势。
- **已确认与潜在**。发现项的 `confidence` 为 `confirmed (credentialed)`、`likely (credentialed version)` 或 `potential`（根据版本横幅的推测）。报告为每一种显示一个标记。当凭证检查确认了某个潜在匹配时，两者会合并为一个发现项。当权威来源（例如 Microsoft 的更新数据或 Linux 软件包数据库）表明修复已安装时，该潜在发现项会被移到“Ruled out by credentialed check”（已通过凭证检查排除），并注明来源和数据日期。绝不要把潜在发现项说成已确认。
- **凭证检查摘要**。运行过凭证收集时，报告会列出已检查的主机、失败的主机（及原因：登录失败、主机密钥不匹配、超时）、合并和排除的数量，以及每个漏洞数据来源的日期。
- **框架差距视图**。对于 `scope.json` 的 `reporting.frameworks`（或 `--frameworks`）中的每个框架，报告都会添加一个差距视图（见 `maturity-benchmark`）。它始终标注“Alignment indicator, not certification”（对齐指标，而非认证），并且没有合规百分比。
- **发现项状态。**`candidate` = 有待分析员验证的原始工具信号或启发式结果；`validated` = 确定性的只读观察结果；`confirmed` = 经分析员确认。自动化只会写入 `candidate` 或 `validated`；candidate 发现项在指示性成熟度得分中只计一半权重，并在执行摘要中计为“awaiting analyst validation”（等待分析员验证）。
- **每个发现项的风险背景**。每个发现项都显示其 CVSS 分数及 `cvss_version`（或“n/a”）、KEV、EPSS 和 SSVC，以及（如有）CVE ID 和严重度理由，使用 `risk-scoring` 的键（`kev`、`epss`、`ssvc_decision`，`ssvc` 为旧别名、`cve`、`severity_rationale`；见 `tools/templates/finding.template.md`）。缺失的值显示为“not checked”（未检查）/“not assessed”（未评估），绝不会显示为推定值。
- **AI 叙述需要来源证明**。只有当 `assets/llm-attack-narrative.md` 的来源记录（`llm-attack-narrative.provenance.json`）存在、其 SHA-256 匹配，且不早于本次运行的关联输出时，才会嵌入它。否则报告会说明未嵌入的原因。嵌入的文本会标注为 AI 生成，并像其他数据一样进行 HTML 编码。
- **演练绝不会取代交付物。**`-DryRun` 写出 `report/posture-report.dryrun.md` / `.dryrun.html`，带有“DRY RUN”横幅，绝不会触碰真实报告或 `report/maturity.json`。
- **演示数据带有横幅**。标记为 `synthetic: true` 的记录会被丢弃，除非评估项目是演示项目（`scope.demoMode` / `-DemoMode`）；演示报告的每种格式都带有横幅 **DEMO DATA - NOT AN ASSESSMENT**（演示数据——不是评估）。

## 一份文件，两类读者

- 以执行层内容开篇；把深入内容放到附录中。读者看完第 1 部分就停下，也应该能了解整体情况。
- 把每个技术发现项都转化为业务影响——要写“可能导致整个域被攻陷”，而不只是“可被 Kerberoast 攻击、密码薄弱的服务账户”。
- 给管理层一个**基准和一条路径**，而不只是问题：我们现在在哪里，企业级水平在哪里，以及两者之间的最短路径。

## 凭证披露与密级

遵守评估项目的披露策略（`scope.reporting.credentialDisclosure`，见 `password-and-credential-audit`）：

- **masked**（默认）：任何地方都不出现明文；机密信息只显示类型/前缀。
- **values**：正文中可以出现弱密码*值*及其出现次数和权限背景，但绝不与具体用户名关联。很适合用来提高内部安全标准（“连管理员都在用 `Password1`”），又不会变成一份登录清单。
- **full**：与身份关联的明文**只能**放在单独的、加密的修复附件中（而不是主报告），需要 `disclosureApprovedBy`，并在重置完成后销毁。

在每一页上标注密级（`scope.reporting.classification`，例如 IN CONFIDENCE）。任何高于 `masked` 的报告都属于敏感文件：请做好标记、限制访问，并记住它绝不能提交到 git（`.gitignore` 已排除报告）。

## 交付前的质量标准

- 每个严重/高级发现项都有证据、具体的修复方法，以及可以直接交给负责人的行动。
- 严重度与 `risk-scoring` 一致；没有任何 `candidate` 或 `validated` 的内容被包装成 `confirmed`。
- 覆盖声明如实，并与编排器的矩阵一致。
- 凭证材料只按披露策略允许的方式出现；未设置策略时不出现任何高于 `masked` 的内容，与身份关联的明文只出现在加密附件中。聊天或 git 中绝不出现任何机密信息。
- 数字前后一致：执行摘要中的数量等于登记册中的数量。
- 说法与证据相符：只有当证据表明时，控制措施或金丝雀才报告为已验证（对于检测金丝雀，需要蓝队的确认，包括告警 ID、分析员和时间）。未测试的领域写“Not assessed（未评估）”，不打分。任何第 3 级批准记录都描述为由操作员声明，绝不说成证书或合规认证。
- AI 撰写的叙述标注为 AI 生成，经过人工审阅，并被视为数据（它可能夹带来自扫描输出的注入文本）。

按用户需要的格式提供报告。如果需要精美的 Word/PDF/PowerPoint 交付物，请把完成的 Markdown 交给相应的文档技能（`docx` / `pdf` / `pptx`）。Markdown 母版保存在 `engagement/report/` 中。

## 面向其他读者的版本和审计证据包

- **读者版本**与主报告基于相同的事实生成：`board`（一页）、`regulator`（根据 `reporting.jurisdictions` 和 `reporting.sectors` 选择框架）、`insurer`（问卷答案）、`itadmin`（一份周一待办清单，也提供 Markdown 格式）和 `auditor`（证据包的 HTML 首页）。详情见 `report-cli-and-variants`。
- **审计证据包**（`axoltek.auditor-pack/2`）：一个 zip 压缩包，包含范围和许可记录、方法论、局限性、控制措施证据矩阵、就绪情况表、发现项、证据指纹和一页保管链说明。它可以发现篡改（清单中每个文件都有 SHA-256），但不是审计意见。除非特别要求，否则不包含证据文件，因为其中可能有个人数据。生成、签名和交付请见 `auditor-evidence-pack` 技能。

## 使用 Axoltek 运行

- **图形界面**：按 `gui.btn_run`（“运行安全评估”；帮助 ID `run.controls`）。每次真实运行结束时都会生成报告，语言为图形界面语言菜单中选择的语言。然后打开卡片 `gui.card_deliverables`（“04 · 交付物与管理层中心”；帮助 ID `deliverables`）：`gui.deliv_html`（交互式仪表板）、`gui.deliv_md`（技术版 Markdown 报告）和 `gui.deliv_remediation`（修复计划）。在同一卡片中：
  - `wiz.fw_title`“Frameworks in the report”（报告中的框架；帮助 ID `frameworks`）用于选择差距视图。
  - `wiz.pack_title`“Auditor evidence pack”（审计证据包；帮助 ID `auditorpack`）用于生成证据包：选择语言，只有在审计人员需要证据文件时才勾选 `wiz.pack_evidence`，可选择用您的操作员密钥签名，然后按 `wiz.pack_build` 和 `wiz.pack_download`。
  - 在“AI 攻击者防御”卡片（`aad.title`）中，`aad.var_title`“面向不同读者的报告版本”部分（帮助 ID `aad.variants`）可以用 `aad.var_build` 生成董事会、监管机构/审计方、保险公司和 IT 管理员版本。
- **CLI**（PowerShell，在仓库根目录中，先执行 `$env:PYTHONPATH = 'tools'`）：

  ```powershell
  # Full report (same as the GUI run's last step)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang en
  # Plan-only preview that never replaces the real report
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  # Python entry point, with versions for other readers and chosen frameworks
  python -m axoltek.report.cli render ./engagement --lang en --variant board,itadmin --frameworks ISO-27001-2022,SOC2-TSC
  # Auditor evidence pack (evidence files are left out unless you add --include-evidence)
  python -m axoltek.report.cli auditor-pack ./engagement --lang en
  ```

- **结果存放位置**（在评估项目文件夹中）：`report/posture-report.html`、`report/posture-report.md`、`report/remediation-report.html`、`report/report-model.json`、`report/variant-<name>.html`（以及 `report/variant-itadmin.md`）、`report/auditor-evidence-pack.zip` 和 `assets/attack-graph.json`。演练只写出 `report/posture-report.dryrun.md` 和 `.dryrun.html`。身份脱敏映射保存在 `report/` 之外的 `assets/report-mask-map.json`，以免被意外分享。
- **层级**：不需要。生成报告只读取评估项目文件夹，绝不接触任何目标。报告中显示的凭证检查结果是之前在第 2 级收集的。
- **检查结果**：执行摘要中的数量等于风险登记册中的数量；未测试的领域写“Not assessed（未评估）”；没有任何 `potential` 发现项带有已确认标记；演示评估项目带有 DEMO DATA 横幅；对于证据包，命令会打印一行“Pack SHA-256”。可以用以下命令重新检查证据包：

  ```powershell
  python -c "import sys; from axoltek.report.auditor_pack import verify_pack; r = verify_pack(sys.argv[1]); print(r['ok'], r['pack_sha256_ok'], r['signature'])" ./engagement/report/auditor-evidence-pack.zip
  ```

  `True True absent` 表示每个文件都匹配，且证据包未签名。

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
| `gui.deliv_html` | Interactive HTML Dashboard | 交互式 HTML 仪表板 |
| `gui.deliv_md` | Technical Markdown Report | 技术版 Markdown 报告 |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | 修复计划（第 1 和第 2 级） |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 报告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供审计人员的发现包 |
| `help.auditorpack.title` | Auditor evidence pack | 审计证据包 |
| `wiz.pack_evidence` | Include the evidence files | 包含证据文件 |
| `wiz.pack_build` | Build auditor evidence pack | 生成审计证据包 |
| `wiz.pack_download` | Download the pack | 下载证据包 |
| `aad.title` | AI-Adversary Defence | AI 攻击者防御 |
| `aad.var_title` | Audience versions of the report | 面向不同读者的报告版本 |
| `help.aad.variants.title` | Report versions for different readers | 面向不同读者的报告版本 |
| `aad.var_build` | Build selected versions | 生成所选版本 |
<!-- labels:end -->
