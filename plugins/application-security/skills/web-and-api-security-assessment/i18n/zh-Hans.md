<!-- translation: lang=zh-Hans source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Web 与 API 安全评估

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

Web 应用和 API 是机构暴露最多的攻击面；对于数据和地理空间类组织而言，API *本身就是*产品——批量数据端点、地图/瓦片服务和集成数据源，比任何单个用户界面的风险都大。本技能针对攻击者真正使用的各类漏洞测试自有的应用和服务，然后把每个缺口交给修复环节。这是经授权的内部测试，而不是投机性的入侵。

**前提条件**：已通过范围检查，范围内的应用/API 及其环境（优先选择与生产环境一致的测试/预发布环境）已列在 `engagement/scope.md` 中，并且您在 `safety-ruleset` 的约束下操作。被动审查、爬取、TLS 检查和安全模式的 DAST 属于第 1 级。对线上应用进行主动模糊测试/注入属于第 2 级（需人工批准）——优先使用非破坏性的只读证明；绝不提交破坏性载荷，也绝不外泄数据。拒绝服务和破坏性操作在任何层级都被禁止。

## 设计评估

1. **先绘制映射**。遵循 OWASP WSTG：枚举端点、方法、参数、认证流程和角色。对于 API，获取 OpenAPI/Swagger 规范和 GraphQL schema；没有测试过的端点，恰恰就是会被攻破的那些。
2. **同时测试已登录和未登录的情况**。先以未登录身份运行，看看匿名攻击者能访问到什么；再用跨角色的最小权限测试账户登录后测试，暴露访问控制缺陷（低权限用户访问到高权限数据）。
3. **覆盖各项 Top 10**。OWASP Top 10——注入、失效的访问控制、安全配置错误、SSRF、加密失败。OWASP API Security Top 10——尤其是 BOLA/失效的对象级授权（换一个对象 ID，确认是否返回了另一个租户的记录）、失效的认证，以及失效的对象属性级授权。
4. **检查 TLS 和业务逻辑**。验证 TLS 版本、密码套件、证书链和 HSTS。然后测试工具发现不了的逻辑缺陷：绕过工作流程、批量赋值，以及在数据导出端点上滥用速率限制和配额。

## 工具（由团队运行，仅作示例）

OWASP ZAP（爬取 + 安全模式主动扫描）、Nikto（服务器错误配置）、nuclei（模板化检查）和 testssl.sh（TLS 安全状况）。Burp Suite 是商业软件——依赖它之前请先确认许可。为报告记录工具、版本和规则集/模板日期。请过滤噪声；扫描器的输出只是一份线索清单，而不是发现项。

## 记录发现项

按 `risk-scoring` 的格式把每一项写入 `engagement/findings/`：问题是什么、在哪里（已脱敏的端点/主机）、证据（请求/响应摘录，其中的敏感数据已屏蔽，并附上您的验证说明）、业务影响、修复方法（具体的控制措施——参数化查询、对象级授权检查、标头/配置更改）以及框架参考——OWASP Top 10 和 API Security Top 10 编号、OWASP WSTG 测试编号、CIS Controls v8（16 应用软件安全）、NZISM、NIST CSF 2.0。按根本原因去重；未经核实的命中标记为 `candidate`（可能），直到得到确认。

## 安全护栏

- 主动注入/模糊测试属于第 2 级——请暂停等待批准，优先使用测试/预发布环境，并以只读方式证明（读取一条记录，不要修改或导出整张表）。
- 绝不提交破坏性载荷（DROP、批量 DELETE、针对真实用户的存储型 XSS），也绝不为了展示发现项而外泄数据（被禁止）。
- 留意性能下降；如果应用吃力，请降低强度。在 `activity-log.md` 中记录每次测试会话。
- 范围来自 `asset-discovery`，基础设施问题与 `vulnerability-scanning` 协调，通过 `risk-scoring` 评分，向 `engagement-orchestrator` 汇报，并通过 `tool-installer` 安装工具。

## 使用 Axoltek 运行

**层级**：内置的 Web 检查是对每个在 Web 或 TLS 端口上有响应的范围内主机进行的 nuclei 暴露扫描。默认情况下它属于第 1 级并自动运行，范围保护始终会去掉 `dos`、`intrusive`、`fuzz` 和 `brute` 模板标签，并拒绝会发送漏洞利用载荷的模板。运行器也可以改为把它作为第 2 级任务排队（在 `tools/runner/run-engagement.ps1` 上使用 `-NucleiTier 2`），每台主机一个 `T2-NUCLEI-<host>` 任务，只有在有人批准后才会运行。`T2-APPSEC-SCAN-01` 是第 2 级汇总任务：它统计 nuclei 的发现。它不会运行 ZAP、Nikto 或任何认证测试。认证 DAST、业务逻辑测试和 BOLA/IDOR 检查**仅为方法论**；Axoltek 没有针对它们的内置自动化。

**图形界面路径**：填写“01 · 范围与评估项目”卡片（`gui.card_scope`，帮助 ID `scope`），然后按“运行安全评估”（`gui.btn_run`，帮助 ID `run.controls`）。第 1 级 Web 扫描是正常评估的一部分。对于第 2 级汇总任务：在“02 · 执行层级与治理”卡片（标签键 `gui.card_tier`，帮助 ID `tier`）中选择“受控主动验证”（`gui.tier2_desc`），然后在“您批准的第 2 级任务（默认均未批准）”（`gui.legend_t2`，帮助 ID `tier.tasks`）下勾选 `T2-APPSEC-SCAN-01`。按“运行安全评估”（`gui.btn_run`，帮助 ID `run.controls`）。

**CLI：**`tools/easy-run.ps1` 运行同样的评估。对于第 2 级，请加上 `-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`。
可以通过范围保护检查 TLS 安全状况（第 1 级）：
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`。
加上 `--phone-out` 会把它提升为第 2 级（它会联系第三方 CRL/OCSP 服务器）。`-ToolArgs --phone-out` 需要 `-Tier 2 -TaskId <task id>`，并且 `<engagement>/approvals.json` 中要有该任务的批准。缺少这些时，范围保护会拒绝运行。公共（面向互联网的）目标需要先有所有权记录（`tools/Test-Ownership.ps1`）。

**结果存放位置**：nuclei 输出在 `evidence/nuclei_<host>.jsonl`；testssl.sh JSON 在 `evidence/defensive/testssl.sh/`；第 2 级结果在 `assets/tier23-validation-results.json`；发现项在 `findings/`；报告在 `report/posture-report.html`。添加证据后，请重新生成发现项和报告：先运行 `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`，再运行 `tools/build-report.ps1 -EngagementDir <engagement>`。

**关于通过范围保护运行的工具结果（已知缺口）**。范围保护会把每个工具的 JSON 保存在 `evidence/defensive/<tool>/` 下，但 `tools/ConvertTo-Findings.ps1` 目前只从 `evidence/` 的顶层读取工具 JSON，而且只读取文件名中包含工具名称的文件（例如 `evidence/gitleaks-repo.json`、`evidence/trivy-image.json`、`evidence/osv-scanner.json`、`evidence/testssl-host.json`）。在这个问题修复之前，请把文件复制到上一级目录，文件名中保留工具名称，然后重新生成发现项和报告。请告诉用户您做了这一步，不要隐瞒。要复制，不要移动。`evidence/defensive/<tool>/` 下的原始文件仍是记入清单的证据。请在 `activity-log.md` 中记录这份副本及其 SHA-256（`Get-FileHash`）。

**如何检查**：报告中的每个 Web 发现项都会写明其 nuclei 模板或 testssl 检查项。扫描器命中一开始都标记为 `candidate`；在称其为已确认之前，请逐一手动确认（发送一次只读请求）。如果没有任何主机暴露 Web 端口，报告会说明 Web 扫描没有运行。这意味着“未评估”，而不是“安全”。请如实告诉用户。
`T2-APPSEC-SCAN-01` 的 `CONTROL_VERIFIED` 结果只表示在所有 `evidence/nuclei_*.jsonl` 中都没有找到 nuclei 记录行。当 nuclei 根本没有运行时，它也会显示同样的结果，而且它统计的是每台主机的文件，而不只是目标主机的。在称某台主机已验证之前，请确认该主机的 `evidence/nuclei_<host>.jsonl` 确实存在。如果不存在，请把该主机报告为未评估。

要把发现项对应到 ISO 27001、SOC 2、PCI DSS 或某部隐私法规，请在“04 · 交付物与管理层中心”卡片（`gui.card_deliverables`，帮助 ID `deliverables`）中使用“Frameworks in the report”（报告中的框架；`wiz.fw_title`，帮助 ID `frameworks`）。如需提供给审计人员，请生成“Auditor evidence pack”（审计证据包；`wiz.pack_title`，帮助 ID `auditorpack`），或在 `tools` 文件夹中运行 `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`。这种对应关系仅供参考，切勿把它描述为认证或合规。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 运行、紧急停止与重新开始 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 执行层级 |
| `gui.tier2_desc` | Controlled Active Validation | 受控主动验证 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您批准的第 2 级任务（默认均未批准） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | 第 2 级 / 第 3 级任务批准 |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 报告中的框架 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付物（报告） |
| `wiz.pack_title` | Findings pack for an auditor | 供审计人员的发现包 |
| `help.auditorpack.title` | Auditor evidence pack | 审计证据包 |
<!-- labels:end -->
