<!-- translation: lang=zh-Hans source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 非人类身份（NHI）与 OAuth 同意态势审查

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

在现代的《财富》500 强企业和中型企业中，非人类身份（服务账户、Entra 应用注册、AWS IAM 角色、Kubernetes 服务账户、CI/CD 令牌以及 OAuth 集成）的数量是员工人数的 10 到 50 倍。由于 NHI 无法使用交互式 MFA，并且很少轮换凭证，它们已成为云和混合环境入侵事件中最主要的持久化和权限提升途径（例如 Midnight Blizzard 和 Scattered Spider 的攻击活动）。

**前提条件**：已通过 `scope-and-authorization`，并在 `safety-ruleset` 的约束下操作。

## 第 1 级——自主、只读的 NHI 与 OAuth 清点
1. **Entra ID / M365 和 Google Workspace 的 OAuth 应用同意授权：**
   - 枚举所有企业应用（`ServicePrincipal`）和 `OAuth2PermissionGrants`。
   - 标记授予未经验证的发布者或第三方发布者的高风险委派权限或应用权限：`Mail.ReadWrite`、`Mail.Send`、`Files.ReadWrite.All`、`Directory.ReadWrite.All`、`RoleManagement.ReadWrite.Directory` 和 `AppRoleAssignment.ReadWrite.All`。
   - 确认**用户同意**是否已禁用，或者是否只限于经过验证的发布者并需经管理员工作流批准（`CIS M365 5.1.5`）。
2. **服务主体和应用注册的凭证卫生：**
   - 找出持有有效期超过 365 天的有效密码凭证（客户端密码）或证书的应用注册和服务主体，或者持有多个相互重叠、从不轮换的机密的情况。
   - 标记任何被分配了第 0 层目录角色（`Global Administrator`、`Application Administrator`、`Cloud Application Administrator`、`Privileged Role Administrator`）的服务主体。
3. **本地 AD 服务账户：**
   - 找出被当作服务账户使用的交互式用户账户（设置了 `servicePrincipalName` + `DONT_EXPIRE_PASSWORD`）。建议迁移到**组托管服务账户（gMSA）** 或**委派托管服务账户（dMSA）**。
4. **云工作负载身份联合（AWS / Azure / GCP）：**
   - 审计静态 IAM 用户访问密钥（`AKIA...`）、GCP 服务账户 JSON 密钥和 Azure 存储账户密钥。建议为 GitHub Actions、GitLab CI 以及 AKS/EKS/GKE Pod 改用短期有效的 **OIDC 工作负载身份联合**来替代静态机密。

## 第 2 级——经操作员批准的令牌与权限范围验证
需要操作员在 `approvals.json` 中明确批准：
1. **休眠和权限过高的 NHI 验证：**
   - 将登录和活动日志（Entra 服务主体登录、AWS IAM Access Advisor、GCP Policy Analyzer）与已授予的权限进行关联，找出未使用的高权限授权，以便撤销。

## 第 3 级——严格限制的身份威胁检测（ITDR）验证
需要管理员 + CISO 双重签批、通知 SOC，并在变更窗口内进行：
1. **OAuth 同意与令牌重放告警验证：**
   - 在非生产/金丝雀租户中注册一个无害的测试应用，或者模拟一次来自意外 ASN 的异常服务主体令牌请求，以验证 Microsoft Defender for Cloud Apps / SIEM 会立即触发高严重性告警（`MITRE T1528`、`T1098.001`）。

## 框架参考
- **MITRE ATT&CK：**`T1528`（窃取应用访问令牌）、`T1550.001`（使用替代身份验证材料：应用访问令牌）、`T1098.001`（额外的云凭证）
- **OWASP Non-Human Identities Top 10（2025）**：NHI1（离职处理不当）、NHI2（机密泄露）、NHI3（存在漏洞的第三方 NHI）、NHI5（权限过高的 NHI）
- **CIS Controls v8 与 CISA SCuBA**：Control 5.2、5.3、6.8；CISA MS.AAD.5.1v1

## 使用 Axoltek 运行

请如实向用户说明覆盖范围。Axoltek 目前只会自动完成本审查中的本地部分。**服务主体、应用注册、客户端密码、OAuth 同意授权、Google Workspace、云访问密钥和工作负载联合仅为方法论**：请用只读工具手动审查，并自行记录发现项。

**已自动化的内容。**

- **第 1 级，只读**：每次完整运行的阶段 3b（`tools/Invoke-ExpandedDiscovery.ps1`，模块 2）会统计带有 SPN 的用户账户（应当改为 gMSA 或 dMSA 的服务账户）以及 gMSA 的数量。这需要评估电脑已加入域，并且该域列在 `engagement/scope.json` 的 `identityScope.adDomains` 下。参见 `active-directory-review`。
- **第 2 级，`T2-NHI-OAUTH-01`**：复用上述目录证据。它不会发送任何新内容。`GAP_CONFIRMED` 表示存在带有 SPN 的用户账户；`CONTROL_VERIFIED` 表示没有发现此类账户——**仅针对这一项检查**。它的摘要会说明服务主体和 OAuth 同意授权没有被评估；请在报告中重申这一点。
- **第 3 级，`T3-NHI-CANARY-01`**：只是一份计划，记录为 `NOT_EXECUTED`；不会发送任何内容。由操作员在批准的变更窗口内执行金丝雀工作负载身份登录，然后记录 SIEM 的反应（参见下面的 CLI）。
- **代码和配置中的机密**：仓库中泄露的密钥和客户端密码，请参见 `secrets-and-exposure-scanning`。

**机密不进入聊天**。绝不要让用户在聊天中输入客户端密码、访问密钥、令牌或密码，也绝不要把它们放到命令行上。只记录机密的 ID、所有者和到期日期，并按 `safety-ruleset` 进行屏蔽。

**图形界面路径**（`python tools/gui_server.py`，或 `easy-gui.bat` / `easy-gui.sh`）：

1. 卡片 `gui.card_scope`（“01 · 范围与评估项目”，帮助 `scope`）：设置并授权评估项目（`gui.btn_apply_auth`“应用授权”，帮助 `scope.authorize`）。
2. 卡片 `gui.card_tier`（“02 · 执行层级与治理”，帮助 `tier`）：选择第 2 级，并在 `gui.legend_t2`（帮助 `tier.tasks`）下勾选 `T2-NHI-OAUTH-01`。对于第 3 级，双重批准位于 `gui.tier3_heading`（帮助 `tier.tier3`）之下，可以在那里勾选 `T3-NHI-CANARY-01`。
3. 按 `gui.btn_run`（“运行安全评估”），并查看卡片 `gui.card_deliverables`（帮助 `deliverables`）。

**CLI**（在仓库根目录下）：

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

（第一条：带有已批准 NHI 任务的第 2 级运行，批准参数只能由批准人本人输入；第二条：操作员手动执行第 3 级金丝雀之后，记录 SIEM 结果；第三条：如果没有触发告警，则使用这一条。）

Python 模块在 `tools` 文件夹中运行（它们没有作为软件包安装），因此评估项目文件夹位于上一级：

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

（这条命令用框架视图重新生成报告。）

除非先运行了第 3 级任务，否则证明记录会被拒绝；已有的证明记录绝不会被悄悄覆盖。

**输出存放位置**（在评估项目文件夹内）：

| 文件 | 内容 |
|---|---|
| `assets/ad-identity-posture.json` | 带有 SPN 的用户账户以及 gMSA 数量 |
| `assets/tier23-validation-results.json` | `T2-NHI-OAUTH-01` 和 `T3-NHI-CANARY-01` 的结果和证明记录 |
| `findings/F-*.md` | “Service accounts use SPN-bearing user accounts instead of gMSA”（服务账户使用带 SPN 的用户账户而不是 gMSA）以及相关的身份发现项 |
| `report/posture-report.html` | 报告 |

**已确认与潜在**。用户账户上存在 SPN 是已确认的事实；除非经批准的测试证明了这一点，否则无法知道其密码是否很弱。`TELEMETRY_VERIFIED` 只能来自操作员的证明记录，绝不能单凭一次探测得出。

**框架与证据**。在 `wiz.fw_title`（“报告中的框架”，帮助 `frameworks`）中选择框架，并在 `wiz.pack_title`（“审计证据包”，帮助 `auditorpack`）中生成交给审计人员的材料，或者在 `tools` 文件夹中运行 `python -m axoltek.report.cli auditor-pack ../engagement`。

**如何检查结果**。在 `assets/tier23-validation-results.json` 中找到 `T2-NHI-OAUTH-01`。如果它的结果是 `NOT_EXECUTED`，说明目录没有被读取：请修正 `identityScope.adDomains` 后重新运行。请确保报告清楚地说明哪些 NHI 领域是手动审查的，哪些完全没有审查。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `gui.btn_apply_auth` | Apply Authorization | 应用授权 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您批准的第 2 级任务（默认均未批准） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | 第 3 级双重批准治理与审计记录 |
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供审计人员的发现包 |
<!-- labels:end -->
