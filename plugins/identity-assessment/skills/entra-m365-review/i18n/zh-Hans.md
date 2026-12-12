<!-- translation: lang=zh-Hans source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Entra ID / M365 审查

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

云身份是现代租户中皇冠上的明珠：Entra ID 负责为邮箱、文件以及单点登录背后的每个 SaaS 应用提供访问。一个常驻的全局管理员、一条没有防护的旧式身份验证路径，或者一个非法的 OAuth 授权，都可能悄悄地控制整个租户。本审查以防御视角找出这些缺口，并为每一个缺口配上修复方法。

**前提条件**：已通过范围检查，目标租户已列在 `engagement/scope.md` 中，并且您在 `safety-ruleset` 的约束下操作。使用最小权限的读取者角色，通过 Microsoft Graph 和管理门户进行只读审查属于第 1 级（自主）。任何策略更改、角色激活或凭证/MFA 测试都属于第 2 级（需要人的明确批准、避免触发账户锁定，并优先使用只读证明）。破坏性操作、DoS 或数据外泄在任何层级都属于禁止事项。混合租户会与本地环境相互影响——请与 `active-directory-review` 配合使用。

## 特权角色与条件访问

- 审查特权角色分配：统计全局管理员数量（目标是一小组具名人员），并检查角色是**常驻**的，还是通过 PIM 设为**符合条件**并带有批准和激活限制。修复：把常驻管理员改为符合条件/即时授权，激活时要求 MFA，保持两到四名全局管理员。
- 评估条件访问的覆盖缺口：所有地方都要求 MFA（而不只是部分应用）、阻止旧式身份验证、设备合规 / 受管设备要求、基于风险的登录策略，并且没有意外的“所有用户”排除项。修复：处理仅报告模式或未分配的策略；核实没有覆盖漏洞。
- 确认使用的是安全默认值还是自定义条件访问——两者都没有的租户处于暴露状态。修复：如果不使用自定义条件访问，请启用安全默认值。

## 身份验证方法、紧急访问账户与旧式身份验证

- 审查已注册的 MFA/无密码方法；推动使用防钓鱼方式（FIDO2/通行密钥、Windows Hello、基于证书的身份验证），减少使用短信/语音。修复：把身份验证方法策略设置为优先使用防钓鱼因素。
- 核实存在紧急访问（break-glass）账户，它们被排除在可能将其锁定的条件访问策略之外，使用长而唯一的凭证，并且受到监控。修复：设置两个仅限云端的紧急访问账户，并在使用时发出告警。
- 检测旧式身份验证协议（IMAP/POP/SMTP AUTH、较旧的 Office）。它们会绕过 MFA。修复：通过条件访问阻止旧式身份验证，并禁用这些协议。

## 来宾、应用、同意与混合同步

- 审查来宾/外部（B2B）访问和跨租户设置——过宽的来宾邀请权限和过期的来宾。修复：限制谁可以邀请，审查外部协作设置，让过期来宾失效。
- 审查应用注册和服务主体，以及 OAuth 同意授权中的非法同意风险（权限过高或未经验证、带有委派/应用权限的应用）。修复：对高风险权限范围要求管理员同意，限制用户同意。
- 审查 Entra Connect / 云同步的暴露情况：同步服务器是第 0 层资产；检查使用的是密码哈希同步还是直通身份验证，并确认本地管理员无法借此转入云端。修复：加固同步主机，并按第 0 层资产加以保护。

团队在授权下运行的只读工具仅作示例：Microsoft Secure Score、Maester、ScubaGear（CISA SCuBA 基线）以及 Graph 只读查询。记录工具和版本。实际激活角色或测试凭证属于第 2 级。

## 记录发现项

按 `risk-scoring` 的格式把每一项写入 `engagement/findings/`：问题是什么、在哪里（屏蔽后的账户/应用标识）、证据（门户/Graph 输出或工具 ID 加上您的说明）、业务影响、修复方法（具体的设置）以及框架参考（Essential Eight“多因素身份验证”和“限制管理权限”、CIS Controls 5 和 6、NZISM、NZ PSR、NIST CSF 2.0 保护/检测职能）。新西兰机构还应与相关的 M365 加固基线保持一致。按 `safety-ruleset` 处理任何发现的凭证：屏蔽，绝不粘贴。

## 使用 Axoltek 运行

请如实向用户说明覆盖范围：**目前本审查的大部分内容仅为方法论**。Axoltek 目前还不会读取条件访问、PIM、身份验证方法、来宾、OAuth 同意授权、旧式身份验证登录、紧急访问账户或 Entra Connect 设置。请使用上面提到的只读工具手动完成这些检查，并自行把它们记录为发现项。

**Axoltek 会自动完成的内容（第 2 级，只读）**。当评估范围中授权了 Microsoft Entra / Azure 并提供了读取者信息时，云采集器（`axoltek.cloud.cloud_posture`）会在第 2 级运行的阶段 5 中运行。它会：

- 运行一次只读探测，确认读取者访问可用；只有在相关信号可用时，才应用两条入门规则（既没有安全默认值也没有条件访问 MFA；全局管理员超过五名）；
- 通过 Resource Graph 和 Defender for Cloud 读取 Azure 订阅资源（例如存储共享密钥访问、Web 应用基本发布凭证、开放的管理端口）；
- 把“Entra ID sign-in and audit logs exported by a diagnostic setting”（通过诊断设置导出的 Entra ID 登录和审计日志，`D0-ENTRA-DIAG-SETTINGS`）记录为**未评估**，因为只读允许列表无法读取它。请在 Entra 管理中心中检查。

采集器使用 Azure CLI（`az`）。请确保已安装 `az`，并由操作员在自己的终端中，以仅有读取者角色的身份登录到已授权的租户。

**凭证不进入聊天**。应用注册的客户端密码只在图形界面中输入。它只传给本次运行使用，绝不保存。**绝不要让用户在聊天中输入机密、密码或令牌**，也绝不要把它们放到命令行上。如果用户开始分享这类信息，请阻止他们，并引导他们使用图形界面的输入字段。

**图形界面路径**（`python tools/gui_server.py`，或 `easy-gui.bat` / `easy-gui.sh`）：

1. 卡片 `gui.card_scope`（“01 · 范围与评估项目”，帮助 `scope`）：设置并授权评估项目（`gui.btn_apply_auth`“应用授权”，帮助 `scope.authorize`）。
2. 卡片 `wiz.cw_title`（“查看您的电脑内部（凭证检查）”，帮助 `cred.wizard`）：如果没有出现 `gui.env_cloud_detected`（“检测到云 / 混合环境”，帮助 `cloud.cloud`），请展开 `gui.env_more_summary`（“我的环境还包括……”，帮助 `cloud.manual`），并勾选 `gui.env_opt_entra`（“Microsoft Entra / Azure”）。勾选“Authorize read-only discovery of Microsoft Entra / Azure”（授权对 Microsoft Entra / Azure 进行只读发现），并为一个**仅有读取者权限**的应用注册填写 Azure Client ID、Azure Tenant ID 和 Azure Client Secret。
3. 卡片 `gui.card_tier`（“02 · 执行层级与治理”，帮助 `tier`）：选择第 2 级。
4. 按 `gui.btn_run`（“运行安全评估”），并查看卡片 `gui.card_deliverables`（帮助 `deliverables`）。

对于混合租户，还要运行 `active-directory-review`；Entra Connect 服务器是第 0 层资产。

**CLI**（在 `tools` 文件夹中运行，因为 Python 模块没有作为软件包安装，所以评估项目文件夹位于上一级；只有在第 2 级及以上、租户已在 `scope.json` 的 `credentialedScope.cloudTenants` 下获得授权，并且进程环境中存在读取者信息（由图形界面为单次运行设置）时才会运行）：

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

（最后一条命令用与身份相关的框架视图重新生成报告。）

如果没有读取者信息，该模块会输出一条“skipped”（已跳过）提示，并且不写入任何内容。这是安全且预期的行为。

**输出存放位置**（在评估项目文件夹内）：

| 文件 | 内容 |
|---|---|
| `assets/cloud-tenant-posture.json` | 规范化的控制平面结果，带有来源标记 |
| `findings/F-CLOUD-*.md` | 在有相关信号时生成的入门身份规则（基线 MFA、全局管理员数量） |
| `findings/F-CPOST-*.md` | Azure 控制平面发现项 |
| `findings/telemetry-prereqs.json` | 日志前提条件，包括未评估的 Entra 诊断设置 |
| `report/posture-report.html` | 报告，包含框架缺口视图 |

**已确认与潜在**。从租户读取的设置是已确认的事实。采集器无法读取的检查属于“未评估”，绝不是“已通过”。您添加的手动发现项必须写明证据是由哪个工具及哪个版本产生的。

**框架与证据**。在 `wiz.fw_title`（“报告中的框架”，帮助 `frameworks`）中选择框架。在 `wiz.pack_title`（“审计证据包”，帮助 `auditorpack`）中生成交给审计人员的材料，或者在 `tools` 文件夹中运行 `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`。

**如何检查结果**。打开 `assets/cloud-tenant-posture.json`，确认 Entra/Azure 租户已出现且没有错误说明。如果运行日志显示“no authorized cloud tenants in scope”（范围内没有已授权的云租户）或“no credentials in environment”（环境中没有凭证），请修正授权或读取者信息后重新运行。

## 安全护栏

- 默认使用最小权限的读取者进行只读审查；审查期间绝不更改条件访问策略、角色或租户设置。
- 没有第 2 级批准和避免账户锁定的计划，不得进行凭证或 MFA 测试，也不得进行密码喷洒（遵守智能锁定；限速）。
- 绝不外泄租户数据或令牌。在 `activity-log.md` 中记录每一项操作；拿不准的步骤通过 `engagement-orchestrator` 上报。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `gui.btn_apply_auth` | Apply Authorization | 应用授权 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 查看您的电脑内部（凭证检查） |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | 检测到云 / 混合环境 |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 我的环境还包括……（如未自动检测，请手动展开） |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供审计人员的发现包 |
<!-- labels:end -->
