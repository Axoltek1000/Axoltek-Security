<!-- translation: lang=zh-Hans source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Active Directory 审查

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

Active Directory 是皇冠上的明珠：它负责对用户进行身份验证，并授予其他一切系统都信任的权限。一个权限过高的账户或一条配置错误的 ACL，就可能把整个域拱手交给攻击者。本审查以防御视角找出这些路径，并为每一条路径配上修复方法，抢在任何恶意者之前发现它们。

**前提条件**：已通过范围检查，目标域/林已列在 `engagement/scope.md` 中，并且您在 `safety-ruleset` 的约束下操作。使用最小权限账户进行只读枚举属于第 1 级（自主）。任何凭证测试、密码喷洒或实际的权限提升验证都属于第 2 级（需要人的明确批准、避免触发账户锁定，并优先使用只读证明）。破坏性操作、DoS 或数据外泄在任何层级都属于禁止事项。如需主机层面的上下文，请与 `internal-network-pentest` 协调。

## 特权组和管理员分层卫生

- 枚举 Domain Admins、Enterprise Admins、Schema Admins、Administrators 以及 Account/Backup Operators 的成员。标记多余的、休眠的以及可以降权的个人账户。修复：让第 0 层组保持几乎为空，并采用即时授权。
- 追查嵌套组——嵌套在 Domain Admins 中的一个看似无害的组，就是一条隐藏路径。
- 检查管理员分层：第 0 层（域/DC 控制）管理员必须使用专用账户和**干净的来源**（特权访问工作站），绝不登录可能被窃取凭证的第 1/2 层主机。修复：强制执行登录限制和身份验证策略孤岛（authentication policy silos）。

## 账户、服务账户和 Kerberos 暴露

- 找出过期/休眠账户（超过 90 天未登录）、已禁用但仍有特权的账户，以及孤立账户（没有所有者/已离职人员的账户）。修复：先禁用，再删除。
- 审查服务账户：带有 SPN 的账户可被 Kerberoast 攻击，设置了“不要求预身份验证”的账户可被 AS-REP roast 攻击。这些账户上的弱密码或旧密码才是真正的风险。修复：使用组托管服务账户（gMSA）、长随机密码，并删除不必要的 SPN / 预身份验证豁免。
- 委派：标记**无约束**委派（风险最高），审查约束委派和基于资源的约束委派（RBCD）的目标是否过宽。修复：移除无约束委派；把第 0 层账户标记为敏感/不可委派。

## ACL、GPO 和本地管理员

- 查找特权用户、组和 OU 上危险的对象 ACL（GenericAll/WriteDACL/WriteOwner），它们会让低权限账户改写权限——这是一条常见而隐蔽的提权路径。修复：重置为最小权限，审计 AdminSDHolder。
- 审查 GPO 安全：谁可以编辑已链接的 GPO，以及推送弱设置或密码的 GPO。修复：限制编辑权限，移除嵌入的机密。
- 确认 LAPS（或 Windows LAPS）为每台主机随机生成本地管理员密码，并且读取权限受到限制。修复：部署 LAPS；消除共享的本地管理员密码。

请在“错误配置与修复”的层面描述提权路径，而不是写成武器化的工具。团队在授权下运行的只读图分析/配置工具仅作示例：BloodHound/SharpHound 用于绘制攻击路径图，PingCastle 和 Purple Knight 用于带评分的态势检查。记录工具和版本。通过实际提权来验证路径属于第 2 级。

## 记录发现项

按 `risk-scoring` 的格式把每一项写入 `engagement/findings/`：问题是什么、在哪里（屏蔽后的账户/主机数量）、证据（枚举输出或工具 ID 加上您的说明）、业务影响、修复方法（具体的配置更改）以及框架参考（Essential Eight“限制管理权限”和“多因素身份验证”、CIS Controls 5 和 6、NZISM 访问控制、NZ PSR、NIST CSF 2.0 保护职能）。按 `safety-ruleset` 处理任何发现的凭证：屏蔽，绝不粘贴。

## 使用 Axoltek 运行

Axoltek 会自动完成本审查的一部分。请直接告诉用户哪些已覆盖、哪些没有。

**自动运行的内容（第 1 级，只读）**。每次完整运行的阶段 3b（`tools/Invoke-ExpandedDiscovery.ps1`，模块 2）会通过 LDAP 读取目录：休眠账户、密码永不过期的账户、“不需要密码”的账户、带 SPN 的用户账户（可被 Kerberoast）、无约束委派、过期的 `adminCount=1` 账户、没有 LAPS 的电脑、AD CS ESC1 模板、非默认的 DCSync 权限、不在 Protected Users 中的第 0 层账户，以及 gMSA 的使用情况。它**以评估电脑上已登录的 Windows 用户身份**运行，并且只在以下情况下运行：

- 评估电脑已加入该域，并且
- 该域已列在 `engagement/scope.json` 的 `identityScope.adDomains` 下（例如 `"identityScope": { "adDomains": ["corp.example.test"] }`）。图形界面目前不会填写这个列表，因此请手动把它加到 `scope.json` 中。未列出的域会被跳过，运行日志会显示“not in scope”（不在范围内）。

读取域控制器注册表（LDAP 签名、通道绑定、NTLM 审计）还需要在 `scope.json` 中设置 `identityScope.readDcRegistry: true`，因为没有明确的主动开启，域控制器绝不会被触碰。

**需要第 2 级的内容**。读取成员电脑上的设置（是否使用 LAPS、本地管理员成员、WDigest、LSA 保护、LM/NTLMv1、SMB 签名、DC 上的 Print Spooler）属于通过 WinRM 进行的 Windows 凭证检查。它属于第 2 级：由操作员在图形界面中开启，并且只在图形界面中输入服务账户信息。**绝不要让用户在聊天中输入密码、机密或哈希**。如果他们开始这样做，请阻止他们，并引导他们使用图形界面的输入框。请使用一个在范围内 OU 上拥有本地管理员权限的专用服务账户（不要用 Domain Admin），并在扫描完成后将其禁用。

**图形界面路径**（`python tools/gui_server.py`，或 `easy-gui.bat` / `easy-gui.sh`）：

1. 卡片 `gui.card_scope`（“01 · 范围与评估项目”，帮助 `scope`）：设置并授权评估项目（`gui.btn_apply_auth`“应用授权”，帮助 `scope.authorize`）。
2. 卡片 `wiz.cw_title`（“查看您的电脑内部（凭证检查）”，帮助 `cred.wizard`）：勾选 `wiz.cw_domain_label`（“Windows 域”，帮助 `cloud.domain`），填写 `wiz.cw_2a_title`（“Windows 电脑”，帮助 `cred.windows_depth`），然后在完整运行之前使用“在一台电脑上测试”。
3. 卡片 `gui.card_tier`（“02 · 执行层级与治理”，帮助 `tier`）：为凭证主机检查选择第 2 级。在 `gui.legend_t2`（帮助 `tier.tasks`）下，只有在批准人同意进行本地凭证态势检查时，才勾选 `T2-CRED-AUDIT-01`。第 3 级 ITDR 金丝雀 `T3-IAM-CANARY-01`（位于 `gui.tier3_heading` 之下，帮助 `tier.tier3`）只是一份计划：不会发送任何内容；由操作员触发金丝雀并记录 SIEM 结果。
4. 按 `gui.btn_run`（“运行安全评估”）。
5. 在卡片 `gui.card_deliverables`（帮助 `deliverables`）和 `wiz.cw_res_title`（“凭证检查结果”，帮助 `cred.results`）中查看结果。

**CLI**（在仓库根目录下）：

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

（第一条：第 1 级运行，目录读取在阶段 3b 进行；第二条：带有已批准的本地凭证态势任务的第 2 级运行；第三条：单独进行目录读取，范围规则相同。`-AdminName` 和 `-ApproveTasks` 只能由批准人本人输入。）

Python 模块在 `tools` 文件夹中运行（它们没有作为软件包安装），因此评估项目文件夹位于上一级：

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

（第一条命令针对已采集的主机设置离线重新检查 Windows 加固规则；第二条命令用与身份相关的框架视图重新生成报告。）

凭证主机采集（WinRM）只能通过图形界面或运行器进行，因为密码绝不能出现在命令行上。

**输出存放位置**（在评估项目文件夹内）：

| 文件 | 内容 |
|---|---|
| `assets/ad-identity-posture.json` | 目录统计数量和屏蔽后的样本；`queryErrors` 和 `skippedReason` 说明哪些内容没有评估 |
| `assets/host-config.json` | 通过 WinRM 读取的每台主机设置（第 2 级） |
| `assets/tier23-validation-results.json` | 第 2/3 级任务结果（`GAP_CONFIRMED`、`CONTROL_VERIFIED`、`NOT_EXECUTED`） |
| `findings/F-*.md` | AD 发现项（Kerberoasting 暴露、休眠账户、密码永不过期、无约束委派、ESC1、DCSync、Protected Users、LDAP 签名）以及 `F-HARDEN-*` 主机规则，例如 `AXH-WIN-009`（LAPS）、`AXH-WIN-013`（多余的本地管理员）、`AXH-WIN-014`（WDigest）、`AXH-WIN-015`（LSA 保护）、`AXH-WIN-016`（LM/NTLMv1） |
| `report/posture-report.html` | 报告，包含框架缺口视图 |

**已确认与潜在**。直接从目录中读取的数量（例如“12 个账户启用了无约束委派”）是已确认的事实。“可被 Kerberoast”是指该账户*可能*遭到离线攻击；Axoltek 不会破解任何内容，因此除非经批准的第 2 级测试证明了这一点，否则不要声称某个密码很弱。数量为 `null` 或出现在 `queryErrors` 中，表示“未评估”，绝不表示“没有问题”。

**框架与证据**。在 `wiz.fw_title`（“报告中的框架”，帮助 `frameworks`）中选择框架。如需把结果交给审计人员，请在 `wiz.pack_title`（“审计证据包”，帮助 `auditorpack`）中生成证据包，或者在 `tools` 文件夹中运行 `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`。

**如何检查结果**。打开 `assets/ad-identity-posture.json`，确认 `domainJoined` 为 `true`，并且 `skippedReason` 为空。如果该域被跳过，请修正 `identityScope.adDomains` 后重新运行。每个发现项都写明了其证据文件；在报告之前，请用“Active Directory 用户和电脑”或 PingCastle 抽查一个数量。

## 安全护栏

- 默认使用最小权限账户进行只读枚举；审查期间绝不修改 AD 对象、GPO 或组成员。
- 没有第 2 级批准和避免账户锁定的计划，不得进行密码喷洒或凭证测试（遵守账户锁定阈值；严格限速）。
- 绝不外泄目录数据库或凭证材料。在 `activity-log.md` 中记录每一项操作；拿不准的步骤通过 `engagement-orchestrator` 上报。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `gui.btn_apply_auth` | Apply Authorization | 应用授权 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 查看您的电脑内部（凭证检查） |
| `wiz.cw_domain_label` | Windows domain | Windows 域 |
| `wiz.cw_2a_title` | Windows computers | Windows 电脑 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您批准的第 2 级任务（默认均未批准） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | 第 3 级双重批准治理与审计记录 |
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `wiz.cw_res_title` | Credentialed results | 凭证检查结果 |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供审计人员的发现包 |
<!-- labels:end -->
