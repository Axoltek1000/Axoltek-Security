<!-- translation: lang=zh-Hans source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 云安全态势审查

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

大多数云端入侵事件都源于配置问题，而不是什么高明的漏洞利用：一个开放的存储桶、一个权限过宽的角色、一个公开的数据库、被关闭的日志记录。本技能审查机构自己的订阅/账户/项目的*控制平面和配置*，抢在别人之前发现这些缺口。这是只读的基准审查，而不是攻击。

**前提条件**：已通过范围检查，范围内的账户/订阅/项目已列在 `engagement/scope.md` 中，并且您在 `safety-ruleset` 的约束下操作。通过最小权限的审计角色（例如 AWS `SecurityAudit`/`ViewOnlyAccess`、Azure `Reader`/`Security Reader`、GCP `roles/viewer` + `securityReviewer`）进行只读的配置/API 审查属于第 1 级，可自主进行。对资源的任何更改或对发现项的利用都属于第 2 级（需要人工批准）。DoS、破坏性操作和数据外泄在任何层级都属于禁止事项。请遵守云服务提供商自己的渗透测试政策——AWS、Azure 和 GCP 都发布了各自的测试规则，有些测试需要事先通知；被动的配置审查通常不需要，但在采取任何主动步骤之前请先确认。

## 审查控制平面

1. **身份与访问（最小权限）**。枚举 IAM/RBAC：权限过宽的角色、通配符（`*`）操作/资源、未使用或长期有效的访问密钥、过期的主体、跨账户信任以及权限提升路径。确认根账户/紧急访问账户和所有特权身份都启用了 MFA；标记应改为即时授权的常驻管理员。
2. **公开暴露**。开放的存储（公开的 S3 存储桶 / Azure blob 容器 / GCS 存储桶）、公开的磁盘快照/AMI/镜像、对 `0.0.0.0/0` 开放的安全组 / NSG / 防火墙规则，以及可从互联网访问的数据库或管理端口。
3. **加密与密钥管理**。存储/卷/数据库的静态加密和传输加密；客户管理的密钥与提供商管理的密钥、密钥轮换，以及密钥保管库访问策略（KMS / Key Vault / Cloud KMS）。
4. **日志记录与监控**。CloudTrail / Azure Monitor + 活动日志 / Cloud Logging 在所有账户和区域中均已启用，日志的完整性/保留期限，以及发现项会显示在原生态势服务中。
5. **网络分段**。VPC/VNet 设计、子网/层级隔离、对等连接和出站路径，以及敏感工作负载是否得到了适当的分段。
6. **机密与元数据**。嵌入在实例用户数据/元数据、启动模板、环境配置或 IaC 中的机密；实例元数据服务的态势（例如是否强制使用 IMDSv2）。

## 工具（由团队运行，只读，仅作示例）

使用审计角色运行 ScoutSuite 或 Prowler 等多云审计工具，以及云原生态势服务——AWS Security Hub、Microsoft Defender for Cloud、GCP Security Command Center。把结果对应到相关的 CIS 云基准（AWS/Azure/GCP Foundations），以衡量偏离程度。为报告记录工具、版本和基准版本。所有这些都是只读的（第 1 级）。

## 记录发现项

按 `risk-scoring` 的格式把每一项写入 `engagement/findings/`：问题是什么、在哪里（屏蔽后的账户/资源标识）、证据（API 调用或控制台路径 + 未通过的基准检查项）、业务影响、修复方法（具体的配置更改）以及框架参考——CIS 云基准控制措施 ID，加上 CIS Controls v8 的 3（数据保护）、4（安全配置）、5（账户管理）、6（访问控制）；NZISM 云安全指南；NZ PSR；NIST CSF 2.0。按根本原因去重（一个配置错误的护栏影响 40 个资源，算作一个发现项，并注明受影响数量）。在确认之前，把未经验证的命中标记为 `candidate`（可能）。

## 安全护栏

- 默认只读。绝不为了证明某个发现项而修改、禁用或删除资源——暂停并等待第 2 级批准，优先使用只读证明。
- 遵守云服务提供商的渗透测试政策，并在需要时进行通知；被动审查不是跳过这一步的借口。
- 绝不为了证明暴露而从存储/数据库中提取或复制真实数据（禁止事项）；请根据配置来描述暴露情况。
- 按 `safety-ruleset` 处理审计角色的凭证，绝不粘贴到任何地方。在 `activity-log.md` 中记录接触过的每个账户/项目。
- 把面向互联网的暴露交给 `external-exposure-and-ddos-resilience`，从 `identity-assessment` 获取身份方面的深入分析，从 `asset-discovery` 获取范围，通过 `risk-scoring` 评分，并向 `engagement-orchestrator` 报告进展。

## 使用 Axoltek 运行

Axoltek 会为 **AWS** 和 **Microsoft Azure** 自动完成本审查中的只读采集部分，并为 **Entra ID** 和 **Google Cloud** 提供基本的登录探测。关于各个采集器的详细说明（每个采集器读取什么、有哪些限制以及如何排查问题），请参见 `cloud-control-plane-collection` 技能。上面的判断性步骤（最小权限设计、分段、基准对应、按根本原因去重）仍由您来完成。

**层级**。云采集属于**第 2 级**凭证检查，即使它只做读取。只有在以下条件全部成立时才会运行：运行处于第 2 级或更高；该提供商在 `scope.json`（`credentialedScope.cloudTenants`）中已被勾选为已授权；并且本次运行提供了该提供商的只读凭证。只要缺少任何一项，该提供商就会被跳过，并记录原因。它绝不会更改任何云资源。

**凭证**。绝不要让用户在本聊天中输入或粘贴云密钥、客户端密码或密码，也绝不要把它们放到仓库中的命令行、脚本或文件里。用户在图形界面字段中输入凭证（或者在自己的终端会话中设置为提供商标准的环境变量）。凭证只用于本次运行，之后会被清除。请让用户创建一个专用的只读身份：AWS `SecurityAudit` + `ViewOnlyAccess`；Azure `Reader` + `Security Reader` 以及 Entra `Global Reader`；GCP `Security Reviewer` + `Cloud Asset Viewer`。

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`）。

1. 在 **01 · 范围与评估项目**（`gui.card_scope`，帮助 ID `scope`）中选择或创建评估项目。
2. 在 **02 · 执行层级与治理**（`gui.card_tier`，帮助 ID `tier`）中选择第 2 级。
3. 在 **查看您的电脑内部（凭证检查）**（`wiz.cw_title`，帮助 ID `cred.wizard`）中找到 **检测到云 / 混合环境**（`gui.env_cloud_detected`，帮助 ID `cloud.cloud`）。如果没有检测到您的云环境，请展开 **我的环境还包括……**（`gui.env_more_summary`，帮助 ID `cloud.manual`），并勾选 **AWS**、**Microsoft Entra / Azure** 或 **Google Cloud**。
4. 勾选 **授权对 {provider} 进行只读发现**（`js.cloud_authorize`），并填写随后出现的只读凭证字段。
5. 按 **运行安全评估**（`gui.btn_run`）。
6. 在 **04 · 交付物与管理层中心**（`gui.card_deliverables`，帮助 ID `deliverables`）中查看结果。使用 **报告中的框架**（`wiz.fw_title`，帮助 ID `frameworks`）把云发现项对应到 ISO 27001:2022、SOC 2、PCI DSS v4.0.1、NIST CSF 2.0 或 NZISM，并使用 **审计证据包**（`wiz.pack_title`，帮助 ID `auditorpack`）把证据交给审计人员。

**CLI**。在仓库的 `tools` 文件夹中运行。

| 任务 | 命令 |
|---|---|
| 包含云采集的完整引导式运行 | `./easy-run.ps1 -Tier 2`（凭证作为环境变量设置在您自己的会话中） |
| 对现有评估项目只进行云采集 | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| 演示标记（供开发人员使用；仍会用真实凭证登录真实的云环境，并且带标记的 F-CPOST 结果会从真实报告中过滤掉） | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| 记录某个云账户归您所有 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| 重新生成报告 | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| 生成审计证据包 | `python -m axoltek.report.cli auditor-pack <engagement>` |

使用 CLI 时，请先把租户添加到 `scope.json` 中，例如 `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`。

云采集器没有离线示例数据模式；`--demo-mode` 不会阻止真实的 API 调用。对于所有权记录，评估项目文件夹取自 `--scope`；`--cloud-target` 中的提供商前缀必须是 `aws`、`azure` 或 `gcp`（Entra 租户请使用 `azure` 加上租户 ID），`--recorded-by` 不能为空，并且该命令应输出 `PASS`。

**输出存放位置**（在评估项目文件夹内）：

- `findings/F-CLOUD-NN.md`：根据账户摘要得出的 AWS 身份基础项（根账户 MFA、根账户访问密钥、未启用 MFA 的 IAM 用户）。对于 Entra 和 Google Cloud，默认探测只确认只读登录可用；它本身不会生成发现项（Entra 的深入分析请使用 `entra-m365-review`）。
- `findings/F-CPOST-NN.md`：控制平面态势（Security Hub、Inspector、Config、Defender for Cloud、Resource Graph、对互联网开放的安全组 / NSG、Kudu/FTP 发布凭证、存储共享密钥访问、没有服务条件限制的 `iam:PassRole`、旧的访问密钥）。
- `assets/cloud-tenant-posture.json`：每个提供商的统计数量以及任何采集错误。
- `assets/inventory.json`：合并到资产列表中的云资源。
- `findings/telemetry-prereqs.json`：CloudTrail 和 Azure 诊断设置是否已开启（通过、未通过或未评估）。
- `report/`：生成的报告，以及（如果已生成）`report/auditor-evidence-pack.zip`。

**如何核实**。运行日志会为每个阶段输出一行，例如 `cloud control-plane posture: N finding(s), M asset(s) (...)`。打开 `assets/cloud-tenant-posture.json`：某个提供商出现 `errors` 条目，表示该部分没有被评估（缺少 CLI、登录失败或超时），这与“没有问题”不是一回事。请在报告中说明这一点。云发现项写入时的状态为 `candidate`，置信度为 `confirmed (credentialed read-only)`：提供商的 API 报告了该情况，但仍需要由人在分诊时确认，之后才算作已确认的发现项。任何推断出来的内容也保持为 `candidate`。被 `--demo-mode` 标记为合成数据的结果（仅限 F-CPOST 发现项和资产，不包括 F-CLOUD）会从真实报告中过滤掉，即使它们来自真实的云账户。

**如实说明局限**。默认的 CLI 执行器没有在真实的云账户上测试过；规则是用录制的提供商响应测试的。AWS 检查需要密钥环境变量（仅有配置文件或 SSO 登录无法通过凭证关口）。Azure 命令使用 `az` CLI 自己的已登录会话，因此请先用只读身份登录 `az`。Google Cloud 只有基本的项目探测（还没有深入的采集器），因此请使用其原生的 Security Command Center 审查 GCP。结果有数量上限（例如 200 个 Security Hub 发现项、500 个资源），因此非常大的资产环境还需要使用原生态势服务。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 执行层级 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 查看您的电脑内部（凭证检查） |
| `help.cred.wizard.title` | Look inside your computers | 查看您的电脑内部 |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | 检测到云 / 混合环境 |
| `help.cloud.cloud.title` | Cloud accounts | 云账户 |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 我的环境还包括……（如未自动检测，请手动展开） |
| `help.cloud.manual.title` | My environment also includes... | 我的环境还包括…… |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | 授权对 {provider} 进行只读发现 |
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付物（报告） |
| `wiz.fw_title` | Frameworks in the report | 报告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 报告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供审计人员的发现包 |
| `help.auditorpack.title` | Auditor evidence pack | 审计证据包 |
<!-- labels:end -->
