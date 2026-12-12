<!-- translation: lang=zh-Hans source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 云控制平面采集

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

云地址一直在变化，并且位于 NAT 之后，因此扫描云 IP 网段既慢，又会漏掉大部分情况。Axoltek 改为使用**只读**身份，直接询问云服务提供商自己的管理 API 配置了什么。本技能负责驱动这些采集器。`cloud-posture-review` 是更全面的方法（要找什么、如何判断）；本技能则是与之配套的“如何运行工具并解读其输出”。

**前提条件**：已通过范围检查，云账户或订阅已列在 `engagement/scope.md` 中，并且您在 `safety-ruleset` 的约束下操作。采集属于**第 2 级**凭证检查：它只读取，但会登录客户的云环境，因此需要由人批准。它绝不创建、更改或删除任何内容。利用发现项或更改资源不在本技能范围内。

## 采集器读取的内容

每条命令在运行前都要通过只读允许列表（只允许 `get`、`list`、`describe`、`show`、`query` 这些动作）；任何看起来像写入的操作都会被拒绝。

| 提供商 | 只读数据源 | 生成 |
|---|---|---|
| AWS | `sts get-caller-identity`、Security Hub 活动发现项、Inspector2 活动发现项、Config 不合规规则、EC2 实例和安全组、IAM 授权详情、最新的 IAM 凭证报告（绝不由工具生成）、CloudTrail 跟踪和事件选择器 | `findings/F-CPOST-NN.md`、云资产、遥测检查 |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md`（根账户 MFA、根账户访问密钥、未启用 MFA 的 IAM 用户） |
| Azure（勾选“Microsoft Entra / Azure”） | `account show`、Defender for Cloud 评估、Resource Graph（资源、NSG、Web 应用、存储账户）、订阅诊断设置 | `findings/F-CPOST-NN.md`、云资产、遥测检查 |
| Entra ID、Google Cloud | 各一次登录探测 | 只确认访问可用；仅凭探测不会生成发现项 |

对这些数据应用的控制平面规则：

- 允许使用 SCM/Kudu 或 FTP 基本发布凭证的 Azure App Service。
- 未禁用共享密钥访问的 Azure 存储。
- 允许 `iam:PassRole` 但没有 `iam:PassedToService` 条件的 AWS IAM 策略。
- 超过 90 天的 AWS 访问密钥，以及任何根账户访问密钥。
- 在管理端口或数据库端口（SSH、RDP、SMB、SQL 等）上对 `0.0.0.0/0` 开放的安全组 / NSG，会同时显示为发现项和资产上的标记。

遥测前提条件（写为检查项，结果为 `pass` / `fail` / `not_assessed`）：`D0-AWS-CLOUDTRAIL-MULTIREGION`、`D0-AWS-CLOUDTRAIL-DATA-EVENTS`、`D0-AZ-ACTIVITY-LOG-DIAG` 和 `D0-ENTRA-DIAG-SETTINGS`（始终为 `not_assessed`，因为允许的读取动作无法读取它）。

## 凭证：安全处理

- **绝不要让用户在本聊天中输入或粘贴密钥、客户端密码或密码**。绝不要把它们放到命令行、脚本、`scope.json` 或仓库中的任何文件里。如果用户在聊天中提供了凭证，请告诉他们不要这样做，并建议他们轮换该凭证。
- 请使用专用的只读身份：AWS `SecurityAudit` + `ViewOnlyAccess`；Azure `Reader` + `Security Reader`，Entra `Global Reader`；GCP `Security Reviewer` + `Cloud Asset Viewer`。绝不使用所有者或管理员身份。
- 在图形界面中，凭证字段在运行时填写，以提供商标准的环境变量形式传给本次运行，绝不保存，并在运行结束时清除。
- `scope.json` 只保存*哪些*提供商已获授权（`credentialedScope.cloudTenants`），绝不保存机密。

## 使用 Axoltek 运行

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`）。

1. **01 · 范围与评估项目**（`gui.card_scope`，帮助 ID `scope`）：选择评估项目。
2. **02 · 执行层级与治理**（`gui.card_tier`，帮助 ID `tier`）：选择第 2 级。低于第 2 级时，采集器会自行跳过。
3. **查看您的电脑内部（凭证检查）**（`wiz.cw_title`，帮助 ID `cred.wizard`）：**检测到云 / 混合环境** 面板（`gui.env_cloud_detected`，帮助 ID `cloud.cloud`）会列出检测到的云环境。如果没有您的云环境，请展开 **我的环境还包括……**（`gui.env_more_summary`，帮助 ID `cloud.manual`），并勾选 **AWS**、**Microsoft Entra / Azure** 或 **Google Cloud**。
4. 勾选 **授权对 {provider} 进行只读发现**（`js.cloud_authorize`）。这会把授权记录到 `scope.json` 中。填写随后出现的只读凭证字段（AWS 密钥 ID、机密和可选的区域；Azure 客户端 ID、租户 ID 和机密；或者 GCP 服务账户密钥文件的路径）。
5. 按 **运行安全评估**（`gui.btn_run`）。
6. 在 **04 · 交付物与管理层中心**（`gui.card_deliverables`，帮助 ID `deliverables`）中查看；通过 **报告中的框架**（`wiz.fw_title`，帮助 ID `frameworks`）对应发现项，并通过 **审计证据包**（`wiz.pack_title`，帮助 ID `auditorpack`）移交证据。

**CLI**。在 `tools` 文件夹中运行。先把授权添加到 `scope.json` 中，例如 `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`（提供商：`aws`；`azure` 或 `entra`，两者都会运行 Azure Defender/Resource Graph 采集器，而 `entra` 还会运行 Entra 登录探测；`gcp`。图形界面中勾选“Microsoft Entra / Azure”会写入 `entra`）。在您自己的终端会话中设置提供商标准的环境变量（不要写在文件里，也不要发到聊天中）。对于 Azure，还要用只读身份登录 `az` CLI，因为 Azure 命令使用的是该 CLI 自己的会话。

| 任务 | 命令 |
|---|---|
| 完整的引导式运行 | `./easy-run.ps1 -Tier 2` |
| 对现有评估项目只运行采集器 | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| 演示标记（供开发人员使用；仍会用真实凭证登录真实的云环境，并且带标记的 F-CPOST 结果会从真实报告中过滤掉） | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| 记录该云账户归您所有 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| 重新生成报告 | `python -m axoltek.report.cli render <engagement>` |
| 从您保存的证书透明度（CT）导出文件中找出被遗忘门户的线索（离线；仅限已验证域名） | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

云采集器没有离线示例数据模式；`--demo-mode` 不会阻止真实的 API 调用。对于所有权记录，评估项目文件夹取自 `--scope`；`--cloud-target` 中的提供商前缀必须是 `aws`、`azure` 或 `gcp`（Entra 租户请使用 `azure` 加上租户 ID），`--recorded-by` 不能为空，并且该命令应输出 `PASS`。

运行器会在其关联阶段调用同一个模块，但只在真正的第 2 级及以上运行中，并且只在存在云凭证变量时才会调用。

**输出存放位置**（在评估项目文件夹内）：

- `findings/F-CLOUD-NN.md` 和 `findings/F-CPOST-NN.md`：采用报告格式的发现项，账户和资源标识已屏蔽。
- `assets/cloud-tenant-posture.json`：每个提供商的账户（已屏蔽）、统计数量和 `errors`。
- `assets/inventory.json`：合并到资产列表中的云资源。
- `findings/telemetry-prereqs.json`：D-0 遥测检查，与其他阶段写入的主机检查合并（每个生成方只替换自己的检查 ID）。
- `assets/cloud-posture.json`：一个独立的、较旧的第 1 级检查，只查看这台电脑上已登录的云 CLI 会话中、`scope.json` 的 `cloudScope` 所列的 ID。不要把两者混为一谈。

**如何核实。**

1. 运行时会输出 `cloud IAM posture: ...` 和 `cloud control-plane posture: N finding(s), M asset(s) (...)`。诸如 `needs Tier 2+; skipped`、`no authorized AWS/Azure tenants in scope; skipped` 或 `skipped (no creds)` 这样的提示，会准确告诉您哪一道关口没有满足。
2. 打开 `assets/cloud-tenant-posture.json`。任何 `errors` 条目（未安装 CLI、登录失败、超时、输出无法解析）都表示该数据源**未评估**。请把它报告为覆盖缺口，绝不能报告为“没有发现项”。
3. 云发现项写入时的状态为 `candidate`，置信度为 `confirmed (credentialed read-only)`：提供商的 API 报告了该情况，但仍需要由人在分诊时确认，之后才算作已确认的发现项。您在数据之外推断出的任何内容，在有人确认之前也保持为 `candidate`。
4. 标记为 `synthetic` 的发现项或资产来自 `--demo-mode`，绝不能出现在真实报告中。注意，`--demo-mode` 只标记 F-CPOST 发现项、资产和遥测检查；F-CLOUD 发现项不会被 `--demo-mode` 标记，并且每次运行（无论是否为演示）都会查询真实的云账户。

## 证书透明度门户发现（受管控的占位实现）

`axoltek.cloud.ct_portals` 把证书透明度（Certificate Transparency）记录转换为被遗忘门户的线索列表。它自己从不连接任何 CT 日志：既没有网络客户端，也没有图形界面按钮。用 `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` 运行它；该文件是您事先保存的 CT 记录 JSON 列表（例如从 CT 搜索网站手工保存的导出），每条记录包含 `hostname`、`common_name`、`name_value`，可选 `first_seen` 和 `issuer`。它只对拥有有效所有权证明（不超过 30 天，并使用当前评估令牌生成）的域名起作用，丢弃已验证域名之外的任何主机名，并写入状态为 `assessed` 或 `not_assessed` 的 `assets/ct-portal-candidates.json`。没有 `--ct-export` 或没有证明时，每个域名都是 `not_assessed`。候选项只是供人工审阅、并由人有意加入范围的线索；不会对它们进行任何扫描。获取导出文件本身，就是 `external-exposure-and-ddos-resilience` 中描述的手工 CT 发现。

## 如实说明局限

- 默认的 CLI 执行器没有在真实的云账户上验证过。规则是用录制的提供商响应进行单元测试的。
- AWS 需要密钥环境变量；仅有配置文件或 SSO 登录无法通过凭证关口。
- Google Cloud 和 Entra 只有登录探测。如需深入分析，请使用原生态势服务（Security Command Center、Entra ID Protection）以及 `entra-m365-review`。
- 结果有数量上限（200 个 Security Hub 发现项、100 个 Inspector 发现项、500 个资源、40 个 Web 应用、10 个跟踪）。大型资产环境还需要使用原生控制台。

## 安全护栏

- 始终只读。绝不建议使用写入命令来“证明”某个发现项。
- 凭证只能通过图形界面字段或用户自己的终端会话提供，绝不通过本聊天；在 `activity-log.md` 中记录接触过的账户。
- 遵守每个提供商的渗透测试政策。
- 把对互联网开放的规则交给 `external-exposure-and-ddos-resilience`，把身份方面的深入分析交给 `entra-m365-review` 和 `non-human-identity-and-oauth-review`，通过 `risk-scoring` 评分，并向 `engagement-orchestrator` 报告进展。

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
