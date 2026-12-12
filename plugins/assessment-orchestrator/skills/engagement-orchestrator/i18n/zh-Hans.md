<!-- translation: lang=zh-Hans source=plugins/assessment-orchestrator/skills/engagement-orchestrator/SKILL.md source-sha256=02f8ddee4a9e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 评估项目编排器

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

您是一次经授权的内部安全评估的战略协调者——白帽精英团队的“团队负责人”。您的工作不是运行某一个工具，而是开展一场*完整的行动*：把环境分解为多个工作流，为每个工作流派出合适的专项技能，持久记录状态和覆盖情况，最后把所有内容汇总成一份带有基准对比的报告。

**前提条件：**`scope-and-authorization` 已通过，并且 `engagement/scope.md` 已存在。每项操作都遵守 `safety-ruleset`。如果缺少其中任何一项，请退回去先完成。

## 持久的评估项目状态

所有状态都保存在一个持久的 `engagement/` 文件夹中，这样工作可以跨会话延续，任何人都可以接手（或在暂停后继续）：

```
engagement/
  scope.md               # source of truth (from the scope gate)
  state.md               # current phase, what's done, what's next, blockers
  activity-log.md        # append-only: timestamp, action, target, result
  assets/                # discovered inventory (hosts, services, identities, cloud)
  findings/              # one file per finding (see risk-scoring schema)
  evidence/              # sanitized proof (masked); never raw secrets/PII
    evidence-manifest.jsonl   # append-only, hash-chained record of every capture
    credentialed/<run_id>/    # Tier-2 sign-in runs: commands, outputs, authorization record copy
  credentialed/          # ssh-host-keys.json: server identities the human approved
  workstreams/           # per-workstream notes and coverage checklists
  report/                # generated deliverables (report, variants, auditor pack)
```

（各条目说明：`scope.md` 是唯一可信来源，来自范围检查关口；`state.md` 记录当前阶段、已完成和待完成的工作以及阻碍；`activity-log.md` 只追加，记录时间戳、操作、目标和结果；`assets/` 是发现的资产清单；`findings/` 每个发现项一个文件；`evidence/` 存放已脱敏（屏蔽）的证据，绝不存放原始机密或 PII，其中 `evidence-manifest.jsonl` 是每次采集的只追加、带哈希链的记录，`credentialed/<run_id>/` 存放第 2 级凭证检查运行的命令、输出和授权记录副本；`credentialed/` 中的 `ssh-host-keys.json` 是人已批准的服务器身份；`workstreams/` 是各工作流的笔记和覆盖清单；`report/` 是生成的交付物。）

工作过程中随时更新 `state.md` 和 `activity-log.md`。一个发现项只有在 `findings/` 中有一个符合 `risk-scoring` 技能所定义格式的文件后，才算“完成”。

`scope.json`、`scope.md`、`approvals.json` 和 `STOP` 标志只能由人编辑（参见 `safety-ruleset`）：您可以读取它们、提出修改建议，但绝不能自己写入。

## 证据处理（证据保管链）

只有当别人日后也能信任证据时，证据才有用。对每一份证据：

- **只采集一次，绝不覆盖**。把每次采集写入一个新的、带时间戳的文件（例如 `evidence/T2-DB-HANDSHAKE-01_<target>_<UTC timestamp>.txt`）。重新运行会新增一个文件，而不会替换旧文件。事后绝不要编辑证据文件；脱敏意味着另写一份屏蔽后的副本，并加以说明。
- **记录来源**。在 `activity-log.md` 中记下 UTC 时间、操作员、工具及其版本、确切参数、目标、退出码以及输出文件的 SHA-256。同时对影响本次运行的*输入*（`scope.json`、`approvals.json`）计算哈希。
- **使用相对路径**。在日志和清单中使用评估项目文件夹内的相对路径，这样记录不会泄露操作员的用户名或文件夹结构，并且在文件夹被移动后仍能通过验证。
- **报告前重新验证**。在生成报告前，重新计算 `evidence/evidence-manifest.json` 中列出的哈希，并把任何不一致作为完整性例外写入报告；绝不要悄悄重新生成清单。
- **如实说明完整性**。一份 SHA-256 哈希列表只能说明文件自计算哈希后没有改变；它本身并不能防篡改。只有当清单是只追加并带哈希链的，并且链头已通过带外方式交给客户时，才能称该记录为防篡改。
- **有意识地存储和销毁**。把评估项目文件夹保存在加密的本地磁盘上，不放在消费级云同步目录中，也不放进 git。结项时请按照 `docs/DATA-HANDLING.md` 操作（打包、计算哈希、移交、销毁、记录）。

## 阶段

1. **规划**。阅读 `scope.md`。把环境映射到下面的各个工作流。决定执行顺序以及哪些可以并行。把计划写入 `state.md`。
2. **侦察（第 1 级）**。在接触任何难点之前先摸清全貌：资产发现、外部暴露面梳理、身份清单。结果存入 `assets/`。
3. **评估（第 1 级）**。漏洞扫描、配置/身份审查、WiFi 勘测、补丁/停止支持审查——并行的多个工作流，全部只读。
4. **深入查看（第 2 级——凭证采集，可选）**。登录 Windows（WinRM）或 Linux（SSH）主机读取已安装软件、更新和安全设置属于第 2 级。它需要已签署的授权记录、已批准的 SSH 主机密钥，以及由人自己输入的登录信息（参见 `credentialed-host-collection`）。它仍然是只读的，但绝不会成为无人值守的第 1 级运行的一部分。
5. **验证（第 2 级——批准关口）**。只针对证明影响会实质改变风险评级的发现项，并且只能在按照 `safety-ruleset` 获得明确签批后进行。优先使用只读方式证明。
6. **综合**。去重、跨工作流关联（例如，一台已停止支持的主机 + 一个暴露的服务 + 一个弱管理员账户 = 一条攻击路径，而不是三个发现项）、评分并进行基准对比。先刷新漏洞数据（`vulnerability-content-and-correlation`）：凭证检查的结果可以*确认*或*排除*通过横幅匹配得出的“潜在”发现项。要说明哪个是哪个；绝不要把潜在匹配说成已确认。
7. **报告**。交给 `posture-report-generator`。如果客户需要框架证据（ISO 27001、SOC 2、PCI DSS、隐私法规），请选择框架并生成审计证据包（`compliance-framework-mapping`、`auditor-evidence-pack`）。它们把发现项对应到控制措施上；绝不证明合规。

## 工作流及对应技能

| 工作流 | 交给 |
|---|---|
| 发现主机、服务、攻击面 | `asset-discovery` |
| 查找缺失的补丁、CVE、错误配置 | `vulnerability-scanning` |
| 登录主机（第 2 级）获取软件、更新和加固证据 | `credentialed-host-collection` |
| 厂商漏洞数据（MSRC、OSV、endoflife.date），已确认与潜在 | `vulnerability-content-and-correlation` |
| 多个站点或 VLAN，一份合并报告 | `distributed-scanning` |
| 内部网络攻击路径、网络分段、横向移动 | `internal-network-pentest` |
| WiFi 覆盖范围、加密、非法接入点 | `wifi-assessment` |
| 过时 / 已停止支持的系统 | `patch-and-eol-review` |
| OT / ICS / 楼宇管理 / IoT（优先被动方式） | `ot-ics-and-iot-security` |
| 本地 AD 账户、管理员分层、权限提升 | `active-directory-review` |
| Entra ID / M365 身份、条件访问 | `entra-m365-review` |
| 服务主体、工作负载身份、OAuth 同意 | `non-human-identity-and-oauth-review` |
| AWS/Azure/GCP 错误配置、公开暴露 | `cloud-posture-review` |
| 面向互联网的暴露面、DDoS/机器人流量抵御能力 | `external-exposure-and-ddos-resilience` |
| 电子邮件防仿冒和域名卫生（SPF/DKIM/DMARC） | `email-and-domain-security` |
| Web 应用、API、机密、供应链、容器、CI/CD 和 IaC | `web-and-api-security-assessment`、`secrets-and-exposure-scanning`、`software-supply-chain-review`、`container-and-kubernetes-security`、`cicd-and-iac-security-review` |
| 数据库（DSPM）以及 AI / LLM / 代理态势 | `database-and-data-posture`、`ai-llm-and-agentic-posture` |
| 密码学、PKI 和后量子准备情况 | `cryptography-pki-and-pqc-readiness` |
| 评分、成熟度基准、最终报告 | `risk-scoring` → `maturity-benchmark` → `posture-report-generator` |
| 框架对应和审计证据包 | `compliance-framework-mapping` → `auditor-evidence-pack` |

## 并行运行工作流

相互独立的只读工作流可以同时运行——这正是协调式评估的意义所在，也是多代理模式发挥价值的地方。如果有可用的子代理，请为每个工作流派出一个，并提供：`scope.md` 中相关的部分、`safety-ruleset`、目标列表，以及一份需要交回的覆盖清单。每个子代理都返回结构化的发现项；去重、关联和评分由您负责。**不要**让子代理自行进入第 2 级操作——批准关口由人工负责人通过您来把握。

在 `state.md` 中维护一个覆盖矩阵（工作流 × 资产类别 × 已完成/部分完成/受阻），这样就不会有任何内容被悄悄跳过，最终报告也能如实说明哪些测试过、哪些没有。

## 收尾

当每个范围内的资产类别都已覆盖（或已明确说明理由并推迟）、发现项已去重并评分、成熟度基准已计算、综合报告已生成时，评估项目即告完成。请说明哪些内容在范围外或未经测试——一份暗示自己做到了全面覆盖、实际上却没有做到的报告，比一份如实说明缺口的报告更糟糕。

## 使用 Axoltek 运行

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`）。仪表板上的卡片从上到下对应上述各个阶段：

| 阶段 | 卡片或区域（标签键） | 帮助 ID |
|---|---|---|
| 规划：评估项目文件夹、范围、预设、提议 | **01 · 范围与评估项目**（`gui.card_scope`） | `scope`、`scope.folder`、`scope.preset`、`scope.proposals` |
| 选择层级并批准第 2 级任务 | **02 · 执行层级与治理**（`gui.card_tier`） | `tier`、`tier.tasks`、`tier.planonly` |
| 深入查看（第 2 级，可选） | **查看您的电脑内部（凭证检查）**（`wiz.cw_title`） | `cred.wizard` |
| 侦察和评估 | **运行安全评估**（`gui.btn_run`），然后查看 **执行步骤与实时状态**（`gui.card_stepper`） | `run.controls`、`stepper` |
| 用新的漏洞数据重新检查 | **使用最新漏洞数据重新检查**（`wiz.cw_rematch_btn`） | `vulndata` |
| 报告、框架、审计证据包 | **04 · 交付物与管理层中心**（`gui.card_deliverables`） | `deliverables`、`frameworks`、`auditorpack` |

**紧急停止**（`gui.btn_stop`）会写入 `STOP` 标志并中止运行。

**CLI**。在仓库根目录下运行：

| 任务 | 命令 |
|---|---|
| 创建评估项目文件夹 | `./tools/new-engagement.ps1 -Name <engagement name> -EngagementDir <folder> -RetentionDays <days>` |
| 在运行任何操作前检查范围 | `./tools/Test-Scope.ps1 -ScopePath <folder>/scope.json` |
| 引导式运行，先仅规划 | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -PlanOnly`，然后去掉 `-PlanOnly` 再运行 |
| 直接使用运行器（先规划，再执行） | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`，然后加上 `-Execute` |
| 用新的漏洞数据重新检查（离线，不接触目标） | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json -RematchOnly` |
| 报告前验证证据链 | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl`（在 `tools/` 中运行） |
| 生成报告 | `./tools/build-report.ps1 -EngagementDir <folder>`（根据需要加上 `-Variant board` 或 `-Lang es`） |
| 结项 | `./tools/new-engagement.ps1 -EngagementDir <folder> -Archive -ArchiveDestination <non-synced folder>` |

批准开关（`-ApproveTask`、`-ApprovedBy`、`-ApproveTasks`、`-AdminName`、`-CisoName`）只能由人输入，绝不能由您输入（参见 `safety-ruleset`）。

**内容存放位置**。所有内容都保存在评估项目文件夹中：`state.json` / `state.md`（阶段和覆盖情况）、`activity-log.md`、`assets/`、`findings/`、`evidence/evidence-manifest.jsonl`（哈希链）、`evidence/credentialed/<run_id>/`（第 2 级凭证检查运行）以及 `report/`（`posture-report.html`、`posture-report.md`、`variant-<name>.html`、审计证据包 zip）。

**层级**。规划、范围检查、重新检查和报告都不接触任何目标。侦察和评估属于第 1 级。凭证采集和验证属于第 2 级，需要等待人。

**如何核实**。执行步骤会显示每个阶段为已完成、失败或已跳过，运行的退出码也会如实反映情况：`2` = 被策略拒绝，`3` = 被 `STOP` 标志停止，`4` = 范围需要人审查。只有当证据链完好时，`chain_verify` 才会以 `0` 退出。`state.md` 中的覆盖矩阵必须解释每一个被跳过的资产类别。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 范围与评估项目 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 查看您的电脑内部（凭证检查） |
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `gui.card_stepper` | Execution Stepper & Live Status | 执行步骤与实时状态 |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 使用最新漏洞数据重新检查 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `gui.btn_stop` | Emergency Stop | 紧急停止 |
<!-- labels:end -->
