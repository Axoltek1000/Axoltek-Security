<!-- translation: lang=zh-Hans source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 入侵评估

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

漏洞扫描结果干净，并不能证明没有人已经进来了。本技能寻找入侵者留下的痕迹：定期“回连”的程序、新的服务和计划任务、新的管理员、新的 SSH 密钥、Web shell，以及在无人批准的情况下花钱的云账户或 AI 账户。输出是一组带有如实置信度的线索，而不是断定某个系统“干净”或“已被攻陷”的结论。

**前提条件**：已通过范围确认；范围内的主机和日志源已写明在 `engagement/scope.md` 中；并在 `safety-ruleset` 的约束下操作。在运行 Axoltek 的电脑上收集只读遥测数据，以及导入管理员已导出的日志，属于第 1 级。从其他电脑收集数据属于第 2 级，只能通过凭证检查向导或一个固定的、哈希锁定的收集器包进行。清除恶意软件、结束进程、阻断流量或禁用账户属于隔离，而不是评估：请交给 `containment-and-dfir`（第 3 级，两位批准人）。

## 收集遥测数据

- **本电脑**。实时网络连接以及每个连接背后的进程（路径、SHA-256、签名）、持久化项（服务、Run 注册表键、计划任务），以及 DNS 缓存。
- **其他电脑**。使用 `credentialed-host-collection`（第 2 级）。用户在图形界面向导中自己输入登录信息；Linux 只使用 SSH 密钥，用户在首次连接前在图形界面中逐一批准每个主机密钥指纹。密钥发生变化时，该主机会被阻止，直到有人查明原因。绝不要在聊天中索要密码，也绝不要把密码写在命令行上。
- **网络和身份日志**。导入导出文件，而不是直接访问系统：Zeek `conn.log`、Suricata `eve.json`、Windows DNS 日志、保存为 XML 或 JSON 的 Windows EVTX、Entra 登录导出、Microsoft 365 统一审核日志、AWS CloudTrail 和 Azure 活动日志。文件内容被视为不受信任的数据；带有 DOCTYPE/ENTITY 声明的 XML 会被拒绝。标识符可以在存储前用稳定的令牌进行脱敏。

## 分析

- **流量分类**。每条出站流量都会被标记为 MALICIOUS（恶意）、SUSPICIOUS（可疑）、UNKNOWN（未知）或 LEGITIMATE（合法）。命中威胁情报（abuse.ch、Tor 出口列表）会设定 MALICIOUS 底线，任何其他信号都不能降低它。临时文件夹中的未签名程序和异常的父进程会提高可疑程度。
- **信标行为**。抖动很小的规律连接（标准差除以平均间隔低于约 0.15）看起来像是自动化的。许多更新代理也会这样定期连接，因此在认定其有敌意之前，请先检查进程和目的地。
- **出站类别**。目的地被分为 Webhook、OAST、隧道和 LLM API 服务，这些是 AI 辅助的入侵者用来外传数据或接收指令的渠道。
- **补丁后狩猎**。当一个已知被利用（KEV）的缺陷修补得较晚时，在披露日期和打补丁日期之间查找：新的 Web 根目录脚本、新的本地或 AD 管理员、新的任务、服务和 `authorized_keys`，以及可疑的出站流量。每项检查报告 `pass`、`fail` 或 `not_assessed`，因此缺失的数据会显示为“未评估”，绝不会显示为通过。
- **LLM 花费**。根据服务提供商的用量导出（OpenAI、Anthropic、Azure OpenAI、Bedrock、LiteLLM）：花费激增、新密钥、新模型、新区域和密钥频繁更换。有意不调用计费 API。

**情报源很重要**。分类器和出站列表使用本地情报缓存。请先检查其新鲜度（`intel-feed-management`）；情报源陈旧意味着命中更少，但这并不等于威胁更少。缓存较旧时，请在报告中说明。

## 记录发现项

按照 `risk-scoring` 的结构把每一项写入 `engagement/findings/`：是什么、在哪里（已脱敏的主机和进程）、证据（流量记录、哈希、持久化条目、日志行引用）、业务影响、修复措施，以及框架参考（MITRE ATT&CK 技术、NIST CSF 2.0 的“检测” DE.CM / DE.AE、CIS Control 13）。置信度要明确：

- **已确认**：只有在有人检查过证据之后，例如该哈希是已知恶意软件、该持久化条目没有业务负责人，或该管理员从未获得批准。
- **潜在**（`candidate`）：其他所有情况，包括还没有人查看过的 MALICIOUS 分类标签，以及可能是合法更新程序的信标。

如果发现正在进行入侵的迹象，请停下来并直截了当地告诉用户。转到事件响应计划（`incident-response-readiness`）和 `containment-and-dfir`；在那里开始数据泄露通报计时。

## 防护规则

- 只读。绝不通过本技能删除文件、结束进程、阻断地址或禁用账户。隔离属于第 3 级，需要两位指定的人工批准人。
- 绝不在真实评估项目中以演示模式运行收集器，也绝不把内置的示例流量当作结果展示。
- 绝不把原始日志、令牌、API 密钥或个人数据粘贴到聊天中；按 `safety-ruleset` 脱敏。在 `activity-log.md` 中记录每一步。
- 与 `detection-and-logging-coverage`（他们本来能否看到？）、`threat-intel-and-vuln-prioritisation`（KEV）、`attack-graph-and-tempo`（它移动得有多快）配合，并向 `engagement-orchestrator` 报告。

## 使用 Axoltek 运行

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`）。用 **“运行安全评估”**（`gui.btn_run`）进行一次普通运行，并在 **“执行步骤与实时状态”** 卡片（`gui.card_stepper`，帮助 ID `stepper`）中跟进，就会在主机审计阶段从运行 Axoltek 的 Windows 电脑收集回连遥测数据。之后报告会显示出站流量部分以及攻击图中的流量。对于其他电脑，请使用 **“Look inside your computers (credentialed checks)”**（查看您的电脑内部（凭证检查）；`wiz.cw_title`，帮助 ID `cred.wizard`，第 2 级）。

目前还没有专门的入侵评估卡片。图形界面有一个用于流量的只读数据端点，但当遥测文件不存在时，它会返回内置的示例流量：绝不要把这些当作发现项引用。请使用报告或下面列出的文件。

**CLI。**

| 任务 | 命令 |
|---|---|
| 收集本电脑的遥测数据（Windows，PowerShell 7） | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement`（实际工作中绝不要加 `-DemoMode`） |
| 带流量重新生成报告 | `python -m axoltek.report.cli render ../engagement`（在 `tools` 文件夹中运行） |

补丁后狩猎和 LLM 花费分析目前还没有自己的命令；请在 `tools` 文件夹中调用 Python 函数：

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` 保存您从每台电脑收集的数据：每台主机一个对象（单个对象或列表），或者 `{"hosts": [...]}`。每个主机对象包含 `hostname`、`collected_at`、`web_root_files`、`local_admins` 和/或 `ad_admins`、`scheduled_tasks` 和 `services`（或一个 `persistence` 快照）、`authorized_keys`、`connections` 和 `dns_cache`。任何省略的字段都会让对应检查变为 `not_assessed`。把 `2026-01-15` 替换为该弱点公开的日期，把 `CVE-YYYY-NNNNN` 替换为其 CVE 编号。

`hunt_for_kev_items` 会针对 `engagement/intel/kev-emergency.json` 中每个标记为已修补的 KEV 项目运行狩猎，并且只提出状态更新建议。

**输出位置。**`engagement/assets/call-home-telemetry.json` 和 `engagement/assets/persistence-inventory.json`（真实数据带有 `"synthetic": false`）、`engagement/evidence/evidence-manifest.jsonl` 中的哈希链条目、`engagement/findings/post-patch-hunt.json`、`engagement/findings/llm-spend-anomalies.json`，以及 `engagement/report/` 中的报告。

**层级**。本电脑和导入的日志属于第 1 级。从其他电脑收集属于第 2 级（凭证检查向导、主机密钥批准、聊天中不出现密码）。隔离不属于本技能。

**如何验证**。检查遥测文件中是否为 `"synthetic": false`。报告中的出站流量数量应与文件一致。每项狩猎检查都应为 `pass`、`fail` 或 `not_assessed`；请把每个 `not_assessed` 如实报告为检查范围上的缺口。当 `summary.not_assessed` 大于 0 时，不要把 `summary.verdict: clean` 报告为“一切正常”：请说明有多少项检查无法评估以及原因（通常是没有收集数据）。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `gui.card_stepper` | Execution Stepper & Live Status | 执行步骤与实时状态 |
| `help.stepper.title` | Live status | 实时状态 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 查看您的电脑内部（凭证检查） |
| `help.cred.wizard.title` | Look inside your computers | 查看您的电脑内部 |
<!-- labels:end -->
