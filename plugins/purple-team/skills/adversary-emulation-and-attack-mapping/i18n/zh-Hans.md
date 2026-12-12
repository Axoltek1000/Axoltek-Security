<!-- translation: lang=zh-Hans source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 对手模拟与攻击映射

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

一项控制措施好不好，要看它在真实攻击技术面前的表现。这个紫队技能会对已知的对手行为进行事先约定、无破坏性的模拟，让蓝队能够逐项技术地证明：遥测数据确实被采集，检测规则确实会触发。它还会把发现项映射到 MITRE ATT&CK，让整个评估项目使用同一套语言。

**前提条件**：已通过范围确认；约定的技术清单、范围内的主机/网段以及蓝队联系人已记录在 `engagement/scope.md` 中；并在 `safety-ruleset` 的约束下操作。在办公桌前把发现项映射到 ATT&CK 属于第 1 级。**每一次模拟运行都属于第 2 级**——每次运行都需要人工明确批准、有约定的技术清单、已告知蓝队、在实验环境或范围严格限定的目标上执行、只使用无破坏性的原子测试，并在结束后清理。勒索软件、擦除型恶意软件、对真实数据造成影响、窃取凭证以及遗留持久化机制，在任何级别都**禁止**——这是对检测与响应能力的验证，绝不是真正的攻击。

## 规划模拟

- 根据威胁情报画像（真正针对新西兰政府的攻击）挑选技术，而不是整个矩阵。每一项 ATT&CK 技术都要先以书面形式约定。
- 确认影响范围：优先使用实验环境或明确限定范围的非生产目标；在运行任何操作之前，为每一步确定回滚和清理方式。
- 告知蓝队的相关负责人（即使是在“测试其响应”的演练中不会提前通知每条告警，他们也应当知道有一项经授权的演练正在进行）。

## 运行受控、无破坏性的模拟

- 由团队运行的示例工具：MITRE CALDERA（编排化、有日志记录的模拟）以及通过 Invoke-Atomic 运行的 Atomic Red Team（小型、可审阅、按技术划分的原子测试）。记录工具及版本，以及实际执行的确切技术 ID。
- 只运行无破坏性的原子测试；每一个在运行前都要先读一遍，跳过任何会损坏数据、降低服务或留下持久化机制的测试。
- 注意：PowerSploit 等旧式攻击工具包已归档且无人维护——请优先使用仍在维护、带清理例程的受控模拟框架。
- 每次运行后清理遗留物，并确认目标已恢复到基线状态。

## 验证检测并映射结果

- 对每一项技术，与 `detection-and-logging-coverage` 配合，确认日志源采集到了它，检测规则触发并得到了分诊——这才是真正的目标。
- 把模拟结果和评估项目中的其他所有发现项都映射到 ATT&CK 战术和技术，用覆盖热力图而不是大段文字来表达差距。

## 记录发现项

按照 `risk-scoring` 的结构把每一项写入 `engagement/findings/`：哪项技术、在哪里（已脱敏的主机/网段、ATT&CK ID）、证据（是否记录了日志、是否告警、检测耗时）、业务影响、修复措施（增加遥测、调优检测、加固控制措施），以及框架参考（MITRE ATT&CK、NIST CSF 2.0 的“检测”和“响应”、PTES / OSSTMM 方法论）。任何采集到的机密信息都按 `safety-ruleset` 处理。

## 使用 Axoltek 运行

Axoltek 不会替您运行 CALDERA 或 Atomic Red Team。它提供两项小型的内置第 3 级检测检查、一份由明确标注的无害操作组成的重放计划，以及报告中映射到 ATT&CK 的攻击图。Axoltek 把这些内置检查视为**第 3 级**（两位不同的批准人、一张变更工单和一份回滚计划），这比本技能对团队自行运行的模拟所要求的第 2 级更严格。

**图形界面路径（用 `tools/easy-run.ps1 -Gui` 启动仪表板）：**

1. 卡片 **“02 · 执行层级与治理”**（标签 `gui.card_tier`，帮助 `tier`）：选择第 3 级。
2. **“您批准的第 3 级任务（默认均未批准）”**（标签 `gui.legend_t3`；两个任务列表的帮助都是 `tier.tasks`）：只勾选已约定的任务：
   - `T3-PURPLE-TELEMETRY-01`：在运行 Axoltek 的电脑上执行一条无害的发现命令（`whoami /groups`），并检查本地日志记录和 Defender/Sysmon 是否在运行。它会打印一个供 SOC 使用的关联 ID。
   - `T3-TELEMETRY-REPLAY-01`：只写出一份重放**计划**，不会替您运行任何操作。
3. **“第 3 级双重批准治理与审计记录”**（标签 `gui.tier3_heading`，帮助 `tier.tier3`）：两位不同的批准人、变更工单和回滚计划。此外还必须先手动编辑 `scope.json` 中的 `tier3Governance`。
4. 卡片 **“安全工具”**（标签 `gui.card_tools`，帮助 `tools`）可以安装 MITRE CALDERA 和 Atomic Red Team。安装时会附带“仅限授权使用”的警告；运行它们仍然是按本技能第 2 级规则、由团队执行的步骤。
5. 卡片 **“04 · 交付物与管理层中心”**（标签 `gui.card_deliverables`，帮助 `deliverables`）：HTML 仪表板会显示攻击图以及每个发现项上的 ATT&CK ID。

**CLI：**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

重放操作包括：`test_account`（带标注的账户，硬性有效期最多 4 小时，绝不加入任何组）、`dns_canary` 和 `owned_endpoint`（仅限 `scope.inScopeDomains` 中组织自有的名称），以及 `caller_identity`（最多 20 次调用，每次间隔至少 3 秒）。对于 `verify-cleanup`，`--output` 是计划中事后检查打印出的确切文字；只有当这段文字是 `NOT FOUND` 时才会被接受。

**输出存放位置（评估项目文件夹）：**

- `replay/replay-plan-<run>.md` 和 `.json`：在时间窗口内手动执行的计划。
- `replay/replay-results.json`：每项操作的告警 ID 以及清理检查结果。
- `assets/tier23-validation-results.json`：第 3 级任务记录和证明。
- `assets/attack-graph.json`：随报告生成的攻击图。
- `report/`：生成的报告。

**如何检查结果（如实说明已证明了什么）：**

- 在记录 SOC 结果之前，金丝雀记录会显示 `CANARY_EXECUTED_AWAITING_CONFIRMATION`。只有一份证明才能把它变为 `TELEMETRY_VERIFIED`（告警已触发）或 `GAP_CONFIRMED`（`-SiemNoAlert`）。本地传感器在运行**并不能**证明 SIEM 发出了告警。
- 重放任务始终记录为 `NOT_EXECUTED`，因为它由操作员执行。
- 每次重放后都运行 `overdue`。其中列出的任何一次运行，都表示有测试账户已过期却没有经过验证的删除：请在关闭时间窗口前把它清理掉。

## 防护规则

- 没有每次运行的第 2 级批准、约定的技术清单和经过测试的清理计划，就不进行任何模拟。如果运行偏离了已批准的清单，请停下并重新确认。
- 绝不运行破坏性技术、真实的勒索软件/擦除型恶意软件、数据窃取，或在演练结束后仍然存在的持久化机制——证明一个差距并不需要造成实际影响。
- 只在范围内的目标上操作；不要为了展示能走多远而横向移动。在 `activity-log.md` 中记录每一次运行；对不确定的步骤，通过 `engagement-orchestrator` 上报。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | 您批准的第 3 级任务（默认均未批准） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | 第 3 级双重批准治理与审计记录 |
| `gui.card_tools` | Security Tools | 安全工具 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
<!-- labels:end -->
