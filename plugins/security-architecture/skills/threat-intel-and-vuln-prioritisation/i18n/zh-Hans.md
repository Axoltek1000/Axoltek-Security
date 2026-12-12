<!-- translation: lang=zh-Hans source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 威胁情报与漏洞优先级排序

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

CVSS 基础分只说明一个缺陷在理论上有多严重，却完全不说明是否有人正在利用它。本技能用威胁情报——是否已知被利用、被利用的概率——来充实环境中的发现项，让机构先修补真正重要的问题，而不是去追逐那些没有攻击者碰过的高 CVSS 分数。

**前提条件**：已通过范围确认，并且 `engagement/findings/` 中已有来自 `vulnerability-scanning` 和 `patch-and-eol-review` 的发现项。这是在 `safety-ruleset` 约束下对已收集数据进行的只读分析（第 1 级）。

## 充实发现项

1. **先看 CISA KEV**。凡是列入“已知被利用漏洞”目录的，都正在被实际利用——无论 CVSS 多少，都应优先修补。
2. **加上 EPSS**。FIRST 的漏洞利用预测评分系统（EPSS）给出某个 CVE 在近期被利用的概率；用它来为（暂时）还没有进入 KEV 的大量漏洞排序。
3. **厂商修复数据优先于 NVD 推测**。对于用凭证读取过的主机，使用厂商自己的修复数据：Windows 使用 Microsoft 安全响应中心（MSRC），Linux 软件包使用 OSV.dev 的发行版公告（Linux 软件包绝不使用 NVD：发行版会向后移植修复，NVD 的版本范围会造成误报），已不再获得任何修复的产品使用 endoflife.date。
4. **可选的情报共享**。如果机构参与了情报共享社区，MISP 可以接收并关联 IOC 和社区情报。这里的工具由团队运行，仅为示例。

## 衡量每个发现项的确定程度

既要根据被利用情况，也要根据证据强度来排定优先级。Axoltek 为每个 CVE 发现项标注置信度：

- **confirmed (credentialed)（已确认，凭证检查）**：已在主机上读取到安装的版本，且厂商数据表明它存在漏洞。请优先处理这些。
- **likely (credentialed version)（很可能，凭证读取的版本）**：已在主机上读取到版本，但匹配不那么精确（例如按用户安装，或产品对应关系较宽松）。
- **potential (version-based)（潜在，基于版本）**：仅根据网络服务横幅推测。绝不要称其为已确认。之后的凭证读取要么确认它（合并为一个发现项），要么排除它（列在报告的“已排除”附录中，而不是删除），要么仍无定论。

一个列入 KEV 但仅为“潜在”的 CVE，仍然需要尽快*核实*，但要采取的行动是“在主机上确认”，而不是“这台主机已被入侵”。

## 用 SSVC 式逻辑做决策

把三个维度组合成一个决策，而不是一个单一数字：

- **被利用情况**——正在被利用（KEV）/ EPSS 高 / 未观察到。
- **暴露程度**——面向互联网 / 已分段隔离 / 仅限内部。
- **业务影响**——受影响系统和数据的重要程度。

把组合结果对应到**立即处理 / 排期处理 / 暂缓**。暴露在外的关键系统上的已知被利用缺陷，即使 CVSS 中等，也要立即处理；隔离的低价值主机上、EPSS 接近零的高 CVSS 问题，可以排期或暂缓。

## 记录发现项

按照 `risk-scoring` 的结构把充实后的信息写回 `engagement/findings/`：在每个受影响的发现项中加上 KEV 状态、EPSS 百分位、SSVC 式决策及理由，并相应调整严重度。框架参考：CISA KEV、FIRST EPSS、SSVC、NIST CSF 的“识别”、CIS Control 7 “Continuous Vulnerability Management”。本技能明确用于补充并支撑 `risk-scoring`——它改变的是严重度和处理顺序，不会另建一套发现项。通过 `engagement-orchestrator` 安排顺序。

## 防护规则

- 这只是对现有发现项的分析（第 1 级）；它不会为确认可利用性而扫描、探测或利用任何目标。
- 威胁情报过时得很快——记录 KEV/EPSS 快照的日期，避免把过时的充实结果误当作最新。超过 7 天的情报不得称为最新。
- 存在公开的概念验证代码，本身绝不会提高优先级或缩短期限；请根据 KEV、EPSS、暴露程度和影响做决策。
- 哪些具体系统带有被利用的缺陷属于敏感信息；请按 `safety-ruleset` 处理，并在 `activity-log.md` 中记录分析运行。

## 使用 Axoltek 运行

大部分工作会自动完成：每次生成报告时，都会根据离线情报缓存（`data/intel-cache/`）为每个 CVE 发现项加上 CISA KEV 状态、EPSS 分数和 SSVC 式决策。您的任务是让数据保持新鲜，并如实解读结果。

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`）。

1. 查看 **“AI 攻击者防御”** 卡片（`aad.title`，帮助 ID `aad`）上的 **INTEL** 标记。FRESH = 24 小时以内，STALE = 不超过 7 天，NOT CURRENT = 更旧。如果不是 FRESH，请先刷新，再依据排序结果。
2. 在凭证检查向导中，第 5 步显示 **“Vulnerability data on this computer”**（这台电脑上的漏洞数据；`wiz.cw_vuln_title`，帮助 ID `vulndata`）。**“Download the latest vulnerability data”**（下载最新漏洞数据；`wiz.cw_vuln_download`）会获取公开的 MSRC、OSV 和 endoflife.date 数据。只下载公开数据；不会发送任何有关网络的信息。
3. 下载之后，在 **“Credentialed results”**（凭证检查结果；帮助 ID `cred.results`）下按 **“Re-check with latest vulnerability data”**（用最新漏洞数据重新检查；`wiz.cw_rematch_btn`）。它会离线重新匹配，不会再次登录。
4. 从 **“04 · 交付物与管理层中心”**（`gui.card_deliverables`，帮助 ID `deliverables`）打开报告。发现项会显示 KEV、EPSS、SSVC 决策和置信度标记。

图形界面目前还没有用于 KEV 快速通道或政府公告源的按钮；请使用下面的 CLI。

**CLI**。在仓库根目录运行。运行 `python -m axoltek...` 命令之前，请在 PowerShell 中设置 `$env:PYTHONPATH='tools'`，或在 bash 中设置 `PYTHONPATH=tools`。

| 任务 | 命令 |
|---|---|
| 刷新 KEV、Tor 出口列表和 abuse.ch Feodo | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| 刷新 EPSS 和 NVD 产品索引 | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| 刷新 MSRC、OSV 和 endoflife.date | `./tools/Update-Utilities.ps1 -UpdateVulnContent` 或 `python -m axoltek.intel.vuln_content_sync` |
| 显示漏洞数据的新鲜度（不联网） | `python -m axoltek.intel.vuln_content_sync --status` |
| 离线重新匹配评估项目 | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| 带期限的 KEV 紧急列表（离线） | `python -m axoltek.intel.kev_fastlane <eng>`；加上 `--delta-only` 只看上次 KEV 快照之后新增的 CVE |
| 获取政府公告，再与资产清单匹配 | `python -m axoltek.intel.advisories --update`，然后 `python -m axoltek.intel.advisories --engagement <eng>` |
| 用新的充实结果重新生成报告 | `python -m axoltek.report.cli render <eng>` |

下载需要明确执行，并需要互联网连接。匹配和生成报告都在离线状态下进行。

**输出位置**。情报源缓存：`data/intel-cache/`（只在运行时生成，绝不随产品发布；新鲜度记录在 `data/intel-cache/manifest.json` 中）。每个评估项目：`<eng>/assets/host-vuln-status.json`（按主机、按 CVE 的状态）、`<eng>/findings/f-vuln-cred-*.md`（凭证检查）、`<eng>/findings/f-vuln-*.md`（潜在，基于横幅）、`<eng>/findings/f-eol-*.md`（生命周期结束）、`<eng>/intel/kev-emergency.json` 和 `<eng>/intel/kev-version-checks.json`（快速通道）、`<eng>/intel/advisory-matches.json`（公告）。充实后的视图在 `<eng>/report/` 中。

**层级**。第 1 级。下载公开情报源不接触任何目标；所有匹配都在本地完成。

**如何验证。**`vuln_content_sync --status` 和 INTEL 标记会给出每个情报源的时长。快速通道会打印 `KEV emergency items: N`；每一项都有以小时计的期限（默认：与勒索软件相关的 KEV 为 24 小时，面向互联网的为 48 小时，内部的为 7 天）。在报告中，检查列入 KEV 的发现项是否带有 KEV 标记，以及“潜在”发现项没有被说成已确认。如果某个情报源缺失，请说明相关检查未评估。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `aad.title` | AI-Adversary Defence | AI 攻击者防御 |
| `help.aad.title` | AI-Adversary Defence | AI 攻击者防御 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | 这台电脑上的漏洞数据 |
| `help.vulndata.title` | Vulnerability data | 漏洞数据 |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | 下载最新的漏洞数据 |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 使用最新漏洞数据重新检查 |
| `help.cred.results.title` | Credentialed results | 凭证检查结果 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付物（报告） |
<!-- labels:end -->
