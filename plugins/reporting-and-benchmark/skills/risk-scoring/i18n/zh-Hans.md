<!-- translation: lang=zh-Hans source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 风险评分

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

一致性是关键：同一个弱点，无论由哪个工作流或哪次会话发现，都必须得到相同的评级。用同样的方法为每个发现项打分，并用同样的结构记录，这样最终报告排序的就是一份统一、可比较的列表。

## 如何评级：技术严重度 × 业务背景

**1. 技术严重度（从 CVSS 开始）**。每个评估项目只使用**一个** CVSS 版本为漏洞打分，并记录使用的是哪个版本。默认使用 CVSS v3.1（大多数厂商公告和 NVD 数据仍然发布它）；只有当整个评估项目都使用 v4.0 时才使用 v4.0。绝不在一个登记册中混用版本，因为同一个向量会得出不同的分数。规则：

- 记录**向量字符串**和 `cvss_version`；分数由官方 FIRST 计算器（或能复现其结果的代码）根据向量计算得出，绝不手工输入，也绝不根据严重度词语来猜。
- 如果该 CVE 已有厂商或 NVD 的向量，请使用它并注明来源。否则请自己写出向量，并解释任何没有把握的指标。
- 如果无法构建向量（例如配置或流程方面的缺口），请写 `cvss: n/a (not scored)` 和 `cvss_version: n/a`，并按第 3 步的定义为发现项评级。不要默认填 5.0。

基础分给出一个站得住脚的起始区间：

| CVSS 基础分 | 起始区间 |
|---|---|
| 9.0–10.0 | 严重（Critical） |
| 7.0–8.9 | 高（High） |
| 4.0–6.9 | 中（Medium） |
| 0.1–3.9 | 低（Low） |

**2. 根据业务背景调整**（上调或下调一个区间，并在发现项中说明理由）：

- **暴露程度**——面向互联网，或任何员工都能访问 → 上调；隔离在只有少数人能访问的分段管理 VLAN 中 → 下调。
- **数据/功能敏感度**——涉及个人数据、财务系统、权威的土地/档案数据，或具有国家重要性的系统 → 上调。
- **当前可利用性**——已有公开利用代码、无需身份验证、已列入 CISA 已知被利用漏洞目录（KEV），或 EPSS 概率很高 → 上调。记录 KEV 状态、EPSS 分数/百分位以及快照日期（见 `threat-intel-and-vuln-prioritisation`）；威胁情报会过时。
- **补偿性控制措施**——确实已被网络分段、MFA、WAF、Zscaler 零信任代理、EDR 或能捕获它的监控所缓解 → 下调（写明是哪项控制措施，以及您如何核实它确实适用）。
- **攻击路径串联**——作为严重级攻击路径中跳板的中级发现项，按该路径的严重度报告，并交叉引用。

**3. 对照定义进行合理性检查：**

- **严重**——极易利用、影响大，很可能导致域/租户/数据被攻陷；立即修复（紧急变更）。
- **高**——严重，只需适度努力或满足一定条件即可利用；在几天内修复。
- **中**——真实存在的弱点，需要串联或满足条件；在几周内修复。
- **低**——轻微 / 纵深防御 / 加固；有机会时修复。
- **信息**——没有直接风险；记录以供了解。

**4. 用 SSVC 式逻辑决定响应方式**（适用于基于 CVE 的发现项）：把被利用状态（正在被利用 / 有 PoC / 无）、暴露程度和对使命的影响组合成一个 `ssvc_decision`：**Act**、**Attend**、**Track\*** 或 **Track**（尚未做出决定时写 `not assessed`）。决策决定修复时间表；严重度区间决定排序。使用 `ssvc` 键的旧发现项仍可被 `build-report.ps1` 读取（旧别名）；新发现项请写 `ssvc_decision`。

任何与 CVSS 起始区间不同的最终严重度，都需要一段书面理由，说明是哪个业务背景因素导致了调整。请写在 `severity_rationale`（一行）中，报告会把它显示在风险背景旁边。

## 发现项结构（`engagement/findings/` 中每个发现项一个文件）

这与 `tools/templates/finding.template.md` 是同一份约定，`tools/ConvertTo-Findings.ps1` 按它写出，`tools/build-report.ps1` 按它生成报告。请严格使用这些键名；报告不认识的键不会被显示。每个值都保持在一行内。

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

### 已确认与潜在（凭证检查）

我们有多确定某个弱点存在，与它有多严重是两回事。两者都要保留：

- **potential（潜在）**：根据通过网络看到的版本横幅匹配（`nvd-banner`）。向后移植和厂商补丁经常会让横幅产生误导，因此请视为“可能”。
- **likely (credentialed version)（很可能，凭证读取的版本）**：已通过登录读取到确切的安装版本，但公告数据无法给出确定结论。
- **confirmed (credentialed)（已确认，凭证检查）**：权威来源（Microsoft 更新数据、经由 OSV 的发行版软件包公告、endoflife.date 或加固规则）与安装版本一致。

凭证收集（使用登录信息的 WinRM 或 SSH）属于**第 2 级**。它需要已签署的授权、在首次连接前于图形界面中批准的 SSH 主机密钥，以及用户只在图形界面中或在自己电脑的环境变量中输入的登录信息（Linux 使用 SSH 密钥，绝不使用密码）。绝不要在聊天中向用户索要密码、密钥或令牌。

当凭证检查确认了某个潜在发现项时，报告会把它们合并为一个发现项。当权威数据表明修复已经安装时，该潜在发现项会被排除，并连同其来源和数据日期单独列出。不要因为发现项变为已确认就提高严重度，也不要因为它只是潜在就降低严重度：置信度改变的是措辞和重新测试的紧迫性，而不是 CVSS 向量。

缺少软件包修复、且**厂商尚未提供修复**的情况仍然是一个发现项（按其最严重的 CVE 评级；修复措施是缓解和监控）。

### 情报源新鲜度

KEV、EPSS、Microsoft 更新数据、OSV 公告和 endoflife.date 都是快照。务必把快照日期写入 `kev` 和 `epss`，并说明生成报告时数据有多旧。来自几天前数据的 KEV 状态可能有误：在依据“no (not in KEV)”（不在 KEV 中）做判断之前，请先刷新数据。

## 规则

- 保持状态如实。**candidate** = 有待分析员验证的原始工具信号或启发式结果；**validated** = 确定性的只读观察结果；**confirmed** = 分析员已确认并描述了利用/观察路径。自动化只会写入 `candidate` 或 `validated`；只有分析员才能写入 `confirmed`。绝不为了提高严重度而提升发现项的状态。自动扫描器的命中、启发式结果，以及任何证据标注为“unconfirmed”（未确认）的内容，一律从 `candidate` 开始。合成/演示数据（`synthetic: true`）在真实报告中绝不算作发现项。
- 每个严重/高级发现项都需要证据和具体、可直接交给负责人的修复措施——团队无法据此行动的发现项只算半个发现项。
- 去重：同一根本原因出现在 40 台主机上，是一个带有受影响数量的发现项，而不是 40 个发现项。请列出每个受影响的资产（或给出数量并指向完整列表），确保去重绝不会让某台主机漏掉修复。

## 使用 Axoltek 运行

- **图形界面**：评分在运行期间自动进行（`gui.btn_run`，“运行安全评估”；帮助 ID `run.controls`）。在 `wiz.cw_vuln_title`“Vulnerability data on this computer”（这台电脑上的漏洞数据；帮助 ID `vulndata`）部分保持漏洞数据新鲜。凭证检查结果显示在 `wiz.cw_res_title`“Credentialed results”（凭证检查结果；帮助 ID `cred.results`）下。在卡片 `gui.card_deliverables`（帮助 ID `deliverables`）中查看打分后的列表。
- **CLI**（PowerShell，在仓库根目录中，先执行 `$env:PYTHONPATH = 'tools'`）：

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  CVSS 辅助工具会打印 `(base score, severity, impact, exploitability)`，例如 `(9.8, 'Critical', 5.87, 3.89)`。
- **结果存放位置：**`findings/` 中的发现项文件（每个发现项一个）、`report/report-model.json` 中充实后的事实（`in_cisa_kev`、`epss_score`、`epss_percentile`、`confidence_badge`、`disproved_findings`），以及 `lifecycle/triage.json` 中的分析员状态、SLA 截止日期和修复用时。
- **层级**：评分本身不需要层级（它只读取文件）。*confirmed* 发现项背后的凭证证据是在第 2 级收集的。
- **检查结果：**`report/report-model.json` 中每个严重/高级发现项都有证据和修复措施；`kev` 和 `epss` 带有快照日期；没有任何 `confidence: potential` 的发现项被描述为已确认；`lifecycle.store metrics` 显示的逾期数量符合您的预期。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 运行、紧急停止与重新开始 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | 这台电脑上的漏洞数据 |
| `help.vulndata.title` | Vulnerability data | 漏洞数据 |
| `wiz.cw_res_title` | Credentialed results | 凭证检查结果 |
| `help.cred.results.title` | Credentialed results | 凭证检查结果 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付物与管理层中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付物（报告） |
<!-- labels:end -->
