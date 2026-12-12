<!-- translation: lang=zh-Hant source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 風險評分

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

一致性是關鍵：同一個弱點，無論由哪個工作流或哪次工作階段發現，都必須得到相同的評等。用同樣的方法為每個發現事項評分，並用同樣的結構記錄，這樣最終報告排序的就是一份統一、可比較的清單。

## 如何評等：技術嚴重度 × 業務背景

**1. 技術嚴重度（從 CVSS 開始）。**每個委託只使用**一個** CVSS 版本為弱點評分，並記錄使用的是哪個版本。預設使用 CVSS v3.1（大多數廠商公告和 NVD 資料仍以它發布）；只有當整個委託都使用 v4.0 時才使用 v4.0。絕不在同一份登記冊中混用版本，因為同一個向量會得出不同的分數。規則：

- 記錄**向量字串**和 `cvss_version`；分數由官方 FIRST 計算器（或能重現其結果的程式碼）依向量計算得出，絕不手動輸入，也絕不依嚴重度字眼猜測。
- 如果該 CVE 已有廠商或 NVD 的向量，請使用它並註明來源。否則請自己寫出向量，並說明任何沒有把握的指標。
- 如果無法建立向量（例如設定或流程方面的缺口），請寫 `cvss: n/a (not scored)` 和 `cvss_version: n/a`，並依第 3 步的定義為發現事項評等。不要預設填 5.0。

基本分數提供一個站得住腳的起始區間：

| CVSS 基本分數 | 起始區間 |
|---|---|
| 9.0–10.0 | 嚴重（Critical） |
| 7.0–8.9 | 高（High） |
| 4.0–6.9 | 中（Medium） |
| 0.1–3.9 | 低（Low） |

**2. 依業務背景調整**（上調或下調一個區間，並在發現事項中說明理由）：

- **暴露程度**——面向網際網路，或任何員工都能存取 → 上調；隔離在只有少數人能存取的分段管理 VLAN 中 → 下調。
- **資料／功能敏感度**——涉及個人資料、財務系統、權威的土地／檔案資料，或具國家重要性的系統 → 上調。
- **目前的可利用性**——已有公開的利用程式碼、不需要驗證、已列入 CISA 已知遭利用弱點目錄（KEV），或 EPSS 機率很高 → 上調。記錄 KEV 狀態、EPSS 分數／百分位數以及快照日期（見 `threat-intel-and-vuln-prioritisation`）；威脅情資會過時。
- **補償性控制措施**——確實已被網路分段、MFA、WAF、Zscaler 零信任代理、EDR 或能抓到它的監控所緩解 → 下調（寫明是哪項控制措施，以及您如何核實它確實適用）。
- **攻擊路徑串聯**——作為嚴重等級攻擊路徑中跳板的中等級發現事項，依該路徑的嚴重度報告，並交叉參照。

**3. 對照定義進行合理性檢查：**

- **嚴重**——極易利用、影響大，很可能導致網域／租用戶／資料遭入侵；立即修復（緊急變更）。
- **高**——嚴重，只需適度努力或滿足一定條件即可利用；在幾天內修復。
- **中**——確實存在的弱點，需要串聯或滿足條件；在幾週內修復。
- **低**——輕微／縱深防禦／強化；有機會時修復。
- **資訊**——沒有直接風險；記錄以供了解。

**4. 用 SSVC 式邏輯決定回應方式**（適用於以 CVE 為基礎的發現事項）：把遭利用狀態（正在遭利用／有 PoC／無）、暴露程度和對任務的影響組合成一個 `ssvc_decision`：**Act**、**Attend**、**Track\*** 或 **Track**（尚未做出決定時寫 `not assessed`）。決策決定修復時程；嚴重度區間決定排序。使用 `ssvc` 鍵的舊發現事項仍可被 `build-report.ps1` 讀取（舊別名）；新發現事項請寫 `ssvc_decision`。

任何與 CVSS 起始區間不同的最終嚴重度，都需要一段書面理由，說明是哪個業務背景因素造成了調整。請寫在 `severity_rationale`（一行）中，報告會把它顯示在風險背景旁邊。

## 發現事項結構（`engagement/findings/` 中每個發現事項一個檔案）

這與 `tools/templates/finding.template.md` 是同一份約定，`tools/ConvertTo-Findings.ps1` 依它寫出，`tools/build-report.ps1` 依它產生報告。請嚴格使用這些鍵名；報告不認得的鍵不會被顯示。每個值都保持在一行內。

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

### 已確認與潛在（認證式檢查）

我們有多確定某個弱點存在，與它有多嚴重是兩回事。兩者都要保留：

- **potential（潛在）**：依透過網路看到的版本橫幅比對（`nvd-banner`）。向後移植和廠商修補經常會讓橫幅產生誤導，因此請視為「可能」。
- **likely (credentialed version)（很可能，認證式讀取的版本）**：已透過登入讀取到確切的安裝版本，但公告資料無法給出確定結論。
- **confirmed (credentialed)（已確認，認證式檢查）**：權威來源（Microsoft 更新資料、經由 OSV 的發行版套件公告、endoflife.date 或強化規則）與安裝版本一致。

認證式收集（使用登入資訊的 WinRM 或 SSH）屬於**Tier 2**。它需要已簽署的授權、在第一次連線前於圖形介面中核准的 SSH 主機金鑰，以及使用者只在圖形介面中或在自己電腦的環境變數中輸入的登入資訊（Linux 使用 SSH 金鑰，絕不使用密碼）。絕不要在聊天中向使用者索取密碼、金鑰或權杖。

當認證式檢查確認了某個潛在發現事項時，報告會把它們合併為一個發現事項。當權威資料顯示修補已經安裝時，該潛在發現事項會被排除，並連同其來源和資料日期分開列出。不要因為發現事項變為已確認就提高嚴重度，也不要因為它只是潛在就降低嚴重度：信賴度改變的是措辭和重新測試的急迫性，而不是 CVSS 向量。

缺少套件修補、而且**廠商尚未提供修補**的情況仍然是一個發現事項（依其最嚴重的 CVE 評等；修復措施是緩解和監控）。

### 情資來源的新鮮度

KEV、EPSS、Microsoft 更新資料、OSV 公告和 endoflife.date 都是快照。一定要把快照日期寫入 `kev` 和 `epss`，並說明產生報告時資料有多舊。來自幾天前資料的 KEV 狀態可能有誤：在依據「no (not in KEV)」（不在 KEV 中）做判斷之前，請先重新整理資料。

## 規則

- 保持狀態如實。**candidate** = 有待分析人員驗證的原始工具訊號或啟發式結果；**validated** = 確定性的唯讀觀察結果；**confirmed** = 分析人員已確認並描述了利用／觀察路徑。自動化只會寫入 `candidate` 或 `validated`；只有分析人員才能寫入 `confirmed`。絕不為了提高嚴重度而提升發現事項的狀態。自動掃描器的命中、啟發式結果，以及任何證據標示為「unconfirmed」（未確認）的內容，一律從 `candidate` 開始。合成／示範資料（`synthetic: true`）在真實報告中絕不算作發現事項。
- 每個嚴重／高等級的發現事項都需要證據和具體、可以直接交給負責人的修復措施——團隊無法據以行動的發現事項只算半個發現事項。
- 去除重複：同一根本原因出現在 40 台主機上，是一個附有受影響數量的發現事項，而不是 40 個發現事項。請列出每個受影響的資產（或給出數量並指向完整清單），確保去除重複絕不會讓某台主機漏掉修復。

## 使用 Axoltek 執行

- **圖形介面：**評分會在執行期間自動進行（`gui.btn_run`，「執行安全評估」；說明 ID `run.controls`）。在 `wiz.cw_vuln_title`「這台電腦上的弱點資料」區段（說明 ID `vulndata`）讓弱點資料保持新鮮。認證式檢查結果顯示在 `wiz.cw_res_title`「認證式檢查結果」（說明 ID `cred.results`）下。在卡片 `gui.card_deliverables`（說明 ID `deliverables`）中查看評分後的清單。
- **CLI**（PowerShell，在儲存庫根目錄中，先執行 `$env:PYTHONPATH = 'tools'`）：

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  CVSS 輔助工具會印出 `(base score, severity, impact, exploitability)`，例如 `(9.8, 'Critical', 5.87, 3.89)`。
- **結果存放位置：**`findings/` 中的發現事項檔案（每個發現事項一個）、`report/report-model.json` 中充實後的事實（`in_cisa_kev`、`epss_score`、`epss_percentile`、`confidence_badge`、`disproved_findings`），以及 `lifecycle/triage.json` 中的分析人員狀態、SLA 到期日和修復所需時間。
- **層級：**評分本身不需要層級（它只讀取檔案）。*confirmed* 發現事項背後的認證式證據是在 Tier 2 收集的。
- **檢查結果：**`report/report-model.json` 中每個嚴重／高等級的發現事項都有證據和修復措施；`kev` 和 `epss` 帶有快照日期；沒有任何 `confidence: potential` 的發現事項被描述為已確認；`lifecycle.store metrics` 顯示的逾期數量符合您的預期。

---

**語言。**如果使用者以中文書寫，請以中文回答。本檔案是 `SKILL.md` 的繁體中文版：請使用這裡的用語以及下表中介面的確切標籤。指令、參數、檔案名稱和技能名稱保留英文。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 執行、緊急停止與重新開始 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | 這台電腦上的弱點資料 |
| `help.vulndata.title` | Vulnerability data | 弱點資料 |
| `wiz.cw_res_title` | Credentialed results | 認證式檢查結果 |
| `help.cred.results.title` | Credentialed results | 認證式檢查結果 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付成果（報告） |
<!-- labels:end -->
