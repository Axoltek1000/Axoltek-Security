<!-- translation: lang=zh-Hant source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Active Directory 審查

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

Active Directory 是最重要的核心資產：它負責驗證使用者，並授予其他所有系統都信任的權限。只要一個權限過大的帳戶或一個設定錯誤的 ACL，就可能讓攻擊者拿下整個網域。這項審查會以防禦的角度找出這些路徑，並為每一條路徑搭配修正方式，搶在任何有敵意的人之前發現它們。

**前提條件：**已通過範圍確認，目標網域／樹系已列在 `engagement/scope.md` 中，且您在 `safety-ruleset` 的約束下作業。以最小權限帳戶進行唯讀列舉屬於 Tier 1（自主）。任何認證資訊測試、密碼噴灑或實際的權限提升驗證都屬於 Tier 2（需要明確的人工核准、不可造成帳戶鎖定，並優先採用唯讀的證明方式）。破壞性動作、阻斷服務（DoS）或資料外洩在任何層級都是禁止的。主機層級的背景資訊請與 `internal-network-pentest` 協調。

## 特權群組與管理員分層的衛生

- 列舉 Domain Admins、Enterprise Admins、Schema Admins、Administrators 以及 Account/Backup Operators 的成員。標記多餘、閒置以及可以降低權限的人員帳戶。修正方式：讓第 0 層群組幾乎保持空白，並採用即時（just-in-time）授權。
- 追查巢狀群組——一個看似無害、卻被巢狀加入 Domain Admins 的群組，就是一條隱藏的路徑。
- 檢查管理員分層：第 0 層（網域／DC 控制）的管理員必須使用專用帳戶和**乾淨的來源**（特權存取工作站），絕不登入第 1／2 層主機，以免認證資訊被竊取。修正方式：強制執行登入限制和驗證原則孤島（authentication policy silos）。

## 帳戶、服務帳戶與 Kerberos 暴露

- 找出過時／閒置的帳戶（超過 90 天未登入）、已停用但仍有特權的帳戶，以及孤立帳戶（沒有擁有者／已離職）。修正方式：先停用，再移除。
- 審查服務帳戶：有 SPN 的帳戶可能遭受 Kerberoasting，而設定為「不需要預先驗證」的帳戶可能遭受 AS-REP roasting。這些帳戶上弱或舊的密碼才是真正的風險。修正方式：使用群組受管理的服務帳戶（gMSA）、長且隨機的密碼，並移除不必要的 SPN／預先驗證豁免。
- 委派：標記**不受限制的**委派（風險最高），並審查受限制委派和以資源為基礎的受限制委派（RBCD）是否有範圍過廣的目標。修正方式：移除不受限制的委派；把第 0 層帳戶標示為敏感且不可委派。

## ACL、GPO 與本機管理員

- 尋找特權使用者、群組和 OU 上危險的物件 ACL（GenericAll/WriteDACL/WriteOwner），這些 ACL 會讓低權限帳戶改寫權限——這是一條常見且不易察覺的提權路徑。修正方式：重設為最小權限，並稽核 AdminSDHolder。
- 審查 GPO 安全性：誰能編輯已連結的 GPO，以及是否有 GPO 推送弱設定或密碼。修正方式：限制編輯權限，移除內嵌的機密。
- 確認 LAPS（或 Windows LAPS）會為每台主機產生隨機的本機管理員密碼，且讀取權限受到限制。修正方式：部署 LAPS；淘汰共用的本機管理員密碼。

請以「錯誤設定與修正方式」的層次描述提權路徑，而不是以武器化工具的方式描述。團隊在授權下執行的唯讀圖譜／設定工具僅為示例：BloodHound/SharpHound 用於繪製攻擊路徑圖，PingCastle 和 Purple Knight 用於評分式的態勢檢查。請記錄工具和版本。透過實際提權來驗證某條路徑屬於 Tier 2。

## 記錄發現事項

以 `risk-scoring` 的結構把每一項寫入 `engagement/findings/`：是什麼、在哪裡（遮蔽後的帳戶／主機數量）、證據（列舉輸出或工具 ID，加上您的說明）、業務影響、修正方式（具體的設定變更），以及框架參考（Essential Eight 的「限制管理權限」和「多重要素驗證」、CIS Controls 5 與 6、NZISM 存取控制、NZ PSR、NIST CSF 2.0 Protect）。依照 `safety-ruleset` 處理任何發現的認證資訊：遮蔽，絕不貼上。

## 使用 Axoltek 執行

Axoltek 會自動化這項審查的一部分。請清楚告訴使用者哪些有涵蓋、哪些沒有。

**哪些會自動執行（Tier 1、唯讀）。**每次完整執行的第 3b 階段（`tools/Invoke-ExpandedDiscovery.ps1`，模組 2）會透過 LDAP 讀取目錄：閒置帳戶、永不過期的密碼、「不需要密碼」的帳戶、有 SPN 的使用者帳戶（可遭受 Kerberoasting）、不受限制的委派、過時的 `adminCount=1` 帳戶、沒有 LAPS 的電腦、AD CS ESC1 範本、非預設的 DCSync 權限、不在 Protected Users 中的第 0 層帳戶，以及 gMSA 的使用情形。它會**以評估用電腦上已登入的 Windows 使用者身分**執行，而且只在以下情況執行：

- 評估用電腦已加入網域，且
- 該網域已列在 `engagement/scope.json` 的 `identityScope.adDomains` 下（例如 `"identityScope": { "adDomains": ["corp.example.test"] }`）。圖形介面目前不會填寫這份清單，因此請手動把它加入 `scope.json`。沒有列出的網域會被略過，執行記錄會寫明「not in scope」。

讀取網域控制站的登錄（LDAP 簽署、通道繫結、NTLM 稽核）還需要在 `scope.json` 中設定 `identityScope.readDcRegistry: true`，因為沒有明確選擇加入時，絕不會接觸網域控制站。

**哪些需要 Tier 2。**讀取成員電腦上的設定（是否使用 LAPS、本機管理員成員、WDigest、LSA 保護、LM/NTLMv1、SMB 簽署、DC 上的 Print Spooler）是一項透過 WinRM 進行的 Windows 認證式檢查。它屬於 Tier 2：由操作員在圖形介面中開啟，並且只在圖形介面中輸入服務帳戶的詳細資料。**絕不要求使用者在對話中輸入密碼、機密或雜湊值。**如果他們開始這樣做，請阻止他們，並引導他們使用圖形介面的輸入框。請使用在範圍內 OU 上具有本機管理員權限的專用服務帳戶（不是 Domain Admin），並在掃描結束後停用它。

**圖形介面路徑**（`python tools/gui_server.py`，或 `easy-gui.bat`／`easy-gui.sh`）：

1. 卡片 `gui.card_scope`（「01 · 範圍與委託」，說明 `scope`）：設定並授權委託（`gui.btn_apply_auth`，說明 `scope.authorize`）。
2. 卡片 `wiz.cw_title`（「檢視電腦內部（認證式檢查）」，說明 `cred.wizard`）：勾選 `wiz.cw_domain_label`（「Windows 網域」，說明 `cloud.domain`），填寫 `wiz.cw_2a_title`（「Windows 電腦」，說明 `cred.windows_depth`），然後在完整執行之前先使用「Test on one computer」（在一台電腦上測試）。
3. 卡片 `gui.card_tier`（「02 · 執行層級與治理」，說明 `tier`）：為認證式主機檢查選擇 Tier 2。只有在核准者同意進行本機認證資訊態勢檢查時，才在 `gui.legend_t2`（說明 `tier.tasks`）下勾選 `T2-CRED-AUDIT-01`。Tier 3 ITDR 誘餌 `T3-IAM-CANARY-01`（在 `gui.tier3_heading` 下，說明 `tier.tier3`）只是一份計畫：不會送出任何東西；由操作員觸發誘餌並記錄 SIEM 的結果。
4. 按 `gui.btn_run`（「執行安全評估」）。
5. 在卡片 `gui.card_deliverables`（說明 `deliverables`）和 `wiz.cw_res_title`（「認證式檢查結果」，說明 `cred.results`）中閱讀結果。

**CLI**（在儲存庫根目錄執行）：

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

Python 模組從 `tools` 資料夾執行（它們沒有安裝成套件），因此委託資料夾在上一層：

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

認證式主機收集（WinRM）只能透過圖形介面或執行器執行，因為密碼絕不能放在命令列上傳遞。

**輸出存放位置**（在委託資料夾內）：

| 檔案 | 內容 |
|---|---|
| `assets/ad-identity-posture.json` | 目錄計數和遮蔽後的樣本；`queryErrors` 和 `skippedReason` 會說明哪些沒有評估 |
| `assets/host-config.json` | 透過 WinRM 讀取的每台主機設定（Tier 2） |
| `assets/tier23-validation-results.json` | Tier 2／3 任務的結果（`GAP_CONFIRMED`、`CONTROL_VERIFIED`、`NOT_EXECUTED`） |
| `findings/F-*.md` | AD 發現事項（Kerberoasting 暴露、閒置帳戶、永不過期的密碼、不受限制的委派、ESC1、DCSync、Protected Users、LDAP 簽署）以及 `F-HARDEN-*` 主機規則，例如 `AXH-WIN-009`（LAPS）、`AXH-WIN-013`（多餘的本機管理員）、`AXH-WIN-014`（WDigest）、`AXH-WIN-015`（LSA 保護）、`AXH-WIN-016`（LM/NTLMv1） |
| `report/posture-report.html` | 報告，包含框架缺口檢視 |

**已確認與潛在。**直接從目錄讀取的計數（例如「12 個帳戶具有不受限制的委派」）是已確認的事實。「可遭受 Kerberoasting」代表該帳戶*可能*遭到離線攻擊；Axoltek 不會破解任何東西，因此除非經核准的 Tier 2 測試證明了這一點，否則不要宣稱某個密碼很弱。`null` 計數或 `queryErrors` 中的項目代表「未評估」，絕不代表「乾淨」。

**框架與證據。**在 `wiz.fw_title`（「Frameworks in the report」，報告中的框架，說明 `frameworks`）中選擇框架。若要把結果交給稽核人員，請在 `wiz.pack_title`（「Auditor evidence pack」，稽核證據包，說明 `auditorpack`）中建立證據包，或在 `tools` 資料夾中執行 `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`。

**如何檢查結果。**開啟 `assets/ad-identity-posture.json`，確認 `domainJoined` 為 `true` 且 `skippedReason` 為空。如果網域被略過，請修正 `identityScope.adDomains` 後重新執行。每個發現事項都會註明其證據檔案；在回報之前，請以 Active Directory 使用者和電腦或 PingCastle 抽查其中一項計數。

## 防護原則

- 預設以最小權限帳戶進行唯讀列舉；審查期間絕不修改 AD 物件、GPO 或群組成員。
- 沒有 Tier 2 核准和不會造成帳戶鎖定的計畫，就不進行密碼噴灑或認證資訊測試（遵守帳戶鎖定閾值；嚴格限制速率）。
- 絕不外洩目錄資料庫或認證資訊資料。在 `activity-log.md` 中記錄每個動作；不確定的步驟請透過 `engagement-orchestrator` 呈報。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `gui.btn_apply_auth` | Apply Authorization | 套用授權 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 檢視電腦內部（認證式檢查） |
| `wiz.cw_domain_label` | Windows domain | Windows 網域 |
| `wiz.cw_2a_title` | Windows computers | Windows 電腦 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您核准的 Tier-2 任務（預設不核准任何項目） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 雙重核准治理與稽核紀錄 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `wiz.cw_res_title` | Credentialed results | 認證式檢查結果 |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
<!-- labels:end -->
