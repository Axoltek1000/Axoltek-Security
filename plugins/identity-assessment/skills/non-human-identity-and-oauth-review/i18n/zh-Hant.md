<!-- translation: lang=zh-Hant source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 非人類身分（NHI）與 OAuth 同意態勢審查

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

在現代的大型企業和中型企業中，非人類身分（服務帳戶、Entra 應用程式註冊、AWS IAM 角色、Kubernetes 服務帳戶、CI/CD 權杖和 OAuth 整合）的數量是人類員工的 10 到 50 倍。由於 NHI 無法使用互動式 MFA，而且很少輪替認證資訊，它們是雲端與混合環境資安事件中最主要的持續性與權限提升途徑（例如 Midnight Blizzard 和 Scattered Spider 的攻擊行動）。

**前提條件：**已通過 `scope-and-authorization`，並在 `safety-ruleset` 的約束下作業。

## Tier 1——自主唯讀的 NHI 與 OAuth 清冊
1. **Entra ID／M365 與 Google Workspace 的 OAuth 應用程式同意授權：**
   - 列舉所有企業應用程式（`ServicePrincipal`）和 `OAuth2PermissionGrants`。
   - 標記授予未經驗證或第三方發行者的高風險委派或應用程式權限：`Mail.ReadWrite`、`Mail.Send`、`Files.ReadWrite.All`、`Directory.ReadWrite.All`、`RoleManagement.ReadWrite.Directory` 和 `AppRoleAssignment.ReadWrite.All`。
   - 確認**使用者同意**是否已停用，或僅限於經過驗證、且有管理員核准工作流程的發行者（`CIS M365 5.1.5`）。
2. **服務主體與應用程式註冊的認證資訊衛生：**
   - 找出持有有效密碼認證資訊（用戶端密碼）或有效期超過 365 天之憑證的應用程式註冊和服務主體，或擁有多組重疊且從未輪替之密碼的項目。
   - 標記任何被指派第 0 層目錄角色（`Global Administrator`、`Application Administrator`、`Cloud Application Administrator`、`Privileged Role Administrator`）的服務主體。
3. **地端 AD 服務帳戶：**
   - 找出被當作服務帳戶使用的互動式使用者帳戶（已設定 `servicePrincipalName` + `DONT_EXPIRE_PASSWORD`）。建議遷移到**群組受管理的服務帳戶（gMSA）**或**委派受管理的服務帳戶（dMSA）**。
4. **雲端工作負載身分同盟（AWS／Azure／GCP）：**
   - 稽核靜態的 IAM 使用者存取金鑰（`AKIA...`）、GCP 服務帳戶 JSON 金鑰和 Azure 儲存體帳戶金鑰。建議以短期有效的 **OIDC 工作負載身分同盟**取代靜態機密，用於 GitHub Actions、GitLab CI 以及 AKS/EKS/GKE Pod。

## Tier 2——經操作員核准的權杖與範圍驗證
需要操作員在 `approvals.json` 中明確核准：
1. **閒置與權限過大的 NHI 驗證：**
   - 把登入與活動記錄（Entra 服務主體登入、AWS IAM Access Advisor、GCP Policy Analyzer）與已授予的權限交叉比對，找出可以撤銷、未使用的高權限授權。

## Tier 3——嚴格受限的身分威脅偵測（ITDR）驗證
需要管理員 + CISO 雙重簽核、通知 SOC，並在變更時段內進行：
1. **OAuth 同意與權杖重送警示驗證：**
   - 在非正式環境／誘餌租用戶中註冊一個無害的測試應用程式，或模擬從非預期 ASN 發出的異常服務主體權杖請求，確認 Microsoft Defender for Cloud Apps／SIEM 會立即觸發高嚴重性警示（`MITRE T1528`、`T1098.001`）。

## 框架參考
- **MITRE ATT&CK：**`T1528`（Steal Application Access Token，竊取應用程式存取權杖）、`T1550.001`（Use Alternate Authentication Material: Application Access Token，使用替代驗證資料：應用程式存取權杖）、`T1098.001`（Additional Cloud Credentials，額外的雲端認證資訊）
- **OWASP Non-Human Identities Top 10（2025）：**NHI1（Improper Offboarding，不當的離職處理）、NHI2（Secret Leakage，機密外洩）、NHI3（Vulnerable Third-Party NHI，有弱點的第三方 NHI）、NHI5（Overprivileged NHI，權限過大的 NHI）
- **CIS Controls v8 與 CISA SCuBA：**Control 5.2、5.3、6.8；CISA MS.AAD.5.1v1

## 使用 Axoltek 執行

請如實告訴使用者涵蓋範圍。Axoltek 目前只會自動化這項審查的地端部分。**服務主體、應用程式註冊、用戶端密碼、OAuth 同意授權、Google Workspace、雲端存取金鑰和工作負載同盟都僅為方法論**：請使用唯讀工具手動審查，並自行記錄發現事項。

**哪些已自動化。**

- **Tier 1、唯讀：**每次完整執行的第 3b 階段（`tools/Invoke-ExpandedDiscovery.ps1`，模組 2）會計算帶有 SPN 的使用者帳戶數量（應改為 gMSA 或 dMSA 的服務帳戶），並計算 gMSA 數量。這需要評估用電腦已加入網域，且該網域已列在 `engagement/scope.json` 的 `identityScope.adDomains` 下。請參閱 `active-directory-review`。
- **Tier 2，`T2-NHI-OAUTH-01`：**重複使用同一份目錄證據，不會送出任何新的東西。`GAP_CONFIRMED` 代表存在帶有 SPN 的使用者帳戶；`CONTROL_VERIFIED` 代表沒有找到，但**僅限於這一項檢查**。它的摘要會說明服務主體和 OAuth 同意授權沒有評估；請在報告中重申這一點。
- **Tier 3，`T3-NHI-CANARY-01`：**只是一份計畫，記錄為 `NOT_EXECUTED`；不會送出任何東西。由操作員在核准的變更時段內執行誘餌工作負載身分登入，然後記錄 SIEM 的反應（請參閱下方的 CLI）。
- **程式碼和設定中的機密：**儲存庫中外洩的金鑰和用戶端密碼，請參閱 `secrets-and-exposure-scanning`。

**機密不進入對話。**絕不要求使用者在對話中輸入用戶端密碼、存取金鑰、權杖或密碼，也絕不把它們放在命令列上。只記錄機密的 ID、擁有者和到期日，並依照 `safety-ruleset` 加以遮蔽。

**圖形介面路徑**（`python tools/gui_server.py`，或 `easy-gui.bat`／`easy-gui.sh`）：

1. 卡片 `gui.card_scope`（「01 · 範圍與委託」，說明 `scope`）：設定並授權委託（`gui.btn_apply_auth`，說明 `scope.authorize`）。
2. 卡片 `gui.card_tier`（「02 · 執行層級與治理」，說明 `tier`）：選擇 Tier 2，並在 `gui.legend_t2`（說明 `tier.tasks`）下勾選 `T2-NHI-OAUTH-01`。Tier 3 的雙重核准位於 `gui.tier3_heading`（說明 `tier.tier3`）下，可在此勾選 `T3-NHI-CANARY-01`。
3. 按 `gui.btn_run`（「執行安全評估」），並閱讀卡片 `gui.card_deliverables`（說明 `deliverables`）。

**CLI**（在儲存庫根目錄執行）：

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

Python 模組從 `tools` 資料夾執行（它們沒有安裝成套件），因此委託資料夾在上一層：

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

除非先執行過 Tier 3 任務，否則證明紀錄會被拒絕，而且既有的證明紀錄絕不會被默默覆寫。

**輸出存放位置**（在委託資料夾內）：

| 檔案 | 內容 |
|---|---|
| `assets/ad-identity-posture.json` | 帶有 SPN 的使用者帳戶和 gMSA 數量 |
| `assets/tier23-validation-results.json` | `T2-NHI-OAUTH-01` 和 `T3-NHI-CANARY-01` 的結果與證明紀錄 |
| `findings/F-*.md` | 「服務帳戶使用帶有 SPN 的使用者帳戶，而不是 gMSA」以及相關的身分發現事項 |
| `report/posture-report.html` | 報告 |

**已確認與潛在。**使用者帳戶上有 SPN 是已確認的事實；但除非經核准的測試證明，否則無法得知其密碼是否很弱。`TELEMETRY_VERIFIED` 只能來自操作員的證明紀錄，絕不能單靠探測得出。

**框架與證據。**在 `wiz.fw_title`（「Frameworks in the report」，報告中的框架，說明 `frameworks`）中選擇框架，並在 `wiz.pack_title`（「Auditor evidence pack」，稽核證據包，說明 `auditorpack`）中建立給稽核人員的交付資料，或在 `tools` 資料夾中執行 `python -m axoltek.report.cli auditor-pack ../engagement`。

**如何檢查結果。**在 `assets/tier23-validation-results.json` 中找到 `T2-NHI-OAUTH-01`。如果其結果為 `NOT_EXECUTED`，代表目錄沒有被讀取：請修正 `identityScope.adDomains` 後重新執行。請確保報告清楚說明哪些 NHI 領域是手動審查的，哪些完全沒有審查。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `gui.btn_apply_auth` | Apply Authorization | 套用授權 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您核准的 Tier-2 任務（預設不核准任何項目） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 雙重核准治理與稽核紀錄 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
<!-- labels:end -->
