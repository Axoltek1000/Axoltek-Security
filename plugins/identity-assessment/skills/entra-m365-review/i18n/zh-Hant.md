<!-- translation: lang=zh-Hant source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Entra ID／M365 審查

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

雲端身分是現代租用戶最重要的核心資產：Entra ID 透過單一登入，掌控對信箱、檔案以及每一個 SaaS 應用程式的存取。只要一個常設的全域管理員、一條未受保護的舊式驗證路徑，或一項不當的 OAuth 授權，就可能悄悄地拿下整個租用戶。這項審查會以防禦的角度找出這些缺口，並為每一個缺口搭配修正方式。

**前提條件：**已通過範圍確認，目標租用戶已列在 `engagement/scope.md` 中，且您在 `safety-ruleset` 的約束下作業。以最小權限的讀取者角色透過 Microsoft Graph 和管理入口網站進行唯讀審查屬於 Tier 1（自主）。任何政策變更、角色啟用或認證資訊／MFA 測試都屬於 Tier 2（需要明確的人工核准、不可造成帳戶鎖定，並優先採用唯讀的證明方式）。破壞性動作、阻斷服務（DoS）或資料外洩在任何層級都是禁止的。混合式租用戶會與地端環境互相影響——請搭配 `active-directory-review`。

## 特權角色與條件式存取

- 審查特權角色指派：計算全域管理員的數量（目標是少數、具名的一組），並檢查角色是**常設**的，還是透過 PIM 設為**符合資格**、並有核准與啟用限制。修正方式：把常設管理員改為符合資格／即時（JIT），啟用時要求 MFA，並維持二到四位全域管理員。
- 評估條件式存取的涵蓋範圍是否有缺口：所有地方都要求 MFA（不只是部分應用程式）、封鎖舊式驗證、裝置合規性／受管理裝置的要求、以風險為基礎的登入原則，以及沒有意外的「所有使用者」排除項目。修正方式：處理僅報告模式或未指派的原則；確認沒有涵蓋漏洞。
- 確認是使用安全性預設值還是自訂的條件式存取——兩者都沒有的租用戶處於暴露狀態。修正方式：如果沒有使用自訂的條件式存取，請啟用安全性預設值。

## 驗證方法、緊急存取與舊式驗證

- 審查已註冊的 MFA／無密碼方法；推動改用防網路釣魚的方法（FIDO2／通行金鑰、Windows Hello、憑證式驗證），並逐步淘汰簡訊／語音。修正方式：把驗證方法原則設定為優先使用防網路釣魚的驗證因素。
- 確認緊急存取（break-glass）帳戶存在、已從可能將其鎖定的條件式存取中排除、使用長且唯一的認證資訊，並受到監控。修正方式：建立兩個僅限雲端的緊急存取帳戶，並在使用時發出警示。
- 偵測舊式驗證通訊協定（IMAP/POP/SMTP AUTH、較舊版本的 Office）。這些會繞過 MFA。修正方式：透過條件式存取封鎖舊式驗證，並停用這些通訊協定。

## 來賓、應用程式、同意與混合同步

- 審查來賓／外部（B2B）存取和跨租用戶設定——範圍過廣的來賓邀請權限和過時的來賓。修正方式：限制誰可以邀請、審查外部共同作業設定，並讓過時的來賓帳戶到期。
- 審查應用程式註冊和服務主體，以及 OAuth 同意授權的不當同意風險（具有委派／應用程式權限、權限過大或未經驗證的應用程式）。修正方式：對有風險的範圍要求管理員同意，並限制使用者同意。
- 審查 Entra Connect／雲端同步的暴露情形：同步伺服器是第 0 層資產；檢查是使用密碼雜湊同步還是傳遞驗證，以及地端管理員是否無法跳轉到雲端。修正方式：強化同步主機，並以第 0 層的標準加以保護。

團隊在授權下執行的唯讀工具（僅為示例）：Microsoft Secure Score、Maester、ScubaGear（CISA SCuBA 基準）以及 Graph 唯讀查詢。請記錄工具和版本。實際啟用角色或測試認證資訊屬於 Tier 2。

## 記錄發現事項

以 `risk-scoring` 的結構把每一項寫入 `engagement/findings/`：是什麼、在哪裡（遮蔽後的帳戶／應用程式識別碼）、證據（入口網站／Graph 輸出或工具 ID，加上您的說明）、業務影響、修正方式（具體的設定），以及框架參考（Essential Eight 的「多重要素驗證」和「限制管理權限」、CIS Controls 5 與 6、NZISM、NZ PSR、NIST CSF 2.0 Protect/Detect）。紐西蘭的機關也應對齊相關的 M365 強化基準。依照 `safety-ruleset` 處理任何發現的認證資訊：遮蔽，絕不貼上。

## 使用 Axoltek 執行

請如實告訴使用者涵蓋範圍：**這項審查目前大部分僅為方法論。**Axoltek 目前還不會讀取條件式存取、PIM、驗證方法、來賓、OAuth 同意授權、舊式驗證登入、緊急存取帳戶或 Entra Connect 設定。請使用上述的唯讀工具手動進行這些檢查，並自行把它們記錄為發現事項。

**Axoltek 會自動化的部分（Tier 2、唯讀）。**當委託範圍中已授權 Microsoft Entra / Azure 並提供讀取者資料時，雲端收集器（`axoltek.cloud.cloud_posture`）會在 Tier 2 執行的第 5 階段執行。它會：

- 執行一次唯讀探測，確認讀取者存取權可以運作，並只在相關訊號可取得時套用兩條入門規則（沒有安全性預設值且沒有條件式存取 MFA；全域管理員超過五位）；
- 透過 Resource Graph 和 Defender for Cloud 讀取 Azure 訂用帳戶資源（例如儲存體共用金鑰存取、Web 應用程式基本發布認證資訊、開放的管理連接埠）；
- 把「Entra ID 登入與稽核記錄是否由診斷設定匯出」（`D0-ENTRA-DIAG-SETTINGS`）記錄為**未評估**，因為唯讀的允許清單無法讀取它。請在 Entra 系統管理中心檢查。

收集器使用 Azure CLI（`az`）。請確認 `az` 已安裝，並由操作員在自己的終端機中，以僅具讀取者角色的身分登入已授權的租用戶。

**認證資訊不進入對話。**應用程式註冊的用戶端密碼只在圖形介面中輸入。它只會傳給該次執行，絕不儲存。**絕不要求使用者在對話中輸入機密、密碼或權杖**，也絕不把它們放在命令列上。如果使用者開始分享，請阻止他們，並引導他們使用圖形介面欄位。

**圖形介面路徑**（`python tools/gui_server.py`，或 `easy-gui.bat`／`easy-gui.sh`）：

1. 卡片 `gui.card_scope`（「01 · 範圍與委託」，說明 `scope`）：設定並授權委託（`gui.btn_apply_auth`，說明 `scope.authorize`）。
2. 卡片 `wiz.cw_title`（「檢視電腦內部（認證式檢查）」，說明 `cred.wizard`）：如果沒有出現 `gui.env_cloud_detected`（「偵測到雲端／混合環境」，說明 `cloud.cloud`），請開啟 `gui.env_more_summary`（說明 `cloud.manual`）並勾選 `gui.env_opt_entra`（「Microsoft Entra／Azure」）。勾選「Authorize read-only discovery of Microsoft Entra / Azure」（授權對 Microsoft Entra / Azure 進行唯讀探索），並填寫一個**僅具讀取權限**的應用程式註冊的 Azure Client ID、Azure Tenant ID 和 Azure Client Secret。
3. 卡片 `gui.card_tier`（「02 · 執行層級與治理」，說明 `tier`）：選擇 Tier 2。
4. 按 `gui.btn_run`（「執行安全評估」），並閱讀卡片 `gui.card_deliverables`（說明 `deliverables`）。

若是混合式租用戶，也請執行 `active-directory-review`；Entra Connect 伺服器是第 0 層資產。

**CLI**（在 `tools` 資料夾中執行，因為 Python 模組沒有安裝成套件，所以委託資料夾在上一層；只有在 Tier 2 以上、租用戶已在 `scope.json` 的 `credentialedScope.cloudTenants` 下獲得授權，且處理程序環境中有讀取者資料（由圖形介面為單次執行設定）時才會執行）：

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

如果沒有讀取者資料，模組會輸出「skipped」說明，且不會寫入任何東西。這是安全且預期中的行為。

**輸出存放位置**（在委託資料夾內）：

| 檔案 | 內容 |
|---|---|
| `assets/cloud-tenant-posture.json` | 正規化的控制平面結果，並標記資料來源 |
| `findings/F-CLOUD-*.md` | 在有相關訊號時產生的入門身分規則（基本 MFA、全域管理員數量） |
| `findings/F-CPOST-*.md` | Azure 控制平面發現事項 |
| `findings/telemetry-prereqs.json` | 記錄前提條件，包括未評估的 Entra 診斷設定 |
| `report/posture-report.html` | 報告，包含框架缺口檢視 |

**已確認與潛在。**從租用戶讀取到的設定是已確認的事實。收集器無法讀取的檢查是「未評估」，絕不是「通過」。您手動加入的發現事項必須說明證據是由哪個工具和版本產生的。

**框架與證據。**在 `wiz.fw_title`（「Frameworks in the report」，報告中的框架，說明 `frameworks`）中選擇框架。在 `wiz.pack_title`（「Auditor evidence pack」，稽核證據包，說明 `auditorpack`）中建立給稽核人員的交付資料，或在 `tools` 資料夾中執行 `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`。

**如何檢查結果。**開啟 `assets/cloud-tenant-posture.json`，確認 Entra/Azure 租用戶有出現，且沒有錯誤說明。如果執行記錄顯示「no authorized cloud tenants in scope」或「no credentials in environment」，請修正授權或讀取者資料後重新執行。

## 防護原則

- 預設以最小權限的讀取者進行唯讀審查；審查期間絕不變更條件式存取原則、角色或租用戶設定。
- 沒有 Tier 2 核准和不會造成帳戶鎖定的計畫，就不進行認證資訊或 MFA 測試，也不進行密碼噴灑（遵守智慧鎖定；限制速率）。
- 絕不外洩租用戶資料或權杖。在 `activity-log.md` 中記錄每個動作；不確定的步驟請透過 `engagement-orchestrator` 呈報。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `gui.btn_apply_auth` | Apply Authorization | 套用授權 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 檢視電腦內部（認證式檢查） |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | 偵測到雲端／混合環境 |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 我的環境也包含…（若未自動偵測請手動顯示） |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra／Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
<!-- labels:end -->
