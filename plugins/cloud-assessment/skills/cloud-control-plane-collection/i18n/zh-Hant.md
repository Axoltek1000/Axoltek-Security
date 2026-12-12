<!-- translation: lang=zh-Hant source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 雲端控制平面收集

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

雲端位址隨時在變，而且位於 NAT 之後，因此掃描雲端 IP 範圍既慢又會漏掉大部分的全貌。Axoltek 改為以**唯讀**身分，向雲端供應商自己的管理 API 詢問目前設定了什麼。本技能負責驅動這些收集器。`cloud-posture-review` 是範圍更廣的方法（要找什麼、如何判斷）；本技能則是與之搭配的「如何執行工具並解讀其輸出」。

**前提條件：**已通過範圍確認，雲端帳戶或訂用帳戶已列在 `engagement/scope.md` 中，且您在 `safety-ruleset` 的約束下作業。收集是一項**Tier 2**的認證式檢查：它只會讀取，但會登入客戶的雲端，因此需要由人核准。它絕不會建立、變更或刪除任何東西。利用發現事項或變更資源都不在本技能的範圍內。

## 收集器讀取哪些內容

每一個指令在執行前都必須通過唯讀的允許清單（只允許 `get`、`list`、`describe`、`show`、`query` 動詞）；任何看起來像寫入的動作都會被拒絕。

| 供應商 | 唯讀來源 | 轉換為 |
|---|---|---|
| AWS | `sts get-caller-identity`、Security Hub 有效發現事項、Inspector2 有效發現事項、Config 不合規規則、EC2 執行個體與安全群組、IAM 授權詳細資料、最新的 IAM 認證資訊報告（工具絕不自行產生）、CloudTrail 追蹤與事件選取器 | `findings/F-CPOST-NN.md`、雲端資產、遙測檢查 |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md`（根帳戶 MFA、根帳戶存取金鑰、沒有 MFA 的 IAM 使用者） |
| Azure（勾選「Microsoft Entra / Azure」） | `account show`、Defender for Cloud 評估、Resource Graph（資源、NSG、Web 應用程式、儲存體帳戶）、訂用帳戶診斷設定 | `findings/F-CPOST-NN.md`、雲端資產、遙測檢查 |
| Entra ID、Google Cloud | 各一次登入探測 | 只確認存取權；單靠探測不會產生發現事項 |

套用在這些資料上的控制平面規則：

- 允許 SCM/Kudu 或 FTP 基本發布認證資訊的 Azure App Service。
- 未停用共用金鑰存取的 Azure 儲存體。
- 允許 `iam:PassRole` 但沒有 `iam:PassedToService` 條件的 AWS IAM 政策。
- 超過 90 天的 AWS 存取金鑰，以及任何根帳戶存取金鑰。
- 在管理或資料庫連接埠（SSH、RDP、SMB、SQL 等）上對 `0.0.0.0/0` 開放的安全群組／NSG，會同時以發現事項和資產上的標示呈現。

遙測前提條件（以檢查項目記錄，`pass`／`fail`／`not_assessed`）：
`D0-AWS-CLOUDTRAIL-MULTIREGION`、`D0-AWS-CLOUDTRAIL-DATA-EVENTS`、`D0-AZ-ACTIVITY-LOG-DIAG` 以及 `D0-ENTRA-DIAG-SETTINGS`（一律為 `not_assessed`，因為允許的讀取動詞無法讀取它）。

## 認證資訊：安全處理

- **絕不要求使用者在這個對話中輸入或貼上金鑰、用戶端密碼或密碼。**絕不把它們放進命令列、指令碼、`scope.json` 或儲存庫中的任何檔案。如果使用者在對話中提供，請告訴他們不要這樣做，並建議他們輪替該認證資訊。
- 請要求一個專用的唯讀身分：AWS `SecurityAudit` + `ViewOnlyAccess`；Azure `Reader` + `Security Reader`、Entra `Global Reader`；GCP `Security Reviewer` + `Cloud Asset Viewer`。絕不使用擁有者或管理員身分。
- 在圖形介面中，認證資訊欄位在執行時才填寫，以供應商標準的環境變數傳給本次執行，絕不儲存，並在執行結束時清除。
- `scope.json` 只記錄*哪些*供應商已獲授權（`credentialedScope.cloudTenants`），絕不存放機密。

## 使用 Axoltek 執行

**圖形介面路徑。**開啟圖形介面（Windows 上是 `easy-gui.bat`，Linux/macOS 上是 `./easy-gui.sh`）。

1. **01 · 範圍與委託**（`gui.card_scope`，說明 ID `scope`）：選擇委託。
2. **02 · 執行層級與治理**（`gui.card_tier`，說明 ID `tier`）：選擇 Tier 2。低於 Tier 2 時，收集器會自行略過。
3. **檢視電腦內部（認證式檢查）**（`wiz.cw_title`，說明 ID `cred.wizard`）：**偵測到雲端／混合環境**面板（`gui.env_cloud_detected`，說明 ID `cloud.cloud`）會列出偵測到的雲端。如果您的雲端沒有出現，請開啟**我的環境也包含…（若未自動偵測請手動顯示）**（`gui.env_more_summary`，說明 ID `cloud.manual`），並勾選 **AWS**、**Microsoft Entra / Azure** 或 **Google Cloud**。
4. 勾選**授權對 {provider} 進行唯讀探索**（`js.cloud_authorize`）。這會把授權記錄到 `scope.json` 中。填寫出現的唯讀認證資訊欄位（AWS 金鑰 ID、密碼和選用的區域；Azure 用戶端 ID、租用戶 ID 和密碼；或 GCP 服務帳戶金鑰檔案的路徑）。
5. 按**執行安全評估**（`gui.btn_run`）。
6. 在 **04 · 交付成果與主管中心**（`gui.card_deliverables`，說明 ID `deliverables`）中檢視結果；用 **Frameworks in the report**（報告中的框架；`wiz.fw_title`，說明 ID `frameworks`）對應發現事項，並用 **Auditor evidence pack**（稽核證據包；`wiz.pack_title`，說明 ID `auditorpack`）交付證據。

**CLI。**在 `tools` 資料夾中執行。先在 `scope.json` 中加入授權，例如 `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`（供應商：`aws`；`azure` 或 `entra`，兩者都會執行 Azure Defender/Resource Graph 收集器，而 `entra` 還會執行 Entra 登入探測；`gcp`。圖形介面中勾選「Microsoft Entra / Azure」會寫入 `entra`）。在您自己的終端機工作階段中設定供應商標準的環境變數（不要寫在檔案裡，也不要貼在對話中）。若是 Azure，還要讓 `az` CLI 以唯讀身分登入，因為 Azure 指令使用的是 CLI 自己的工作階段。

| 工作 | 指令 |
|---|---|
| 完整的引導式執行 | `./easy-run.ps1 -Tier 2` |
| 只執行收集器（既有的委託） | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| 示範標記（供開發人員使用；仍會以真實認證資訊登入真實的雲端，而標記過的 F-CPOST 結果會從真實報告中濾除） | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| 記錄該雲端帳戶屬於您 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| 重建報告 | `python -m axoltek.report.cli render <engagement>` |
| 從您儲存的憑證透明度（CT）匯出檔中找出被遺忘入口網站的線索（離線；僅限已驗證網域） | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

雲端收集器沒有離線範例資料模式；`--demo-mode` 不會阻止真實的 API 呼叫。關於擁有權紀錄：委託資料夾取自 `--scope`；`--cloud-target` 中的供應商前綴必須是 `aws`、`azure` 或 `gcp`（Entra 租用戶請使用 `azure` 加上租用戶 ID）；`--recorded-by` 不可為空；指令應輸出 `PASS`。

執行器會在其關聯階段呼叫同一個模組，但只在真正的 Tier 2 以上執行，且存在雲端認證資訊變數時才會呼叫。

**輸出存放位置**（在委託資料夾內）：

- `findings/F-CLOUD-NN.md` 和 `findings/F-CPOST-NN.md`：符合報告結構的發現事項，帳戶和資源識別碼已遮蔽。
- `assets/cloud-tenant-posture.json`：每個供應商的帳戶（已遮蔽）、計數和 `errors`。
- `assets/inventory.json`：合併到資產清單中的雲端資源。
- `findings/telemetry-prereqs.json`：D-0 遙測檢查，並與其他階段寫入的主機檢查合併（每個產生者只會取代自己的檢查 ID）。
- `assets/cloud-posture.json`：另一項較舊的 Tier 1 檢查，只查看這台電腦上已登入的雲端 CLI 工作階段，且只針對 `scope.json` 的 `cloudScope` 中列出的 ID。請勿把兩者混淆。

**如何驗證。**

1. 執行時會輸出 `cloud IAM posture: ...` 和 `cloud control-plane posture: N finding(s), M asset(s) (...)`。若出現 `needs Tier 2+; skipped`、`no authorized AWS/Azure tenants in scope; skipped` 或 `skipped (no creds)` 等訊息，就能確切知道是哪一道關卡沒有通過。
2. 開啟 `assets/cloud-tenant-posture.json`。任何 `errors` 項目（未安裝 CLI、登入失敗、逾時、無法解析的輸出）都代表該來源**未評估**。請把它回報為涵蓋範圍缺口，絕不可回報為「沒有發現事項」。
3. 雲端發現事項寫入時的狀態為 `candidate`，信心程度為 `confirmed (credentialed read-only)`：供應商的 API 回報了該狀況，但仍需由人在分級處理時確認，才算是已確認的發現事項。任何超出資料本身的推論，在人確認之前也都維持 `candidate`。
4. 標記為 `synthetic` 的發現事項或資產來自 `--demo-mode`，絕不可出現在真實報告中。請注意，`--demo-mode` 只會標記 F-CPOST 發現事項、資產和遙測檢查；F-CLOUD 發現事項不會被 `--demo-mode` 標記，而且每次執行（無論是否為示範）都會查詢真實的雲端帳戶。

## 憑證透明度入口網站探索（受關卡限制的暫存功能）

`axoltek.cloud.ct_portals` 會把憑證透明度（Certificate Transparency）記錄轉換為被遺忘入口網站的線索清單。它本身從不連線任何 CT 日誌：沒有網路用戶端，也沒有圖形介面按鈕。請用 `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` 執行；該檔案是您事先儲存的 CT 記錄 JSON 清單（例如從 CT 搜尋網站手動儲存的匯出），每筆記錄包含 `hostname`、`common_name`、`name_value`，可選 `first_seen` 和 `issuer`。它只對擁有有效所有權證明（不超過 30 天，並以目前委託的權杖產生）的網域起作用，捨棄已驗證網域以外的任何主機名稱，並寫入狀態為 `assessed` 或 `not_assessed` 的 `assets/ct-portal-candidates.json`。沒有 `--ct-export` 或沒有證明時，每個網域都是 `not_assessed`。候選項目只是供人工審閱、並由人刻意加入範圍的線索；不會對它們進行任何掃描。取得匯出檔本身，就是 `external-exposure-and-ddos-resilience` 中描述的手動 CT 探索。

## 誠實說明限制

- 預設的 CLI 執行器尚未在真實的雲端帳戶上驗證過。規則已使用錄製的供應商回應進行單元測試。
- AWS 需要金鑰環境變數；只有設定檔或 SSO 登入無法通過憑證關卡。
- Google Cloud 和 Entra 只會進行一次登入探測。若要深入檢查，請使用原生的態勢服務（Security Command Center、Entra ID Protection）以及 `entra-m365-review`。
- 結果有數量上限（200 個 Security Hub 發現事項、100 個 Inspector 發現事項、500 個資源、40 個 Web 應用程式、10 個追蹤）。大型環境也需要使用原生主控台。

## 防護原則

- 永遠唯讀。絕不建議使用寫入指令來「證明」發現事項。
- 認證資訊只能透過圖形介面欄位或使用者自己的終端機工作階段提供，絕不透過這個對話；請在 `activity-log.md` 中記錄接觸過的帳戶。
- 遵守每個供應商的滲透測試政策。
- 把對網際網路開放的規則交給 `external-exposure-and-ddos-resilience`，身分的深入檢查交給 `entra-m365-review` 和 `non-human-identity-and-oauth-review`，以 `risk-scoring` 評分，並向 `engagement-orchestrator` 回報進度。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 執行層級 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 檢視電腦內部（認證式檢查） |
| `help.cred.wizard.title` | Look inside your computers | 檢視電腦內部 |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | 偵測到雲端／混合環境 |
| `help.cloud.cloud.title` | Cloud accounts | 雲端帳戶 |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 我的環境也包含…（若未自動偵測請手動顯示） |
| `help.cloud.manual.title` | My environment also includes... | 我的環境也包含... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | 授權對 {provider} 進行唯讀探索 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付成果（報告） |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 報告中的框架 |
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
| `help.auditorpack.title` | Auditor evidence pack | 稽核證據包 |
<!-- labels:end -->
