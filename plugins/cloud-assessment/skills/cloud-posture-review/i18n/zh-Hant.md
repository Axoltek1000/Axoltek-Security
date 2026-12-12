<!-- translation: lang=zh-Hant source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 雲端態勢審查

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

大多數雲端資安事件的根源都是設定問題，而不是高明的攻擊手法：一個開放的儲存貯體、一個權限過大的角色、一個公開的資料庫、一個被關閉的記錄功能。本技能會審查機構自有的訂用帳戶／帳戶／專案的*控制平面與設定*，搶在別人之前找出這些缺口。這是唯讀的基準審查，而不是攻擊。

**前提條件：**已通過範圍確認，範圍內的帳戶／訂用帳戶／專案已列在 `engagement/scope.md` 中，且您在 `safety-ruleset` 的約束下作業。透過最小權限的稽核角色（例如 AWS `SecurityAudit`/`ViewOnlyAccess`、Azure `Reader`/`Security Reader`、GCP `roles/viewer` + `securityReviewer`）進行唯讀的設定／API 審查屬於 Tier 1，可自主進行。任何對資源的變更，或利用發現事項，都屬於 Tier 2（需要人工核准）。阻斷服務（DoS）、破壞性動作和資料外洩在任何層級都是禁止的。請遵守供應商自己的滲透測試政策——AWS、Azure 和 GCP 都公布了測試規則，有些測試需要事先通知；被動的設定審查通常不需要，但在任何主動步驟之前請先確認。

## 審查控制平面

1. **身分與存取（最小權限）。**列舉 IAM/RBAC：權限過大的角色、萬用字元（`*`）動作／資源、未使用或長期有效的存取金鑰、過時的主體、跨帳戶信任，以及權限提升路徑。確認根帳戶／緊急存取帳戶和所有特權身分都已啟用 MFA；標記應該改為即時（just-in-time）授予的常設管理員權限。
2. **公開暴露。**開放的儲存空間（公開的 S3 儲存貯體／Azure blob 容器／GCS 儲存貯體）、公開的磁碟快照／AMI／映像檔、對 `0.0.0.0/0` 開放的安全群組／NSG／防火牆規則，以及可從網際網路連線的資料庫或管理連接埠。
3. **加密與金鑰管理。**儲存空間／磁碟區／資料庫的靜態加密與傳輸中加密；客戶管理或供應商管理的金鑰、金鑰輪替，以及保存庫存取政策（KMS／Key Vault／Cloud KMS）。
4. **記錄與監控。**CloudTrail／Azure Monitor + 活動記錄／Cloud Logging 是否已在所有帳戶和區域中啟用、記錄的完整性／保存期限，以及發現事項是否會顯示在原生的態勢服務中。
5. **網路區隔。**VPC/VNet 設計、子網路／層級隔離、對等互連與對外路徑，以及敏感工作負載是否已適當區隔。
6. **機密與中繼資料。**嵌入在執行個體使用者資料／中繼資料、啟動範本、環境設定或 IaC 中的機密；執行個體中繼資料服務的態勢（例如是否強制使用 IMDSv2）。

## 工具（由團隊執行、唯讀、僅為示例）

使用稽核角色執行多雲端稽核工具（例如 ScoutSuite 或 Prowler）以及雲端原生的態勢服務——AWS Security Hub、Microsoft Defender for Cloud、GCP Security Command Center。把結果對應到相關的 CIS 雲端基準（AWS/Azure/GCP Foundations）以衡量偏移。請為報告記錄工具、版本和基準版本。這些全部都是唯讀的（Tier 1）。

## 記錄發現事項

以 `risk-scoring` 的結構把每一項寫入 `engagement/findings/`：是什麼、在哪裡（遮蔽後的帳戶／資源識別碼）、證據（API 呼叫或主控台路徑，以及哪一項基準檢查未通過）、業務影響、修正方式（具體的設定變更），以及框架參考——CIS 雲端基準控制措施 ID，加上 CIS Controls v8 的 3（資料保護）、4（安全設定）、5（帳戶管理）、6（存取控制）；NZISM 雲端安全指引；NZ PSR；NIST CSF 2.0。依根本原因去除重複（同一個設定錯誤的防護措施影響 40 個資源，算一個發現事項並註明受影響數量）。尚未驗證的命中項目在確認前標示為 `candidate`（可能）。

## 防護原則

- 預設唯讀。絕不為了展示發現事項而修改、停用或刪除資源——請暫停等待 Tier 2 核准，並優先採用唯讀的證明方式。
- 遵守供應商的滲透測試政策，並在需要時事先通知；被動審查不是略過這一步的藉口。
- 絕不為了證明暴露而從儲存空間／資料庫擷取或複製實際資料（禁止事項）；請改為根據設定描述暴露情形。
- 依照 `safety-ruleset` 處理稽核角色認證資訊，絕不在任何地方貼上。在 `activity-log.md` 中記錄接觸過的每個帳戶／專案。
- 把面向網際網路的暴露交給 `external-exposure-and-ddos-resilience`，身分的深入檢查取自 `identity-assessment`，範圍取自 `asset-discovery`，以 `risk-scoring` 評分，並向 `engagement-orchestrator` 回報進度。

## 使用 Axoltek 執行

Axoltek 會為 **AWS** 和 **Microsoft Azure** 自動化這項審查中的唯讀收集部分，並對 **Entra ID** 和 **Google Cloud** 進行基本的登入探測。收集器的詳細說明（每個收集器讀取什麼、有哪些限制，以及如何排除問題）請參閱 `cloud-control-plane-collection` 技能。上述的判斷步驟（最小權限設計、網路區隔、基準對應、依根本原因去除重複）仍由您負責。

**層級。**雲端收集是一項**Tier 2**的認證式檢查，即使它只會讀取。只有在以下條件全部成立時才會執行：本次執行為 Tier 2 或更高、該供應商已在 `scope.json` 中勾選為已授權（`credentialedScope.cloudTenants`），且本次執行有該供應商的唯讀認證資訊。只要缺少任何一項，就會略過該供應商並記錄原因。它絕不會變更任何雲端資源。

**認證資訊。**絕不要求使用者在這個對話中輸入或貼上雲端金鑰、用戶端密碼或密碼，也絕不把它們放進命令列、指令碼或儲存庫中的檔案。使用者會在圖形介面欄位中輸入（或在自己的終端機工作階段中設定為供應商標準的環境變數）。它只用於該次執行，之後就會清除。請使用者建立一個專用的唯讀身分：AWS `SecurityAudit` + `ViewOnlyAccess`；Azure `Reader` + `Security Reader` 以及 Entra `Global Reader`；GCP `Security Reviewer` + `Cloud Asset Viewer`。

**圖形介面路徑。**開啟圖形介面（Windows 上是 `easy-gui.bat`，Linux/macOS 上是 `./easy-gui.sh`）。

1. 在 **01 · 範圍與委託**（`gui.card_scope`，說明 ID `scope`）中選擇或建立委託。
2. 在 **02 · 執行層級與治理**（`gui.card_tier`，說明 ID `tier`）中選擇 Tier 2。
3. 在**檢視電腦內部（認證式檢查）**（`wiz.cw_title`，說明 ID `cred.wizard`）中找到**偵測到雲端／混合環境**（`gui.env_cloud_detected`，說明 ID `cloud.cloud`）。如果沒有偵測到您的雲端，請開啟**我的環境也包含…（若未自動偵測請手動顯示）**（`gui.env_more_summary`，說明 ID `cloud.manual`），並勾選 **AWS**、**Microsoft Entra / Azure** 或 **Google Cloud**。
4. 勾選**授權對 {provider} 進行唯讀探索**（`js.cloud_authorize`），並填寫出現的唯讀認證資訊欄位。
5. 按**執行安全評估**（`gui.btn_run`）。
6. 在 **04 · 交付成果與主管中心**（`gui.card_deliverables`，說明 ID `deliverables`）中閱讀結果。使用 **Frameworks in the report**（報告中的框架；`wiz.fw_title`，說明 ID `frameworks`）把雲端發現事項對應到 ISO 27001:2022、SOC 2、PCI DSS v4.0.1、NIST CSF 2.0 或 NZISM，並使用 **Auditor evidence pack**（稽核證據包；`wiz.pack_title`，說明 ID `auditorpack`）把證據交給稽核人員。

**CLI。**在儲存庫的 `tools` 資料夾中執行。

| 工作 | 指令 |
|---|---|
| 含雲端收集的完整引導式執行 | `./easy-run.ps1 -Tier 2`（認證資訊以環境變數形式設定在您自己的工作階段中） |
| 只對既有的委託執行雲端收集 | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| 示範標記（供開發人員使用；仍會以真實認證資訊登入真實的雲端，而標記過的 F-CPOST 結果會從真實報告中濾除） | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| 記錄某個雲端帳戶屬於您 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| 重建報告 | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| 建立稽核證據包 | `python -m axoltek.report.cli auditor-pack <engagement>` |

使用 CLI 時，請先把租用戶加入 `scope.json`，例如 `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`。

雲端收集器沒有離線範例資料模式；`--demo-mode` 不會阻止真實的 API 呼叫。關於擁有權紀錄：委託資料夾取自 `--scope`；`--cloud-target` 中的供應商前綴必須是 `aws`、`azure` 或 `gcp`（Entra 租用戶請使用 `azure` 加上租用戶 ID）；`--recorded-by` 不可為空；指令應輸出 `PASS`。

**輸出存放位置**（在委託資料夾內）：

- `findings/F-CLOUD-NN.md`：來自帳戶摘要的 AWS 身分基本項目（根帳戶 MFA、根帳戶存取金鑰、沒有 MFA 的 IAM 使用者）。對 Entra 和 Google Cloud，預設的探測只會確認唯讀登入可以運作；它本身不會產生發現事項（Entra 的深入檢查請使用 `entra-m365-review`）。
- `findings/F-CPOST-NN.md`：控制平面態勢（Security Hub、Inspector、Config、Defender for Cloud、Resource Graph、對網際網路開放的安全群組／NSG、Kudu/FTP 發布認證資訊、儲存體共用金鑰存取、沒有服務條件的 `iam:PassRole`、舊的存取金鑰）。
- `assets/cloud-tenant-posture.json`：每個供應商的計數和任何收集錯誤。
- `assets/inventory.json`：合併到資產清單中的雲端資源。
- `findings/telemetry-prereqs.json`：CloudTrail 和 Azure 診斷設定是否已開啟（通過、失敗或未評估）。
- `report/`：產生的報告，若已建立，還有 `report/auditor-evidence-pack.zip`。

**如何驗證。**執行記錄會為每個階段輸出一行，例如 `cloud control-plane posture: N finding(s), M asset(s) (...)`。開啟 `assets/cloud-tenant-posture.json`：某個供應商出現 `errors` 項目，代表該部分未評估（缺少 CLI、登入失敗或逾時），這與「沒有問題」不同。請在報告中說明這一點。雲端發現事項寫入時的狀態為 `candidate`，信心程度為 `confirmed (credentialed read-only)`：供應商的 API 回報了該狀況，但仍需由人在分級處理時確認，才算是已確認的發現事項。任何推論出來的內容也都維持 `candidate`。被 `--demo-mode` 標記為 synthetic 的結果（只有 F-CPOST 發現事項和資產，不含 F-CLOUD）會從真實報告中濾除，即使它們來自真實的雲端帳戶。

**誠實說明限制。**預設的 CLI 執行器尚未在真實的雲端帳戶上測試過；規則是以錄製的供應商回應進行測試。AWS 檢查需要金鑰環境變數（只有設定檔或 SSO 登入無法通過憑證關卡）。Azure 指令使用 `az` CLI 自己已登入的工作階段，因此請先讓 `az` 以唯讀身分登入。Google Cloud 只有基本的專案探測（目前還沒有深入的收集器），因此請使用其原生的 Security Command Center 審查 GCP。結果有數量上限（例如 200 個 Security Hub 發現事項、500 個資源），因此非常大型的環境也需要使用原生的態勢服務。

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
