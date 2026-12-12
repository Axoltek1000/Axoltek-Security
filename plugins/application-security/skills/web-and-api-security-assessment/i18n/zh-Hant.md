<!-- translation: lang=zh-Hant source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Web 與 API 安全評估

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。

Web 應用程式和 API 是機構最暴露在外的攻擊面；對於資料與地理空間組織來說，API *本身就是*產品——大量資料端點、地圖／圖磚服務和整合資料來源，所承擔的風險比任何單一使用者介面都高。本技能會針對攻擊者實際使用的弱點類別，測試自有的應用程式和服務，然後把每個缺口交給修正流程。這是經授權的內部測試，而不是投機式的入侵。

**前提條件：**已通過範圍確認，範圍內的應用程式／API 及其環境（優先使用與正式環境相同的測試／預備環境）已列在 `engagement/scope.md` 中，且您在 `safety-ruleset` 的約束下作業。被動審查、網站爬取、TLS 檢查和安全模式的 DAST 屬於 Tier 1。對線上應用程式進行主動模糊測試／注入屬於 Tier 2（需要人工核准）——請優先採用非破壞性、唯讀的證明方式；絕不送出破壞性的酬載，也絕不外洩資料。阻斷服務（DoS）和破壞性動作在任何層級都是禁止的。

## 設計評估

1. **先繪製地圖。**依照 OWASP WSTG：列舉端點、方法、參數、驗證流程和角色。若是 API，請取得 OpenAPI/Swagger 規格和 GraphQL 結構描述；沒有測試到的端點，正是會被入侵的那些。
2. **同時測試已驗證與未驗證的情況。**先以未驗證身分執行，看看匿名攻擊者能接觸到什麼，再以各角色的最小權限測試帳戶進行已驗證測試，揭露存取控制缺陷（低權限使用者取得高權限資料）。
3. **涵蓋各項 Top 10。**OWASP Top 10——注入、存取控制失效、安全設定錯誤、SSRF、加密機制失效。OWASP API Security Top 10——特別是 BOLA／物件層級授權失效（替換物件 ID，確認是否回傳另一個租戶的紀錄）、驗證機制失效，以及物件屬性層級授權失效。
4. **檢查 TLS 與商業邏輯。**驗證 TLS 版本、加密套件、憑證鏈和 HSTS。然後測試工具找不到的邏輯缺陷：繞過工作流程、大量指派（mass assignment），以及在資料匯出端點上濫用速率限制和配額。

## 工具（由團隊執行、僅為示例）

OWASP ZAP（爬取 + 安全模式主動掃描）、Nikto（伺服器錯誤設定）、nuclei（範本式檢查）以及 testssl.sh（TLS 態勢）。Burp Suite 是商業軟體——依賴它之前請先注意授權問題。請為報告記錄工具、版本和規則集／範本日期。請過濾雜訊；掃描器的輸出是線索清單，而不是發現事項。

## 記錄發現事項

以 `risk-scoring` 的結構把每一項寫入 `engagement/findings/`：是什麼、在哪裡（遮蔽後的端點／主機）、證據（請求／回應摘錄，其中的敏感資料已遮蔽，並附上您的驗證說明）、業務影響、修正方式（具體的控制措施——參數化查詢、物件層級授權檢查、標頭／設定變更），以及框架參考——OWASP Top 10 和 API Security Top 10 的 ID、OWASP WSTG 測試 ID、CIS Controls v8（16 應用程式軟體安全）、NZISM、NIST CSF 2.0。依根本原因去除重複；尚未驗證的命中項目在確認前標示為 `candidate`（可能）。

## 防護原則

- 主動注入／模糊測試屬於 Tier 2——請暫停等待核准，優先使用測試／預備環境，並以唯讀方式證明（取得一筆紀錄，不要修改或傾印整個資料表）。
- 絕不送出破壞性的酬載（DROP、大量 DELETE、對真實使用者的儲存型 XSS），也絕不為了展示發現事項而外洩資料（禁止事項）。
- 留意效能是否下降；如果應用程式吃力，請放慢速度。在 `activity-log.md` 中記錄每一次測試工作階段。
- 範圍取自 `asset-discovery`，基礎架構問題請與 `vulnerability-scanning` 協調，以 `risk-scoring` 評分，向 `engagement-orchestrator` 回報，並透過 `tool-installer` 安裝工具。

## 使用 Axoltek 執行

**層級：**內建的 Web 檢查是一項 nuclei 暴露掃描，對象是範圍內每一台在 Web 或 TLS 連接埠上有回應的主機。預設它屬於 Tier 1 並自動執行，範圍防護一律會移除 `dos`、`intrusive`、`fuzz` 和 `brute` 範本標籤，並拒絕會送出攻擊酬載的範本。執行器也可以改為把它排入 Tier 2（在 `tools/runner/run-engagement.ps1` 上使用 `-NucleiTier 2`），每台主機一個 `T2-NUCLEI-<host>` 任務，只有在有人核准後才會執行。`T2-APPSEC-SCAN-01` 是 Tier 2 的彙總任務：它會統計 nuclei 找到的結果。它不會執行 ZAP、Nikto 或任何已驗證的測試。已驗證的 DAST、商業邏輯測試和 BOLA/IDOR 檢查**僅為方法論**；Axoltek 沒有內建自動化功能來執行它們。

**圖形介面路徑：**填寫「01 · 範圍與委託」卡片（`gui.card_scope`，說明 ID `scope`），然後按「執行安全評估」（`gui.btn_run`，說明 ID `run.controls`）。Tier 1 的 Web 掃描會作為一般評估的一部分執行。若要執行 Tier 2 彙總任務：在「02 · 執行層級與治理」卡片（標籤鍵 `gui.card_tier`，說明 ID `tier`）中選擇「受控主動驗證」（`gui.tier2_desc`），然後在「您核准的 Tier-2 任務（預設不核准任何項目）」（`gui.legend_t2`，說明 ID `tier.tasks`）下勾選 `T2-APPSEC-SCAN-01`。按「執行安全評估」（`gui.btn_run`，說明 ID `run.controls`）。

**CLI：**`tools/easy-run.ps1` 會執行相同的評估。若要執行 Tier 2，請加上 `-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`。
TLS 態勢可以透過範圍防護檢查（Tier 1）：
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`。
加上 `--phone-out` 會把它提升為 Tier 2（它會連線到第三方的 CRL/OCSP 伺服器）。`-ToolArgs --phone-out` 需要 `-Tier 2 -TaskId <task id>`，並在 `<engagement>/approvals.json` 中有該任務的核准。缺少這些時，範圍防護會拒絕執行。公開（面向網際網路）的目標必須先有擁有權紀錄（`tools/Test-Ownership.ps1`）。

**結果存放位置：**nuclei 輸出在 `evidence/nuclei_<host>.jsonl`；testssl.sh JSON 在 `evidence/defensive/testssl.sh/`；Tier 2 結果在 `assets/tier23-validation-results.json`；發現事項在 `findings/`；報告在 `report/posture-report.html`。加入證據後，請重新產生發現事項和報告：先執行 `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`，再執行 `tools/build-report.ps1 -EngagementDir <engagement>`。

**關於透過範圍防護執行的工具結果（已知缺口）。**範圍防護會把每個工具的 JSON 存放在 `evidence/defensive/<tool>/` 下，但 `tools/ConvertTo-Findings.ps1` 目前只會從 `evidence/` 的最上層讀取工具 JSON，而且只讀取檔名中含有工具名稱的檔案（例如 `evidence/gitleaks-repo.json`、`evidence/trivy-image.json`、`evidence/osv-scanner.json`、`evidence/testssl-host.json`）。在這個問題修正之前，請把檔案複製到上一層，檔名中保留工具名稱，然後重新產生發現事項和報告。請告訴使用者您做了這一步，不要隱瞞。要複製，不要移動。`evidence/defensive/<tool>/` 下的原始檔案仍是列入清單的證據。請在 `activity-log.md` 中記錄這份副本及其 SHA-256（`Get-FileHash`）。

**如何檢查：**報告中的每個 Web 發現事項都會註明其 nuclei 範本或 testssl 檢查。掃描器的命中項目一開始標示為 `candidate`；在稱之為已確認之前，請逐一手動確認（一次唯讀請求）。如果沒有任何主機開放 Web 連接埠，報告會說明 Web 掃描沒有執行。這代表「未評估」，而不是「安全」。請告訴使用者這一點。
`T2-APPSEC-SCAN-01` 的 `CONTROL_VERIFIED` 結果只代表在所有 `evidence/nuclei_*.jsonl` 中都沒有找到 nuclei 的結果行。即使 nuclei 從未執行，它也會顯示相同的結果，而且它會計入每台主機的檔案，而不只是目標主機。在稱某台主機已驗證之前，請確認該主機的 `evidence/nuclei_<host>.jsonl` 存在。如果不存在，請把該主機回報為未評估。

若要把發現事項對應到 ISO 27001、SOC 2、PCI DSS 或某部隱私法規，請在「04 · 交付成果與主管中心」卡片（`gui.card_deliverables`，說明 ID `deliverables`）中使用「Frameworks in the report」（報告中的框架；`wiz.fw_title`，說明 ID `frameworks`）。若要提供給稽核人員，請建立「Auditor evidence pack」（稽核證據包；`wiz.pack_title`，說明 ID `auditorpack`），或在 `tools` 資料夾中執行 `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`。這種對應僅供參考，絕不可描述為認證或合規。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 範圍與委託 |
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 執行、緊急停止與重新開始 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 執行層級與治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 執行層級 |
| `gui.tier2_desc` | Controlled Active Validation | 受控主動驗證 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 您核准的 Tier-2 任務（預設不核准任何項目） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 任務核准 |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 報告中的框架 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付成果（報告） |
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
| `help.auditorpack.title` | Auditor evidence pack | 稽核證據包 |
<!-- labels:end -->
