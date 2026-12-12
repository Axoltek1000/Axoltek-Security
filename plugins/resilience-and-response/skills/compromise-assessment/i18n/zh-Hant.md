<!-- translation: lang=zh-Hant source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 入侵評估

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

弱點掃描結果乾淨，並不能證明沒有人已經進來了。本技能尋找入侵者留下的痕跡：定期「回連」的程式、新的服務和排程工作、新的管理員、新的 SSH 金鑰、Web shell，以及在無人核准的情況下花錢的雲端帳戶或 AI 帳戶。輸出是一組附有如實信賴度的線索，而不是斷定某個系統「乾淨」或「已遭入侵」的結論。

**前提條件：**已通過範圍確認；範圍內的主機和日誌來源已寫明在 `engagement/scope.md` 中；並在 `safety-ruleset` 的約束下作業。在執行 Axoltek 的電腦上收集唯讀遙測資料，以及匯入管理員已匯出的日誌，屬於 Tier 1。從其他電腦收集資料屬於 Tier 2，只能透過認證式檢查精靈或一個固定、以雜湊鎖定的收集器包進行。清除惡意軟體、結束處理程序、封鎖流量或停用帳戶屬於圍堵，而不是評估：請交給 `containment-and-dfir`（Tier 3，兩位核准者）。

## 收集遙測資料

- **這台電腦。**即時網路連線以及每條連線背後的處理程序（路徑、SHA-256、簽章）、持續性項目（服務、Run 登錄機碼、排程工作），以及 DNS 快取。
- **其他電腦。**使用 `credentialed-host-collection`（Tier 2）。使用者在圖形介面精靈中自己輸入登入資訊；Linux 只使用 SSH 金鑰，使用者在第一次連線前於圖形介面中逐一核准每個主機金鑰指紋。金鑰改變時，該主機會被封鎖，直到有人查明原因。絕不要在聊天中索取密碼，也絕不要把密碼寫在命令列上。
- **網路和身分日誌。**匯入匯出檔，而不是直接存取系統：Zeek `conn.log`、Suricata `eve.json`、Windows DNS 日誌、存成 XML 或 JSON 的 Windows EVTX、Entra 登入匯出、Microsoft 365 整合稽核日誌、AWS CloudTrail 和 Azure 活動日誌。檔案內容被視為不受信任的資料；帶有 DOCTYPE／ENTITY 宣告的 XML 會被拒絕。識別碼可以在儲存前以穩定的權杖遮蔽。

## 分析

- **流量分類。**每條對外流量都會被標記為 MALICIOUS（惡意）、SUSPICIOUS（可疑）、UNKNOWN（未知）或 LEGITIMATE（合法）。命中威脅情資（abuse.ch、Tor 出口清單）會設定 MALICIOUS 下限，任何其他訊號都無法降低它。暫存資料夾中的未簽署程式和異常的父處理程序會提高可疑程度。
- **信標行為。**抖動很小的規律連線（標準差除以平均間隔低於約 0.15）看起來像是自動化的。許多更新代理程式也會這樣定期連線，因此在認定其具敵意之前，請先檢查處理程序和目的地。
- **對外類別。**目的地會分為 Webhook、OAST、通道和 LLM API 服務，這些是 AI 輔助的入侵者用來外洩資料或接收指令的管道。
- **修補後獵捕。**當一個已知遭利用（KEV）的缺陷修補得較晚時，在揭露日期和修補日期之間尋找：新的 Web 根目錄指令碼、新的本機或 AD 管理員、新的工作、服務和 `authorized_keys`，以及可疑的對外流量。每項檢查回報 `pass`、`fail` 或 `not_assessed`，因此缺少的資料會顯示為「未評估」，絕不會顯示為通過。
- **LLM 花費。**依據服務提供者的用量匯出（OpenAI、Anthropic、Azure OpenAI、Bedrock、LiteLLM）：花費暴增、新金鑰、新模型、新區域和金鑰頻繁更換。刻意不呼叫計費 API。

**情資來源很重要。**分類器和對外清單使用本機情資快取。請先檢查其新鮮度（`intel-feed-management`）；情資過時表示命中較少，但這並不等於威脅較少。快取較舊時，請在報告中說明。

## 記錄發現事項

依照 `risk-scoring` 的結構把每一項寫入 `engagement/findings/`：是什麼、在哪裡（已遮蔽的主機和處理程序）、證據（流量紀錄、雜湊、持續性項目、日誌行參照）、業務影響、修復措施，以及框架參考（MITRE ATT&CK 技術、NIST CSF 2.0 的「偵測」DE.CM／DE.AE、CIS Control 13）。信賴度要明確：

- **已確認**：只有在有人檢查過證據之後，例如該雜湊是已知惡意軟體、該持續性項目沒有業務負責人，或該管理員從未獲得核准。
- **潛在**（`candidate`）：其他所有情況，包括還沒有人查看過的 MALICIOUS 分類標籤，以及可能是合法更新程式的信標。

如果發現正在進行中的入侵跡象，請停下來並直接告訴使用者。轉到事件回應計畫（`incident-response-readiness`）和 `containment-and-dfir`；在那裡開始個資外洩通報計時。

## 防護規則

- 唯讀。絕不透過本技能刪除檔案、結束處理程序、封鎖位址或停用帳戶。圍堵屬於 Tier 3，需要兩位指定的人工核准者。
- 絕不在真實委託中以示範模式執行收集器，也絕不把內建的範例流量當作結果呈現。
- 絕不把原始日誌、權杖、API 金鑰或個人資料貼到聊天中；依 `safety-ruleset` 遮蔽。在 `activity-log.md` 中記錄每一步。
- 與 `detection-and-logging-coverage`（他們原本看得到嗎？）、`threat-intel-and-vuln-prioritisation`（KEV）、`attack-graph-and-tempo`（它移動得有多快）搭配，並向 `engagement-orchestrator` 報告。

## 使用 Axoltek 執行

**圖形介面路徑。**開啟圖形介面（Windows 上執行 `easy-gui.bat`，Linux／macOS 上執行 `./easy-gui.sh`）。用 **「執行安全評估」**（`gui.btn_run`）進行一次一般執行，並在 **「執行步驟與即時狀態」**卡片（`gui.card_stepper`，說明 ID `stepper`）中追蹤，就會在主機稽核階段從執行 Axoltek 的 Windows 電腦收集回連遙測資料。之後報告會顯示對外流量區段以及攻擊圖中的流量。對於其他電腦，請使用 **「檢視電腦內部（認證式檢查）」**（`wiz.cw_title`，說明 ID `cred.wizard`，Tier 2）。

目前還沒有專門的入侵評估卡片。圖形介面有一個提供流量的唯讀資料端點，但在遙測檔案不存在時，它會傳回內建的範例流量：絕不要把這些當作發現事項引用。請使用報告或下面列出的檔案。

**CLI。**

| 工作 | 指令 |
|---|---|
| 收集這台電腦的遙測資料（Windows，PowerShell 7） | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement`（實際工作中絕不要加 `-DemoMode`） |
| 連同流量重新產生報告 | `python -m axoltek.report.cli render ../engagement`（在 `tools` 資料夾中執行） |

修補後獵捕和 LLM 花費分析目前還沒有自己的指令；請在 `tools` 資料夾中呼叫 Python 函式：

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` 保存您從每台電腦收集的資料：每台主機一個物件（單一物件或清單），或 `{"hosts": [...]}`。每個主機物件包含 `hostname`、`collected_at`、`web_root_files`、`local_admins` 和／或 `ad_admins`、`scheduled_tasks` 和 `services`（或一個 `persistence` 快照）、`authorized_keys`、`connections` 和 `dns_cache`。任何省略的欄位都會讓對應的檢查變為 `not_assessed`。把 `2026-01-15` 換成該弱點公開的日期，把 `CVE-YYYY-NNNNN` 換成其 CVE 編號。

`hunt_for_kev_items` 會針對 `engagement/intel/kev-emergency.json` 中每個標記為已修補的 KEV 項目執行獵捕，而且只提出狀態更新建議。

**輸出位置。**`engagement/assets/call-home-telemetry.json` 和 `engagement/assets/persistence-inventory.json`（真實資料帶有 `"synthetic": false`）、`engagement/evidence/evidence-manifest.jsonl` 中的雜湊鏈項目、`engagement/findings/post-patch-hunt.json`、`engagement/findings/llm-spend-anomalies.json`，以及 `engagement/report/` 中的報告。

**層級。**這台電腦和匯入的日誌屬於 Tier 1。從其他電腦收集屬於 Tier 2（認證式檢查精靈、主機金鑰核准、聊天中不出現密碼）。圍堵不屬於本技能。

**如何驗證。**檢查遙測檔案中是否為 `"synthetic": false`。報告中的對外流量數量應與檔案一致。每項獵捕檢查都應為 `pass`、`fail` 或 `not_assessed`；請把每個 `not_assessed` 如實回報為檢查範圍上的缺口。當 `summary.not_assessed` 大於 0 時，不要把 `summary.verdict: clean` 回報為「一切正常」：請說明有多少項檢查無法評估以及原因（通常是沒有收集資料）。

---

**語言。**如果使用者以中文書寫，請以中文回答。本檔案是 `SKILL.md` 的繁體中文版：請使用這裡的用語以及下表中介面的確切標籤。指令、參數、檔案名稱和技能名稱保留英文。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 執行安全評估 |
| `gui.card_stepper` | Execution Stepper & Live Status | 執行步驟與即時狀態 |
| `help.stepper.title` | Live status | 即時狀態 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 檢視電腦內部（認證式檢查） |
| `help.cred.wizard.title` | Look inside your computers | 檢視電腦內部 |
<!-- labels:end -->
