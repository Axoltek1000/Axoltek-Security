<!-- translation: lang=zh-Hant source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 成熟度基準評估

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

發現事項清單告訴您哪裡出了問題。基準評估則告訴管理階層**組織相對於公認標準處在什麼位置，以及要補足差距需要做什麼**——這是主管可以據以行動、並能長期追蹤的內容。

## 用於對照的框架

使用與組織相關的框架。對於紐西蘭政府機關，優先使用前兩個：

- **NZISM**（紐西蘭資訊安全手冊）——紐西蘭政府資訊安全控制措施的基準。
- **NZ PSR**（保護性安全要求）——涵蓋治理、人員、實體和資訊安全的強制要求。
- **CIS Controls v8**——18 項控制，適合作為具體、有優先順序的技術基準（實施群組 IG1–IG3）。
- **ASD Essential Eight**——八項緩解措施，搭配 0–3 級成熟度模型；是一張出色、直白、董事會也看得懂的計分卡（修補、MFA、應用程式控制、限制管理員權限、巨集／Office 強化、備份）。
- **NIST CSF 2.0**——六項功能（治理、識別、保護、偵測、回應、復原），適合管理層級的敘述。

把每個發現事項至少對應到所用框架中的一個控制措施 ID（記錄在發現事項的 `framework_refs` 中）。缺少的部分同樣重要：標準要求、但您找不到任何證據的控制措施，本身就是一個缺口。

### 框架差距檢視（對齊指標，而非認證）

除了領域成熟度分數之外，Axoltek 還可以把發現事項和檢查結果對應到某個框架的控制措施，並為每個框架顯示一個**差距檢視**。確切的框架鍵如下：

| 鍵 | 框架 |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022（附錄 A 以及第 4-10 條） |
| `SOC2-TSC` | SOC 2 信任服務準則 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0（也是其他框架互相關聯所經過的「樞紐」） |
| `NZ-Privacy-Act-2020` | 紐西蘭《2020 年隱私法》（隱私原則已從 `NZISM-NZPA` 移到這裡） |
| `GDPR` | 歐盟 GDPR |
| `MX-LFPDPPP-2025` | 墨西哥 LFPDPPP 2025 |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA 安全規則 |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | 紐西蘭保護性安全要求 |

每一列控制措施只有一個狀態。請用淺白的話向使用者說明：

- **Gap observed（發現差距）**：有發現事項或未通過的檢查直接指向該控制措施。
- **No gap observed in tested scope（在測試範圍內未發現差距）**：對應的檢查已執行並通過。這並不表示整個組織都「符合」該控制措施。
- **Technical evidence only（僅有技術證據）**：控制措施中可以測試的部分已通過。其餘部分需要人員、原則或文件來證明。
- **No finding recorded (coverage unknown)（無發現事項紀錄，涵蓋情況未知）**：已對應檢查，但沒有紀錄顯示它們執行過。
- **Not assessed（未評估）**：這次執行中沒有任何檢查測試過它。
- **Outside technical scan, organisation to evidence（不在技術掃描範圍內，由組織提供證據）**：掃描器無法測試它（例如一項原則或一把實體鎖）。
- **Not evaluated: no in-scope host is tagged as cardholder data environment（未評估：沒有範圍內的主機被標記為持卡人資料環境）**（僅限 PCI）：沒有範圍內的主機被標記為持卡人資料環境的一部分（`scope.json` 中的 `reporting.cde`）。

工具會強制執行、您在自己的說法中也必須遵守的如實原則：

- 只有**直接**證據才能設定狀態。「Possibly related (via NIST CSF hub)」（可能相關，經由 NIST CSF 樞紐）的列只作為背景顯示，絕不改變狀態。
- **沒有合規百分比**。唯一的數字是*技術涵蓋率*：在可進行技術測試的控制措施中，實際測試過的比例。
- 絕不要寫「compliant」（合規）、「certified」（已認證）、「attestation」（鑑證）、「SOC 2 report」（SOC 2 報告）、「ASV scan」（ASV 掃描）或「SoA」（適用性聲明）。差距檢視是一種對齊指標，不是稽核、認證或合規結論。PCI 檢視還會註明它們不是 ASV 掃描或 QSA 評估。
- 控制措施標題和規則文字目前是英文資料。計畫在資料檔中逐項提供翻譯後的標題；在那之前，報告會在已翻譯的介面文字旁顯示英文標題。

## 領域成熟度評分

為每個領域依一個簡單、站得住腳的 0–5 級標準評分（適合時也可沿用 Essential Eight 的 0–3 級）。把評分標準寫進報告，讓分數可以重現：

| 等級 | 意義 |
|---|---|
| 0 | 缺少——沒有該控制措施。 |
| 1 | 初始——臨時、不一致、沒有書面紀錄。 |
| 2 | 發展中——部分部署，仍有缺口。 |
| 3 | 已定義——已在大部分環境中實施並有書面紀錄。 |
| 4 | 已管理——一致地執行、可衡量，例外情況有追蹤。 |
| 5 | 已最佳化——持續改善、經過測試（例如紅隊／紫隊）、已自動化。 |

建議的領域：身分與存取、網路與分段、弱點與修補管理、端點與裝置、雲端與 SaaS、外部暴露與 DDoS／機器人防護韌性、日誌／偵測與回應、備份與復原、治理與原則。每個領域的分數依據其發現事項（一個嚴重等級的發現事項會把該領域的分數壓得很低）以及控制措施確實有效的正面證據得出。

## 產出

1. **計分卡**——一張「領域 × 目前等級 × 目標等級」的表格，另加 Essential Eight 0–3 那一列和 CIS IG 涵蓋情況。這就是管理階層每季追蹤的基準。
2. **達到企業級水準的主要差距**——提升最弱領域的具體、依優先順序排列的行動，並對應到作為證據的發現事項和某個框架控制措施。說法例如「要把身分領域從 2 提升到 3，請做 X、Y、Z」。
3. **理想狀態是什麼樣子**——為每個薄弱領域寫一段簡短的目標狀態說明，讓團隊知道終點在哪裡，而不只是下一步。

## 規則

- 如實說明涵蓋範圍：只為委託實際評估過的領域評分；其餘標記為「未評估」，不要暗示一個您無法支撐的分數。
- 基準評估是某一時間點的快照——請註明日期並記錄其反映的範圍，讓下一次評估能公平比較。
- 把每一項改善建議都對應到一個控制措施和一個發現事項；避免團隊無法追溯到證據的泛泛建議。
- 認證式檢查結果（Tier 2，透過 WinRM 或 SSH 登入收集）比依據服務橫幅的推測更有說服力。標記為 *confirmed (credentialed)*（已確認，認證式檢查）的發現事項可以壓低一個領域的上限；*potential*（潛在，依版本橫幅判斷）的比對結果在被確認或排除之前，應描述為「可能」。

## 使用 Axoltek 執行

- **圖形介面：**成熟度計分卡是每份報告的一部分。執行評估（`gui.btn_run`，「執行安全評估」；說明 ID `run.controls`），然後開啟卡片 `gui.card_deliverables`（「04 · 交付成果與主管中心」；說明 ID `deliverables`）。若要選擇哪些框架產生差距檢視，請使用同一張卡片中的 `wiz.fw_title` 區段（「報告中的框架」；說明 ID `frameworks`），勾選框架，按 `wiz.fw_save`（「儲存框架選擇」），然後執行或重新產生報告。選擇會以 `reporting.frameworks` 儲存到 `scope.json`。範圍一經簽署，圖形介面就不會再變更它；請在簽署前選好框架，或在命令列中傳入 `--frameworks`。
- **CLI**（PowerShell，在儲存庫根目錄中，先執行 `$env:PYTHONPATH = 'tools'`）：

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  未知的框架鍵會讓指令以結束代碼 2 停止，並指出是哪個鍵。
- **結果存放位置：**`report/posture-report.html` 和 `.md`（計分卡、Essential Eight 那一列、每個框架一個差距檢視），以及 `report/report-model.json`（`maturity_scorecard`、`gap_views`、`selected_frameworks`）。
- **層級：**不需要。評分只讀取委託資料夾中既有的檔案，絕不接觸任何目標。
- **檢查結果：**開啟 `report/report-model.json`，確認這次執行未測試的領域分數為 null（「未評估」），每個差距檢視都帶有「Alignment indicator, not certification」（對齊指標，而非認證）標籤，而且 `selected_frameworks` 列出了您要求的框架。
- **已知限制：**`tools/Compare-Engagement.ps1` 仍從 `report/maturity.json` 讀取成熟度，而目前的報告產生器不會寫出這個檔案。在修正之前，比較結果中逐季的成熟度那一列會顯示「n/a」；請改為引用 `report/report-model.json` 中的成熟度。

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
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付成果（報告） |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 報告中的框架 |
| `wiz.fw_save` | Save framework choice | 儲存框架選擇 |
<!-- labels:end -->
