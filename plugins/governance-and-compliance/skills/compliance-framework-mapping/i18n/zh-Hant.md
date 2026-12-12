<!-- translation: lang=zh-Hant source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 合規框架對應

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

本技能用淺白的語言說明某個發現事項與哪些框架控制措施相關，以及哪些控制措施是掃描根本無法給出任何結論的。它絕不對某個框架給出通過或未通過的結論，也絕不說某個控制措施已符合。只有經認可的稽核人員（對於 PCI DSS，則是 QSA 或 ASV）才能給出這類意見。

每份輸出都附有 **「Alignment indicator, not certification」**（對齊指標，而非認證）標籤。為使用者摘要結果時，請保留這段措辭。

## 可以如實說的話

- 「這些發現事項與這些控制措施相關」（一種對應）。
- 「針對這個控制措施，評估發現了差距」或「在所測試的範圍內未發現差距」。
- 「掃描無法測試這個控制措施；需要由貴組織為其提供證據。」
- 「這次委託沒有評估這個控制措施。」

## 絕不能說的話

- 「合規（compliant）」「通過（passed）」「已符合（met）」「已認證（certified）」「已鑑證（attested）」「可迎接稽核（audit-ready）」「SOC 2 報告」「適用性聲明（Statement of Applicability）」「ASV 掃描」或「QSA 評估」。
- 合規百分比。差距檢視有一個**技術涵蓋率（technical coverage）**數字：在可進行技術測試的控制措施中，實際測試過的比例。提供它時一定要附上標籤，並說明它不是分數。

## 內附的框架

目錄位於 `data/controls/`（結構為 `axoltek.control-catalog/2`；CIS v8、Essential Eight、NZ PSR 和 AI 目錄為 `/1`）。每個目錄包含控制措施 ID，以及 **Axoltek 自行撰寫的簡短標題**（最多 90 個字元）。不隨附任何來自 ISO、AICPA、PCI SSC 或 CIS 的文字。如果使用者需要官方措辭，必須查閱自己持有的標準正式授權副本。

| 框架鍵（請嚴格使用） | 是什麼 | 說明 |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022，全部 93 項附錄 A 控制以及第 4-10 條 | 各條款只是指引（掃描無法測試） |
| `SOC2-TSC` | AICPA SOC 2 信任服務準則（2017 年版，關注要點於 2022 年修訂） | 準備情況證據，絕不是 SOC 2 報告 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | 許多控制措施只適用於持卡人資料環境（見下文）。部分要求編號標示為 *（reference to be verified，參考編號待核實）* |
| `NIST-CSF-2.0` | NIST 網路安全框架 2.0 | 所有其他目錄都指向的**樞紐** |
| `NZ-Privacy-Act-2020` | 紐西蘭《2020 年隱私法》：IPP1-13、IPP3A 以及第 6 部分的個資外洩義務 | 在條款編號確認之前，個資外洩義務的 ID 帶有 `ref_status: "verify"` |
| `GDPR` | 歐盟 GDPR 中關於安全、問責、個資外洩和資料傳輸的條款 | 第 32(1)(d) 條只算 `partial`（部分）：一個委託只是一次測試，而不是定期流程 |
| `MX-LFPDPPP-2025` | 墨西哥 LFPDPPP（DOF 2025-03-20），以原則為基礎的 ID | 條款編號仍待核實。一定要註明 DOF 日期，因為 2010 年的法律名稱相同 |
| `NZISM-NZPA`、`NZ-PSR`、`HIPAA-Security`、`ASD-Essential-Eight`、`CIS-Controls-v8` | 其他附有差距檢視的框架 | CIS 列只隨附編號和我們自行撰寫的簡短名稱 |

`ISO-IEC-42001-2023`、`NIST-AI-RMF-1.0`、`OWASP-LLM-Top10-2025`、`OWASP-Agentic-Threats`、`MITRE-ATLAS` 和 `Google-SAIF` 是 AI 治理目錄；這些請使用 `ai-governance-admin-pack` 技能。

**翻譯。**控制措施標題目前是英文資料。計畫在之後的版本中為目錄檔提供依語言的標題對照。在那之前，請為使用者翻譯說明性內容，但控制措施 ID 和框架鍵保留英文。

## 對應如何運作

1. **檢查到控制措施的對應**（`data/check-control-map.json`，結構為 `axoltek.check-control-map/2`）。每個檢查 ID（精確 ID，或 `vuln-osv-*` 這類萬用模式）依框架列出它為哪些控制措施提供證據，類型為 `direct`（直接）或 `supporting`（支援性）。每個項目都對應到 NIST CSF 2.0，並對應到 ISO、SOC 2 和 PCI，或如實給出 `na`（不適用）的理由。
2. **只有直接證據才能設定狀態。**`supporting` 對應以及僅「possibly related (via NIST CSF hub)」（可能相關，經由 NIST CSF 樞紐）的控制措施，只作為背景顯示，絕不改變狀態。
3. **未對應的發現事項會列為未對應。**工具絕不會猜測控制措施。

### 差距檢視狀態（每個控制措施一個，取第一條符合的規則）

| 狀態 | 淺白意義 |
|---|---|
| `not_assessable` | 掃描無法測試（原則、人員、合約）。必須由組織提供證據。 |
| `out_of_cde_scope` | 僅限 PCI：適用於持卡人資料環境，但沒有範圍內的主機被標記為其一部分。 |
| `gap_observed` | 有一個（仍未解決的）發現事項或一項未通過的檢查直接對應到該控制措施。 |
| `partial_evidence` | 有檢查通過，但掃描只能涵蓋該控制措施的一部分。 |
| `no_gap_observed` | 每一項直接對應且已執行的檢查都通過了。這**不是**「合規」：它只涵蓋測試過的內容。 |
| `coverage_unknown` | 已對應檢查，但它們都沒有留下結果紀錄。 |
| `not_assessed` | 沒有直接對應，或對應的檢查出錯或被略過。 |

### PCI DSS：持卡人資料環境（CDE）

標記為僅限 CDE 的控制措施會顯示 `out_of_cde_scope`，除非範圍檔把範圍內的主機標記為 CDE。請詢問使用者哪些主機儲存、處理或傳輸卡片資料，然後由使用者把這些資訊記錄到 `scope.json` 的 `reporting.cde.hosts`（IP 位址）或 `reporting.cde.cidrs` 下。CDE 主機只有在同時位於範圍內時才會計入。絕不要猜測哪些主機屬於 CDE。

## 使用 Axoltek 執行

**圖形介面路徑。**開啟圖形介面（Windows 上執行 `easy-gui.bat`，Linux／macOS 上執行 `./easy-gui.sh`），選擇委託，進入**交付成果**卡片（標籤鍵 `gui.card_deliverables`，說明 ID `deliverables`）。在 **「報告中的框架」**（`wiz.fw_title`，說明 ID `frameworks`）中：

1. 勾選使用者所遵循的框架。清單會顯示每個目錄的版本，以及有多少控制措施可以透過掃描測試。
2. 按 **「儲存框架選擇」**（`wiz.fw_save`）。這只會寫入委託 `scope.json` 中的 `reporting.frameworks`。
3. 照常產生報告。報告中現在會為每個所選框架增加一個差距檢視區段。

如果使用者什麼都沒有儲存，報告會使用其組織設定檔（`data/org-profiles.json`）中的預設值，或不顯示任何框架區段。

**CLI。**在 `tools/` 資料夾（Python 匯入根目錄）中執行，或在儲存庫根目錄中設定 `PYTHONPATH=tools`。

| 工作 | 指令 |
|---|---|
| 產生附有所選框架差距檢視的報告 | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| 同上，使用另一種語言 | 加上 `--lang de`（en、es、fr、de、it、pt、ja、ko、zh-Hans、zh-Hant） |
| 同時產生董事會或主管機關檢視 | 加上 `--variant board` 或 `--variant regulator` |
| 維護者：建議新的對應供審閱 | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

`--frameworks` 的鍵必須與已載入的目錄完全一致（見上表）；其他任何值都會被拒絕。`suggest_mappings` 只會寫出一份審閱用 CSV，列出經由 NIST CSF 樞紐找到的候選對應。它絕不會編輯 `data/check-control-map.json`：由人逐列審閱並手動編輯對應。

**輸出位置。**差距檢視位於 `<engagement>/report/posture-report.html` 和 `.md` 中（以及任何讀者版本檔案中）。框架選擇保存在 `scope.json` 中。

**層級。**Tier 1。這只會讀取本機檔案（目錄、對應、報告模型和檢查結果）。它絕不接觸網路或任何目標。

**如何檢查結果。**開啟報告的框架區段並確認：有「Alignment indicator, not certification」標籤；掃描無法測試的控制措施顯示 `not_assessable`；涵蓋率數字附有標籤；如果有發現事項沒有對應，會出現一份「Findings not mapped to a framework control」（未對應到框架控制措施的發現事項）清單。

## 規則

- 對應是以 Axoltek 自己的話寫成的指引。每當結果要交給客戶、稽核人員或董事會時，都要說明這一點。
- 絕不把標準中的文字複製到發現事項、對應、目錄或聊天回答中，即使使用者持有正式授權副本也不行。請改為引用控制措施 ID。
- 如實對待 *（reference to be verified，參考編號待核實）*：告訴使用者該 ID 可能還會變動。
- 如需正式意見，請引導使用者聯絡經認可的稽核人員（ISO 27001 驗證機構、SOC 2 的會計師事務所、PCI DSS 的 QSA 或 ASV，或隱私法方面的隱私律師）。
- 若要把證據交給稽核人員，請使用 `auditor-evidence-pack` 技能。
- 關於委託資料本身的隱私請求，請使用 `privacy-dsar-pii-retention` 技能。

更多詳情：[docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) 和 [docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md)。

---

**語言。**如果使用者以中文書寫，請以中文回答。本檔案是 `SKILL.md` 的繁體中文版：請使用這裡的用語以及下表中介面的確切標籤。指令、參數、檔案名稱和技能名稱保留英文。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 交付成果與主管中心 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 交付成果（報告） |
| `wiz.fw_title` | Frameworks in the report | 報告中的框架 |
| `help.frameworks.title` | Frameworks in the report | 報告中的框架 |
| `wiz.fw_save` | Save framework choice | 儲存框架選擇 |
<!-- labels:end -->
