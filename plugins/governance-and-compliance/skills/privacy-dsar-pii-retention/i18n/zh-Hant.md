<!-- translation: lang=zh-Hant source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 隱私：個人資訊清冊、當事人請求與保留期限

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

一次評估會收集個人資訊：主機名稱（例如以某人名字命名的筆電）、使用者名稱、管理員群組成員、電子郵件地址和 IP 位址。依據紐西蘭《2020 年隱私法》和 GDPR，這些都屬於個人資訊，進行評估的人必須妥善保管。本技能**僅針對委託資料夾**協助完成三項工作：

1. **清冊**：資料夾中有哪些個人資訊，敏感程度如何。
2. **當事人請求**：找出某個人的資訊，並在被要求時刪除。
3. **保留期限**：保留期間結束時刪除原始資料，並留下紀錄。

它不會判斷某個組織是否遵守了某部隱私法，也不是法律意見。對於某個人提出的真實請求，由組織的隱私長決定公開或刪除哪些內容以及期限（紐西蘭：通常在 20 個工作天內；GDPR：通常在一個月內）。

## 開始之前

- 確認是哪個委託資料夾，以及使用者有權處理這些資料。
- 如果使用者沒有把握，請先在**副本**上操作。刪除和保留期限處理會變更檔案，而且無法復原。
- 這些指令印出的是數量和檔案名稱，而不是個人資料本身。不要把原始的個人資訊值印到聊天中。如果使用者希望您完全看不到某人的識別碼，請讓他們在自己的終端機中執行這些指令。

這些工作目前**還沒有圖形介面面板**，需要在命令列中執行。請在 `tools/` 資料夾（Python 匯入根目錄）中執行 Python 指令，或在儲存庫根目錄中設定 `PYTHONPATH=tools`。

## 1. 個人資訊清冊（唯讀）

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| 等級 | 能找到什麼 |
|---|---|
| `TIER_1_CRITICAL` | API 金鑰和權杖、`password=` 形式的值、支付卡號 |
| `TIER_2_HIGH` | 電子郵件地址、類似紐西蘭國家健康索引（NHI）的號碼 |
| `TIER_3_OPERATIONAL` | IP 位址、MAC 位址 |

請如實說明其限制：它只是模式比對。它**找不到**人名、使用者名稱或主機名稱，可能把其他代碼誤認為 NHI 號碼或卡號，而且會略過 `.log` 和 `.tsv` 檔案。請把它當作起點，而不是證明資料夾乾淨的依據。任何 `TIER_1_CRITICAL` 命中都表示可能有機密資訊以明文形式儲存：請告訴使用者，並依照 `secrets-and-exposure-scanning` 技能處理。

## 2. 當事人請求（DSAR）

**先搜尋（唯讀）。**它會列出哪些檔案提到了這個人，以及提到了幾次：

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

請使用您手上最精確的識別碼（完整的電子郵件地址、完整的使用者名稱）。搜尋是不分大小寫、至少 3 個字元的文字比對，因此簡短或常見的詞也會比對到其他詞的內部。它只讀取文字檔（`.md`、`.json`、`.jsonl`、`.txt`、`.html`、`.xml`、`.yml`、`.yaml`、`.csv`、`.tsv`、`.log`）；封包擷取檔和其他二進位檔不會被搜尋，必須手動檢查。

**只有在請求確認後才刪除。**這會直接修改檔案。請先向使用者展示搜尋結果，並取得明確的「可以執行」（Tier 2：會變更資料）。

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

它的作用：把每個符合項目換成 `[REDACTED-DSAR]`，並在 `assets/dsar-erasure-log.json` 中附加一筆收據（收據 ID、時間、操作人員、原因、變更的檔案、`complete` 或 `partial`）。收據保存的是識別碼的 SHA-256 雜湊，而不是識別碼本身。該雜湊使用固定的鹽值，因此任何已經知道該識別碼的人都能確認被刪除的就是它；請把這份日誌也當作個人資料處理。

刪除之前請提醒使用者：

- **它會破壞證據指紋。**被變更的證據檔案在之後的稽核證據包中會顯示為 TAMPERED。請先產生仍需要的稽核證據包，並在委託紀錄中註明這次刪除（收據 ID）。
- **控制檔案。**如果搜尋命中了 `scope.json`、`approvals.json` 或 `activity-log.md`，刪除動作會變更許可紀錄，並使操作人員簽章（`scope.json.sig`）失效。請停下來詢問使用者希望如何處理這些檔案；通常正確的做法是保留許可紀錄，並以書面說明原因。**刪除指令無法略過檔案。它會改寫搜尋找到的每一個檔案。**如果搜尋命中了 `scope.json`、`scope.json.sig`、`approvals.json` 或 `activity-log.md`，而使用者希望保留許可紀錄，**不要**執行刪除指令。請手動（或在副本上）塗黑列出的其他檔案，並在委託紀錄中寫明這項決定以及變更了什麼。
- **部分完成。**`status: partial` 會列出無法改寫的檔案（不是 UTF-8／UTF-16 文字）。這些需要手動刪除。
- **其他地方的副本。**已寄出的報告、稽核證據包、結案封存包、備份和雲端同步歷程都在資料夾之外。請把它們列出來交給使用者處理。

## 3. 執行保留期限

保留期限在建立委託時記錄（`tools/new-engagement.ps1 -RetentionDays <n>`，預設 90，寫入 `retention.json`）。

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` 可以是一個委託資料夾，也可以是存放多個委託的資料夾。這個指令碼需要 PATH 中有 `uv`（它透過專案以雜湊鎖定的執行環境來執行 Python）。`-Operator` 和資料夾路徑中不要包含撇號。

執行保留期限會做什麼（讓您可以如實說明）：

- 它只刪除 `evidence/` 和 `assets/` 中的原始擷取檔：`*.pcap`、`*.cap`、`*.dmp`、`*.raw` 以及名稱中包含 `unmasked` 的檔案。發現事項、報告、活動日誌和資料夾中的其他內容都會保留。若要刪除整個委託，請使用結案流程（`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`，見資料處理指南）。
- 它會寫出 `retention-destruction-record.json`：刪除了什麼、哪些檔案無法刪除，以及所保留之報告、證據清單和範圍檔的 SHA-256 雜湊。其中的 `tombstone_signature` 欄位只是一個普通的 SHA-256 指紋，**不是**密碼學簽章；不要說它經過簽署。
- 刪除檔案是邏輯刪除。資源回收筒、雲端版本歷程、SSD 殘留和備份仍需要依資料處理指南中的手動步驟處理。

**已知限制（請告訴使用者）。**指令碼從 `scope.json` 讀取銷毀日期（`retention.destroyBy`、`retention.retentionDays` 或 `destroyBy`）。它**尚未**讀取 `retention.json`，而 `new-engagement.ps1` 正是把日期寫在那裡。如果 `scope.json` 中沒有日期，指令碼會使用 `createdAt`／`startDate`，否則使用資料夾的最後修改時間，再加 90 天。使用資料夾時間作為後備時，每當委託最上層資料夾中有檔案新增或刪除，日期就會往後延，因此一個委託可能無限期地維持 ACTIVE（有效）狀態，演練顯示的日期也可能比昨天顯示的更晚。在指令碼能讀取 `retention.json` 之前，可以把 `"retention": {"destroyBy": "<date from retention.json>"}` 加入 `scope.json`（這會變更 `scope.json`，因此必須重新進行操作人員簽署），或手動追蹤日期。執行之前，一定要把演練顯示的日期與 `retention.json` 比較。若要直接檢查某個委託的日期：

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## 使用 Axoltek 執行

**圖形介面路徑。**目前沒有；只能使用命令列（見上文）。圖形介面的稽核證據包（`auditor-evidence-pack` 技能）預設不納入證據檔案，這樣可以讓個人資料不出現在您寄出的內容中。

**命令列。**`./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` 會執行保留期限檢查。除非加上 `-DryRun:$false`，否則它只是演練：只列出每個委託、剩餘天數和將會刪除的檔案數量，不會刪除任何內容。此指令碼需要 PowerShell 7 和 `uv`（見第 3 節）。

**輸出位置。**清冊和搜尋只會印在螢幕上。刪除動作寫入 `<engagement>/assets/dsar-erasure-log.json`（如果舊日誌無法讀取，則寫入一份附日期的新日誌）。保留期限處理寫入 `<engagement>/retention-destruction-record.json`。

**層級。**清冊、搜尋和保留期限演練屬於 Tier 1（唯讀、本機）。刪除和執行保留期限會變更或刪除本機資料，因此請視為 Tier 2：確切展示將會變更的內容，並等待明確的「可以執行」。這些動作都不會接觸網路或任何目標。

**如何檢查結果。**刪除之後，再次執行搜尋：應該找不到任何結果。執行保留期限之後，開啟 `retention-destruction-record.json`，確認 `purge_failures` 是空的。

## 規則

- 只處理委託資料。絕不用這些工具搜尋、複製或刪除客戶系統上的資料。
- 在聊天中只印出數量和檔案名稱，絕不印出原始個人資料。
- 刪除和執行保留期限都需要在搜尋或演練之後取得明確確認。
- 絕不把輸出說成是法律合規方面的決定。
- 文書作業的範本：`docs/templates/dpia_template.md`、`docs/templates/gdpr_art30_record.md` 和 `docs/templates/nz_privacy_act_breach_procedure.md`。

更多詳情：[docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md)（第 2、4 和 5 節）以及 [docs/LEGAL.md](../../../../../docs/LEGAL.md)。

---

**語言。**如果使用者以中文書寫，請以中文回答。本檔案是 `SKILL.md` 的繁體中文版：請使用這裡的用語以及下表中介面的確切標籤。指令、參數、檔案名稱和技能名稱保留英文。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
<!-- labels:end -->
