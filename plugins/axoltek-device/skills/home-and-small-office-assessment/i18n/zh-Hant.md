<!-- translation: lang=zh-Hant source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 家庭與小型辦公室評估

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

這裡有兩項工作：

1. **適合家庭或小型辦公室規模的安全檢查。**簡短、Tier 1（唯讀）、用日常用語說明，只提出幾項清楚的修正，而不是一長串技術清單。
2. **Smart Home Assist（智慧家庭助理）。**Axoltek 手持裝置可以當作使用者自己的電視、投影機、電風扇、燈具和熱泵空調的遙控器。本技能說明它如何運作，最重要的是說明發送訊號時的安全規則。

**前提條件：**已通過 `scope-and-authorization`（使用者擁有該住家或辦公室，或取得書面許可），並在 `safety-ruleset` 的約束下作業。絕不詢問或儲存住在或在那裡工作之人員的細節。在您撰寫的任何內容中（發現事項、範例、測試、文件），請使用「Home 1」「Lounge」「TV 1」這類通用名稱；絕不使用真實姓名、地址、網路名稱或對某個家庭的描述。

## 第 1 部分：家庭或小型辦公室檢查

### 第 1 步：選擇設定檔

搭配 `data/org-profiles.json` 使用 `tools/axoltek/profiles.py`（`recommend_profile(seats, ...)`），並與使用者確認所選的設定檔：

| 設定檔 | 適用情況 | 報告版本 | 框架 | 掃描 |
|---|---|---|---|---|
| `home` | 一個家庭 | `home-plain-language`、`it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | 約 1-20 個座位 | `executive`、`it-admin-monday` | NIST CSF 2.0、ASD Essential Eight、CIS Controls v8 | Quick |

兩個設定檔的所有外部連接器都是關閉的（沒有 SIEM、EDR、工單系統或通知），而且預設停留在 Tier 1。自動修補只限於核准時段內的工作站和筆電；不提供圍堵和欺敵功能。

### 第 2 步：執行檢查（分派給專項技能）

| 領域 | 分派給 | 家庭 | 小型辦公室 |
|---|---|---|---|
| 網路上有什麼（包括智慧家庭裝置） | `asset-discovery` | 是 | 是 |
| Wi-Fi 和路由器設定 | `wifi-assessment`；使用裝置時為 `axoltek-device-and-rf-assessment` | 是 | 是 |
| 已知弱點和缺少的更新 | `vulnerability-scanning`、`patch-and-eol-review` | 是 | 是 |
| 智慧電視、攝影機、插座和其他 IoT | `ot-ics-and-iot-security`（IoT 部分） | 是 | 是 |
| 電子郵件網域（SPF、DKIM、DMARC） | `email-and-domain-security` | 如果家中擁有網域 | 是 |
| 外洩的機密資訊和密碼 | `secrets-and-exposure-scanning`、`password-and-credential-audit` | 是 | 是 |
| 正在使用的 AI 工具和代理 | `ai-llm-and-agentic-posture` | 是 | 是 |
| Microsoft 365／Google 帳戶 | `entra-m365-review` | 選用 | 是 |
| 網際網路看得到什麼 | `external-exposure-and-ddos-resilience` | 選用 | 是 |
| 備份和勒索軟體 | `backup-and-ransomware-resilience` | 選用 | 是 |
| 外部 IT 協助人員和應用程式 | `third-party-and-saas-risk` | 否 | 是 |

任何沒有檢查的項目都回報為 **「Not assessed」（未評估）**，絕不回報為通過。

### 第 3 步：用淺白的話報告

為家庭產生 `home-plain-language` 版本，為小型辦公室產生 `executive` 版本，兩者都另外搭配 `it-admin-monday` 給負責修正的人（`report-cli-and-variants`、`posture-report-generator`）。開頭先列出最重要的三到五項修正，說明每項需要多久，並避免術語。如果使用者使用了裝置，報告中也會有 Smart Home Assist 區段（第 2 部分第 5 步）。

## 第 2 部分：Smart Home Assist（家庭遙控器）

裝置韌體屬於專有軟體，不在這個儲存庫中（未公開發布，也不受 Apache License 2.0 規範）。以下內容都是 `tools/axoltek/home/` 中的開放平台部分，以及裝置指南頁面 `docs/axoltek-tutorial/<lang>/infrared.md`。電腦端絕不發送訊號：它只會透過 USB 檢查、暫存和上傳，**每一次發送都是在裝置上實際按下滾輪**。

### 第 1 步：安全規則（一定要告訴使用者）

這些規則由裝置強制執行，並由電腦端的 `home/txgate.py`（`policy`、`pair_gate`）、`home/region.py` 和 `home/raw_policy.py` 同步把關。絕不提供繞過它們的方法，也絕不描述任何變通做法。

- **絕不：安全與門禁。**警報器、生命安全設備、大門、車庫門、門鎖和車輛絕不發射，也絕不配對。它們的遙控器被歸類為安全類，其原始訊號絕不儲存或分享。
- **加熱類設備：除了在該家電自己的頁面外，只能關閉。**從圖形介面、情境、掃描及任何其他路徑，暖氣機、燃氣暖爐、電熱毯、烹飪家電、電熱水壺、烘衣機和熨斗只能被**關閉**，而且要使用經過驗證的獨立 OFF 代碼。要開啟它們，必須由看得到該家電的人，在裝置上該家電自己的頁面實際按下滾輪。熱水器、電動車充電器和抽水馬達每次發送都需要實際按下。
- **熱泵空調／冷氣**屬於「climate」（空調）類別：完整狀態（模式、設定溫度 16-31 C）只能從裝置的熱泵遙控器畫面、以實際按壓設定。掃描和情境一律只能關閉。沒有開機定時器，也沒有排程；只有機器本身的關機定時器。
- **按下才發送。**這個版本沒有排程、LAN、MQTT、Home Assistant、網頁遙控器或中繼器發送。在圖形介面中輸入的發送需要輸入確認文字。
- **與無線電接收器配對**在這個版本中是關閉的；即使啟用，也只適用於空調機組、電風扇、燈具、插座、遮光簾和門鈴，而且需要先出現警告、輸入確認文字，並按下家電上的 PROG／學習按鈕。
- **發射地區。**Sub-GHz 發送會對照該地區的頻段清單檢查（例如在紐西蘭會拒絕 315 MHz）。變更地區只能透過 USB 傳輸線進行：輸入地區名稱，再按下裝置上的滾輪。與居住國家不同的地區，會在報告中顯示為中等級項目。
- 只能用在使用者自己的設備上。第一次發送之前，請與使用者一起閱讀 [docs/LEGAL.md 第 3 節](../../../../../docs/LEGAL.md)。

### 第 2 步：新增遙控器

在圖形介面的 **「家庭遙控器（尋找我的代碼、匯入、已安裝的遙控器）」**面板中，裝置接在 USB 上：

- **「尋找我的代碼」：**選擇家電和品牌（或「I don't know the brand」，不知道品牌），然後按 **「在裝置上開始」**。裝置一次只顯示一個候選代碼；使用者按下滾輪發送它，並在裝置上回答 YES 或 NO。它絕不會自己跳到下一個。回答 YES 會儲存整個遙控器。
- **「從檔案匯入代碼」：**選擇 **「格式」**、**「家電類型」**、**「檔案來源」**和 **「名稱」**，選擇代碼檔（最大 512 KB），按 **「檢查檔案」**，再按 **「安裝到裝置」**。檢查和安裝都絕不會發送任何東西。空調類 JSON 檔只會儲存用於學習；請改用裝置上的熱泵遙控器。
- **熱泵空調／冷氣：**在裝置上進入 `5. Infrared > 2. Universal Remote > Heat pump / AC > Full remote set-up`：選擇品牌，然後對每個機型系列進行一次 OFF 測試。如果都不行，請使用 Learn a remote（學習遙控器；學習到的熱泵按鈕仍然只能關閉）。
- **房間與距離：**把遙控器放進某個房間（Lounge、Bedroom、Office 等），並使用 **「紅外線距離測試（1、3 和 5 公尺）」**確認它從使用者坐的位置就能送達。

### 第 3 步：授權與代碼的來源

`home/bundle.py` 決定哪些內容可以分享或隨附：

- **IRDB CSV** 有自己的限制性授權：使用者必須勾選「I obtained this file myself and will use it on my own devices only」（這個檔案是我自己取得的，只會用在我自己的裝置上）。IRDB 資料絕不隨附、匯出或分享。
- 來源不明的檔案（「user import」，使用者匯入）只會留在使用者的電腦和裝置上。使用者在裝置上學習到的代碼算是他們自己的。
- `tools/axoltek/home/data/universal/` 中隨附的萬用遙控器資料庫，在 `PROVENANCE.csv` 和 `NOTICE.txt` 中列出每一組的來源和授權。

### 第 4 步：維護者工具（絕不下載任何東西）

- `python -m axoltek.home.libdata --check` 會對隨附的資料庫執行發行檢查。
- `python -m axoltek.home.libbuild --out <dir> ...` 會從維護者自己建立的本機 git 複製重新建置資料庫；來源會被當作不受信任的資料讀取，而 `--exclude-licence GPL-3.0-only` 可以產生只含寬鬆授權的版本。
- `python -m axoltek.home.pack verify <file.axopack>` 會檢查已簽署的資料庫套件（`build` 和 `keygen` 僅限維護者使用；私鑰保持離線）。在維護者建立發行金鑰之前，裝置會拒絕所有套件，而且套件絕不會包含加熱類或安全類家電。
- `python -m axoltek.home.menu_manifest` 會檢查裝置選單表是否與 `home/menu_manifest.json` 一致。

### 第 5 步：哪些內容會進入報告

`home/report_log.py` 會在 `<engagement>/assets/home-assist-log.jsonl` 中保存紀錄：地區變更、配對、被拒絕的發送（只計數）、裝置儲存空間狀態，以及未設定的裝置時鐘。每一筆紀錄都會先經過 `raw_policy.sanitize_record()`，因此原始訊號時序絕不會進入日誌或報告。報告模型會把它們顯示為 Smart Home Assist 區段。裝置的擷取判定則經由 `axoltek-device-and-rf-assessment` 處理。

## 使用 Axoltek 執行

- **圖形介面路徑：**組織設定檔選擇器（`home` 或 `small-office`），然後是一般的掃描和報告流程；Smart Home Assist 則使用無線分頁上的 **「家庭遙控器」**面板（`home.title`）。
- **裝置指南：**`docs/axoltek-tutorial/<lang>/infrared.md`（尋找我的代碼、匯入、家庭遙控器、熱泵空調／冷氣、房間）。
- **輸出：**委託的發現事項和報告；`assets/home-assist-log.jsonl`。
- **層級：**檢查屬於 Tier 1。每次發送都是使用者在裝置上的動作，絕不自動化。
- **法律：**[docs/LEGAL.md 第 3 節](../../../../../docs/LEGAL.md)（無線電與發射）和第 9 節（裝置與韌體授權）。

---

**語言。**如果使用者以中文書寫，請以中文回答。本檔案是 `SKILL.md` 的繁體中文版：請使用這裡的用語以及下表中介面的確切標籤。指令、參數、檔案名稱和技能名稱保留英文。

## 介面標籤

下表列出 Axoltek 介面以繁體中文顯示的確切標籤（尚未翻譯的標籤以英文顯示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hant (do not edit by hand) -->
| Key | English | 繁體中文 |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | 家庭遙控器（尋找我的代碼、匯入、已安裝的遙控器） |
<!-- labels:end -->
