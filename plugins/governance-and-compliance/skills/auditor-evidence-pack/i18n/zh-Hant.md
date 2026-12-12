<!-- translation: lang=zh-Hant source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 稽核證據包

> 機器翻譯，待母語人士審閱。以英文 `SKILL.md` 為準。指令、參數、檔案名稱和技能名稱保留英文。介面上的確切文字請以文末「介面標籤」表為準。

證據包把稽核人員通常要求的所有內容放進一個 zip 檔中，並為每個檔案附上指紋（SHA-256），以便察覺之後的任何更動。它是**可察覺竄改的（tamper-evident）**，而不是「防竄改」「鑑識可靠」或「可作為法庭證據」。絕不要使用這些說法。

證據包協助稽核人員規劃他們自己的工作。它**不是**稽核意見、認證、鑑證、SOC 2 報告、ASV 掃描、QSA 評估或適用性聲明（Statement of Applicability）。在使用者寄出之前，請明確告訴使用者這一點。

## 產生之前

1. **先產生報告。**證據包使用 `report/report-model.json`。如果它不存在，證據包會自行產生模型，但先產生報告（見 `compliance-framework-mapping` 技能）可以讓使用者在任何內容離開其電腦之前審閱發現事項。
2. **框架。**矩陣和準備情況表涵蓋為報告選擇的框架。如果沒有選擇任何框架，證據包會退回使用組織設定檔，或使用 ISO 27001 + SOC 2 + PCI DSS + NIST CSF。
3. **個人資料。**請詢問稽核人員是否真的需要證據檔案。證據中可能包含姓名、地址和帳戶名稱。預設情況下不會納入；證據包仍會列出它們的指紋。只有在稽核人員需要、而且使用者有權分享時才納入。
4. **簽署（選用）。**簽署可以證明證據包是由哪一把操作人員金鑰產生的。它需要操作人員的 Ed25519 金鑰。密碼片語由使用者在圖形介面中輸入，或透過 `AXOLTEK_KEY_PASSPHRASE` 環境變數或 `--passphrase-stdin` 提供給命令列。絕不要請使用者在聊天中輸入密碼片語或密碼，也絕不要把它們寫在命令列上。

## 包含哪些內容

| 項目 | 是什麼 |
|---|---|
| `README.html` / `README.md` | 證據包是什麼、不是什麼；語言說明（「English is the reference version」，以英文版為準） |
| `00-pack-manifest.json` | 每個檔案及其 SHA-256 和大小、目錄和對應的版本、情資來源日期、語言、遮蔽模式、`pack_sha256` |
| `00-pack-manifest.json.sig` | 只在簽署時存在：對清單的 Ed25519 簽章 |
| `01-scope-and-authorization/` | 許可紀錄摘要、範圍摘要、測試時段和層級 |
| `02-methodology.html` / `.md` | 檢查是如何進行的、情資來源及其日期、AI 使用聲明 |
| `03-limitations.md` | 掃描無法評估的內容、涵蓋缺口、ASV／QSA／CPA 免責聲明 |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | 控制措施、狀態、依據（直接或繼承）、檢查、發現事項、證據指紋和驗證結果 |
| `05-readiness/<framework>.csv` / `.html` | 適用性聲明風格的準備情況表，附有由組織自行填寫的空白欄位 |
| `06-findings.csv`、`06-unmapped-findings.csv` | 發現事項，以及沒有對應控制措施的發現事項 |
| `07-evidence-verification.json` | 對每個證據檔案重新計算雜湊的結果（VERIFIED、MISSING、TAMPERED 或 REJECTED）以及雜湊鏈檢查 |
| `08-chain-of-custody.md` / `.json` | 誰在何時產生了證據包，另附一份空白的移交紀錄 |
| `09-attributions-and-notices.md` | 框架和資料來源的出處說明、Apache-2.0 聲明 |
| `report-model.json` | 報告資料，已遮蔽 |
| `evidence/` | 只在納入證據檔案時存在 |

除非委託的 `reporting.credentialDisclosure` 為 `full`，否則身分資訊都會遮蔽。在遮蔽模式下，原始證據清單不會納入，改為一份遮蔽後的副本和雜湊鏈檢查結果；README 會加以說明。

## 使用 Axoltek 執行

**圖形介面路徑。**開啟圖形介面（Windows 上執行 `easy-gui.bat`，Linux／macOS 上執行 `./easy-gui.sh`），選擇委託，進入**交付成果**卡片（標籤鍵 `gui.card_deliverables`，說明 ID `deliverables`）。在 **「稽核證據包」**（`wiz.pack_title`，說明 ID `auditorpack`）下：

1. 選擇 **「證據包的語言」**（`wiz.pack_lang`）。控制措施 ID 和出處說明行保留英文。
2. 只有在稽核人員需要時才勾選 **「包含證據檔案」**（`wiz.pack_evidence`）。勾選後會出現有關個人資料的警告。
3. 可選擇勾選 **「以我的操作人員金鑰簽署證據包」**（`wiz.pack_sign`），如果金鑰設有密碼片語，請在輸入框中輸入。
4. 按 **「產生稽核證據包」**（`wiz.pack_build`），然後按 **「下載證據包」**（`wiz.pack_download`）。

**CLI。**在 `tools/` 資料夾（Python 匯入根目錄）中執行，或在儲存庫根目錄中設定 `PYTHONPATH=tools`。

| 工作 | 指令 |
|---|---|
| 產生證據包 | `python -m axoltek.report.cli auditor-pack <engagement>` |
| 選擇框架和語言 | 加上 `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` |
| 同時寫出未壓縮的版本 | 加上 `--dir <engagement>/report/auditor-pack-review`（新的或空的資料夾） |
| 納入證據檔案 | 加上 `--include-evidence`（注意上文的個人資料警告） |
| 納入已簽署的許可文件 | 加上 `--include-authorization-doc` |
| 簽署 | 加上 `--sign --signing-key <operator key PEM>`；密碼片語來自 `AXOLTEK_KEY_PASSPHRASE` 或 `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` 接受相同的選項。

**輸出位置。**預設為 `<engagement>/report/auditor-evidence-pack.zip`（圖形介面會把它命名為 `auditor-pack-<UTC time>.zip`）。在委託內部，zip 檔只能放在 `report/` 下，絕不能放在 `evidence/` 下。指令會印出證據包的 `pack_sha256`。

**層級。**Tier 1。產生過程只讀取本機委託檔案，而且只寫出證據包。它絕不接觸網路或任何目標。

## 驗證證據包（寄出之前，以及在稽核人員那一端）

目前還沒有獨立的指令；請使用 Python 輔助函式（在 `tools/` 中執行）：

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

如果還要檢查簽署者，請把操作人員的公鑰檔案作為第二個參數傳入：

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

用淺白的話解讀結果：

- `ok: true` 且 `pack_sha256_ok: true`：列出的每個檔案都相符，沒有增加或刪除任何檔案，清單中的聲明也沒有改變。
- `mismatched`、`missing` 或 `unlisted` 不是空的：證據包在產生之後被更動過。不要依賴它；請重新產生。
- `signature: valid` 且 `key_trusted: true`：由您提供的金鑰簽署。
- `signature: valid-embedded-key-unverified`：清單與簽章檔中內嵌的金鑰相符。這證明了完整性，但**不能**證明是誰簽署的。請透過另一個管道（電話、當面）與操作人員核對 `key_fingerprint`。
- `signature: absent`：證據包產生時沒有簽署（預設情況）。這沒有問題；完整性依靠您透過另一個管道傳給稽核人員的 `pack_sha256` 來保證。
- `signature: missing` 或 `invalid`：把證據包視為不可信。

## 移交

1. 把 zip 檔交給稽核人員，並透過**另一個管道**告知其 `pack_sha256`（如果已簽署，也要告知操作人員金鑰指紋）。
2. 以 `08-chain-of-custody.md` 中的空白移交紀錄為範本，記錄這次移交（交出人、接收人、日期、方式、證據包 SHA-256）。請把這份紀錄保存在證據包**之外**：修改證據包內的任何檔案都會改變其指紋，證據包隨後就會驗證失敗。
3. zip 檔**沒有加密**。如果它要離開組織，請先加密（例如使用 7-Zip AES-256 壓縮檔或稽核人員的安全入口網站），並透過另一個管道傳送壓縮檔密碼。
4. 提醒稽核人員：準備情況表中的適用性、理由和實施狀態欄位由組織填寫。

## 規則

- 只使用「可察覺竄改（tamper-evident）」這個說法。絕不聲稱認證、合規或稽核意見。
- 除非使用者確認稽核人員需要，否則不納入證據檔案。
- 絕不在聊天中索取或處理密碼片語或密碼。
- 機器翻譯的證據包會註明以英文版為準；您在做摘要時請保留這段說明。
- 矩陣中各狀態的意義，請使用 `compliance-framework-mapping` 技能。

更多詳情：[docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md)（第 5 節）和 [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md)（第 6.4 節）。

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
| `wiz.pack_title` | Findings pack for an auditor | 供稽核人員的發現包 |
| `help.auditorpack.title` | Auditor evidence pack | 稽核證據包 |
| `wiz.pack_lang` | Language of the pack | 證據包的語言 |
| `wiz.pack_evidence` | Include the evidence files | 包含證據檔案 |
| `wiz.pack_sign` | Sign the pack with my operator key | 以我的操作人員金鑰簽署證據包 |
| `wiz.pack_build` | Build auditor evidence pack | 產生稽核證據包 |
| `wiz.pack_download` | Download the pack | 下載證據包 |
<!-- labels:end -->
