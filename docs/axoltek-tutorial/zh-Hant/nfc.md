<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# NFC 卡片與標籤（13.56 MHz）

[返回指南目錄](index.md)

語言：[English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

選單 3 讀取貼在裝置背面的門禁卡、交通卡和標籤，並告訴你它們有多容易被複製。

<!-- feature: nfc-capture -->
## 擷取 NFC 卡

**選單位置：** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### 功能說明

最多用 15 秒尋找 13.56 MHz 卡片，讀取其 ID 與類型（MIFARE Classic、DESFire EV1/EV2/EV3、NTAG 等），並連同安全判定一起儲存（8 個位置）。一讀到卡片就停止；轉動滾輪可 +15 秒。讀卡機只支援 13.56 MHz 的卡片和標籤（MIFARE、DESFire、NTAG、ISO 14443），不支援 125 kHz 的感應卡或鑰匙圈卡。

<!-- section: when -->
### 適用時機

檢查你自己的門禁卡或交通卡有多安全時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 只讀取。只讀你自己的卡。絕對不要複製工作證。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 3. NFC，選取 1. Capture NFC Badge，按下滾輪。
2. 把卡片平放在裝置背面。如果沒有找到，把卡片沿著背面和邊緣慢慢移動。
3. 閱讀出現的卡片，按滾輪或 OK。

![擷取 NFC 卡：已選取的選單項目](../images/nfc-capture-menu.png)

![擷取 NFC 卡：運作中的執行畫面](../images/nfc-capture-run.png)

<!-- section: result -->
### 結果代表什麼

會顯示 UID 與類型。在 GUI 的分析清單中：CLONEABLE 或 DEFAULT-KEYS 為 High（卡片可被複製），沒有預設金鑰的 MIFARE Classic 為 Medium，DESFire EV2/EV3 為 HARDENED（Low）。「PN532 not detected」是讀卡機故障，不是空的結果。等滿 15 秒後出現「NOTHING FOUND」並不是故障：範圍內沒有 13.56 MHz 卡片。卡片會說明原因：「Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges.」許多大樓門禁扣和較舊的感應卡是 125 kHz，這個硬體完全無法讀取；請用手機的 NFC 讀取功能確認卡片類型。截圖中的卡號（UID）已遮蔽。

<!-- section: next -->
### 下一步

接著執行 2. MIFARE Key Audit。若為 High，請規劃改用 DESFire EV2/EV3 卡。

<!-- feature: nfc-keyaudit -->
## MIFARE 金鑰稽核

**選單位置：** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### 功能說明

在最近擷取的卡片上嘗試眾所周知的出廠金鑰。

<!-- section: when -->
### 適用時機

擷取 MIFARE Classic 卡之後。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 只讀取你自己的卡。金鑰本身從不傳到電腦，也不會寫進報告。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先擷取卡片（1. Capture NFC Badge）。
2. 開啟 3. NFC，選取 2. MIFARE Key Audit，按下滾輪。
3. 把卡片保持在裝置背面，直到結果卡片出現。如需更多時間，轉動滾輪 +15 秒。

![MIFARE 金鑰稽核：已選取的選單項目](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### 結果代表什麼

紅色的「MIFARE KEY VULNERABLE!」代表卡片仍使用出廠金鑰，可以被讀取和複製。「Default Keys Rejected」是好結果。STOPPED 或讀卡機故障不會產生判定。

拒絕時的卡片現在顯示 "KeyA sector-0 only: 4/4 rejected"。只用 4 個出廠金鑰測試了磁區 0 的金鑰 A，因此不能證明所有磁區都安全。

<!-- section: next -->
### 下一步

請卡片供應商更換金鑰，或改用 DESFire EV2/EV3。

<!-- feature: nfc-saved -->
## 已儲存標籤：模擬或複製

**選單位置：** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### 功能說明

列出已擷取的卡片。選擇一張後，裝置會假扮成那張卡 4 秒；清單後面的一行會把第一張已儲存的卡寫入空白卡。

<!-- section: when -->
### 適用時機

在你自己的讀卡機上測試它是否接受複製的卡號時。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 它會作用於其他設備（卡片模擬與寫入）。只用於你自己的讀卡機和卡片。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 3. NFC，選取 3. Saved Tags / Play，按下滾輪。
2. 轉到一個已儲存的標籤並按下滾輪，然後在 4 秒內把裝置背面靠近你的讀卡機。
3. 要複製時，選擇標籤後面的一行，並把空白卡或「魔術卡」貼在背面。
4. 選擇最後一行離開。注意：[Clear Saved NFC Tags] 會一次刪除所有已儲存的標籤，而且不會確認。

![已儲存標籤：模擬或複製：已選取的選單項目](../images/nfc-saved-menu.png)

<!-- section: result -->
### 結果代表什麼

「NFC READER POLLED!」代表讀卡機與裝置進行了通訊。如果你的門或讀卡機接受了它，表示該系統只信任卡號。「NFC TAGS CLEARED」代表清除那一行已清空清單。

<!-- section: next -->
### 下一步

記錄一個 High 發現事項，並規劃更安全的卡片（DESFire EV2/EV3）與更好的讀卡機設定。

<!-- feature: nfc-reset -->
## 重設 PN532 匯流排

**選單位置：** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### 功能說明

重新建立與 NFC 讀卡機和電量計的連線。

<!-- section: when -->
### 適用時機

NFC 讀取顯示缺少讀卡機或一再失敗時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只重新建立連線。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 3. NFC，選取 4. Reset PN532 Bus，按下滾輪。
2. 閱讀卡片並按下滾輪。

![重設 PN532 匯流排：已選取的選單項目](../images/nfc-reset-menu.png)

<!-- section: result -->
### 結果代表什麼

「PN532 (0x24): ONLINE」代表讀卡機已恢復。STANDBY 代表它仍然沒有回應。

<!-- section: next -->
### 下一步

如果仍是 STANDBY，請重新插好模組並執行 Settings > 16. Hardware Self-Test。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
