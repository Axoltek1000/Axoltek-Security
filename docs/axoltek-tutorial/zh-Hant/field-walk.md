<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 引導式現場巡查

[返回指南目錄](index.md)

語言：[English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

選單 8 在你巡視場地時，於五個檢查點記錄無線訊號讀數。

<!-- feature: walk-checkpoints -->
## 記錄檢查點並前往下一個

**選單位置：** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### 功能說明

一個五步驟的巡查（街道邊界、櫃台、工作座位、大門/車庫、機房）。記錄檢查點時，會儲存該處的 Wi-Fi 與 Sub-GHz 訊號強度。

<!-- section: when -->
### 適用時機

巡視場地時，查看訊號會外洩到多遠。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只記錄訊號強度。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 走到顯示為目前的檢查點（從 1. Street Boundary 開始）。
2. 開啟 8. Field Walk，選取 1. Mark Checkpoint，按下滾輪。
3. 量測需要 5 秒（轉動可 +5 秒）。閱讀卡片，上面會顯示下一個檢查點。用 2. Next Checkpoint 可跳過一個。在藍牙模式下，Mark Checkpoint 需要 Wi-Fi，所以裝置會先重新啟動回到一般模式。

![記錄檢查點並前往下一個：已選取的選單項目](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### 結果代表什麼

顯示「CHECKPOINT LOGGED!」以及 Wi-Fi 峰值與 Sub-GHz 強度。街道邊界的 Wi-Fi 很強，代表在外面也收得到你的網路。

Wi-Fi 數值是在該位置即時測量 5 秒得到的某個存取點的最強讀數：即 Wi-Fi 掃描中選取的網路，否則為清單第一個。"Target AP not heard here" 表示在此檢查點沒有收到它。

<!-- section: next -->
### 下一步

記錄全部五個檢查點，然後查看 4. Walk Summary。

<!-- feature: walk-summary -->
## 巡查摘要與重設

**選單位置：** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### 功能說明

顯示已完成的檢查點數量和主要讀數。3. Reset Walk Log 會清除全部五個檢查點，方便重新開始。

<!-- section: when -->
### 適用時機

巡查結束時，或開始新巡查之前。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 8. Field Walk，選取 4. Walk Summary，按下滾輪。
2. 如需重新開始，改選 3. Reset Walk Log。

![巡查摘要與重設：已選取的選單項目](../images/walk-summary-menu.png)

<!-- section: result -->
### 結果代表什麼

顯示「Completed: N of 5 Checkpoints」以及街道 Wi-Fi 與大門 Sub-GHz 讀數。GUI 會讀取同一份紀錄用於第 13 領域報告。

<!-- section: next -->
### 下一步

從 GUI 寫入無線發現事項。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
