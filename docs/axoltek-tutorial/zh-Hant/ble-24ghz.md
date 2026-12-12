<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 藍牙（BLE）與 2.4 GHz

[返回指南目錄](index.md)

語言：[English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

選單 4 列出附近的低功耗藍牙裝置、尋找追蹤器，並檢查無線鍵盤接收器。藍牙項目會先讓裝置重新啟動進入藍牙模式（見[藍牙模式](getting-started.md)）。

<!-- feature: ble-scan -->
## BLE 裝置掃描

**選單位置：** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### 功能說明

在 15 秒內掃描低功耗藍牙裝置，回報數量、追蹤器、疑似側錄器（skimmer）和訊號最強的裝置。

<!-- section: when -->
### 適用時機

想知道周圍有哪些藍牙裝置時，例如在會議室裡。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 它只監聽，但裝置名稱和位址可能屬於個人資料。只保留需要的內容。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 4. BLE & 2.4G，選取 1. BLE Device Scan，按下滾輪。
2. 螢幕顯示「Restarting into Bluetooth mode (~10 s)」，裝置隨即重新啟動。之後頂端列顯示 BT MODE，掃描會自動執行 15 秒（轉動可 +15 秒，BACK 停止）。結果在重新啟動後仍會保留，並傳到 GUI。
3. 閱讀卡片。

![BLE 裝置掃描：已選取的選單項目](../images/ble-scan-menu.png)

![BLE 裝置掃描：運作中的執行畫面](../images/ble-scan-run.png)

<!-- section: result -->
### 結果代表什麼

「BLE devices: N」。以橘色顯示的追蹤器值得留意。截圖中的藍牙裝置名稱已遮蔽。「No BLE advertisers」代表無線電正常但附近沒有裝置。「The BLE radio did not start」是故障。

<!-- section: next -->
### 下一步

使用 2. Tracker/Skimmer 專門尋找追蹤器。要離開藍牙模式：在這個選單按 BACK、讓裝置閒置 5 分鐘，或選擇任一 Wi-Fi 或語音項目；裝置會重新啟動回到一般模式。

<!-- feature: ble-tracker -->
## 追蹤器與側錄器掃描

**選單位置：** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### 功能說明

在藍牙模式下進行 30 秒的藍牙掃描，專門注意已知類型的追蹤器（例如類似 AirTag 的標籤）和疑似側錄器的裝置。

<!-- section: when -->
### 適用時機

懷疑有人在追蹤你，或付款終端機被動了手腳時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只監聽。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 4. BLE & 2.4G，選取 2. Tracker/Skimmer，按下滾輪。
2. 裝置重新啟動進入藍牙模式後，在 30 秒內慢慢走動；轉動可 +30 秒。
3. 閱讀卡片。

![追蹤器與側錄器掃描：已選取的選單項目](../images/ble-tracker-menu.png)

<!-- section: result -->
### 結果代表什麼

「Trackers:」顯示找到的追蹤器類型。一個走到哪裡都跟著你的強訊號，就是警訊。

<!-- section: next -->
### 下一步

檢查你的包包和車子；如果是側錄器，請告知終端機的所有者。要離開藍牙模式：在這個選單按 BACK、讓裝置閒置 5 分鐘，或選擇任一 Wi-Fi 或語音項目；裝置會重新啟動回到一般模式。

<!-- feature: ble-mousejack -->
## nRF24 MouseJack 檢查

**選單位置：** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### 功能說明

掃描許多無線鍵盤和滑鼠使用的 2.4 GHz 頻道，找出可能接受注入按鍵的接收器。

<!-- section: when -->
### 適用時機

檢查你自己的無線鍵盤和滑鼠時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 它只接收。只測試你自己的鍵盤和滑鼠。此功能需要選配的 nRF24 模組。它不需要藍牙模式。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 4. BLE & 2.4G，選取 3. nRF24 MouseJack，按下滾輪。
2. 掃描期間在附近使用鍵盤或滑鼠。
3. 閱讀卡片。

![nRF24 MouseJack 檢查：已選取的選單項目](../images/ble-mousejack-menu.png)

<!-- section: result -->
### 結果代表什麼

「RISK: HID Dongle Candidate!」代表發現可能有漏洞的接收器。帶有「may not be fitted」的 ERROR 代表這塊板子沒有 nRF24 模組，因此沒有判定。

<!-- section: next -->
### 下一步

更新接收器韌體（例如 Logitech Unifying），或換成藍牙機型。

<!-- feature: ble-badble -->
## BadBLE HID 檢查

**選單位置：** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### 功能說明

掃描附近電腦可能與之配對的藍牙鍵盤和其他輸入裝置，持續 20 秒（轉動可 +10 秒）。

<!-- section: when -->
### 適用時機

檢查你的電腦是否會與陌生藍牙鍵盤配對時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 在此韌體中它只做掃描。由於它屬於按鍵測試一類，GUI 仍會要求輸入確認。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 4. BLE & 2.4G，選取 4. BadBLE HID Test，按下滾輪。裝置會重新啟動進入藍牙模式，並回到這一行，顯示「BT MODE READY / Not started automatically. / Press the wheel on it」：它絕不會自動開始，需要再按一次滾輪才會執行。
2. 閱讀卡片。

![BadBLE HID 檢查：已選取的選單項目](../images/ble-badble-menu.png)

<!-- section: result -->
### 結果代表什麼

「WARN: Open BLE HID in range」代表附近有藍牙輸入裝置正在廣播。「PASS: No Rogue BLE HID Found」是好結果。

<!-- section: next -->
### 下一步

確保你的電腦只在使用者核准後才與藍牙裝置配對。要離開藍牙模式：在這個選單按 BACK、讓裝置閒置 5 分鐘，或選擇任一 Wi-Fi 或語音項目；裝置會重新啟動回到一般模式。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
