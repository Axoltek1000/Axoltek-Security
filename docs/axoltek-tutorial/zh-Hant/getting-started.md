<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 入門

[返回指南目錄](index.md)

語言：[English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

操作方式學一次就夠了：裝置上的每項功能都用同樣的方式操作。

<!-- feature: start-controls -->
## 按鍵、滾輪與 BACK

<!-- section: what -->
### 功能說明

裝置有一個可以轉動和按下的滾輪，以及一個獨立的側邊按鍵，畫面上稱為 OK 或 BACK。轉動滾輪會移動選取項目，按下滾輪會開啟或啟動選取的項目，BACK 則用來返回或停止。

自韌體 v2.9.9 起，側邊按鍵在每個畫面上都是返回（BACK）鍵。BACK 一律後退一步，絕不會傳送、儲存、刪除或回答 YES；刪除確認一律先選取 NO。本指南中說「按 OK 返回」或「按 OK 停止」時，指的就是這個側邊按鍵。

<!-- section: when -->
### 適用時機

每次不連接電腦使用裝置時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。在選單中移動不會自行啟動任何功能。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 在主選單轉動滾輪，選取九個模組之一（1. Wi-Fi 到 9. Settings）。
2. 按下滾輪開啟該模組的清單，第一個項目會被選取。
3. 轉動滾輪到想要的項目，再按下滾輪啟動它。
4. 按 BACK 關閉清單，或選擇最後一項 [Back to Main]。
5. 捷徑：在主選單按 OK 會啟動該模組的主要項目（Sub-GHz：3. Capture Remote；Settings：開啟清單）。
6. 在任何功能畫面中，長按滾輪約一秒即可離開。

![按鍵、滾輪與 BACK：主選單](../images/start-controls-home.png)

<!-- section: result -->
### 結果代表什麼

反白的那一行就是你目前的位置。功能結束後，會回到啟動它的清單。

<!-- section: next -->
### 下一步

閱讀下一節關於執行畫面的說明，再試試 Settings > 16. Hardware Self-Test。

<!-- feature: start-runscreen -->
## 執行畫面（倒數、停止、延長時間）

<!-- section: what -->
### 功能說明

每次掃描、擷取或監聽都會開啟同一個執行畫面：功能名稱、類似「Listening 00:12/00:30」的倒數、進度列、即時資訊行，以及底部提示。底部提示為「BACK/Click=Stop Turn=+15s」（可增加的時間，依項目而異），無法延長時則為「BACK or Click = Stop」。

每個計時項目都會顯示預計時間。掃查類項目（Wi-Fi 掃描、LAN 基準、Show LAN Devices、Net diagnostics、自我檢測）可能在時間到之前就結束，這算是完成，而不是停止。擷取類項目（紅外線擷取、Sub-GHz 擷取、NFC 讀取）一擷取到東西就會停止。執行期間 GUI 保持連線，其 Stop 按鈕也能使用。

<!-- section: when -->
### 適用時機

每當功能需要的時間不只一瞬間時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。執行畫面本身從不發射訊號，也不會替你確認任何動作。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 啟動任一掃描，例如 Sub-GHz > 3. Capture Remote。
2. 觀察倒數。把滾輪轉一格，可增加底部提示中顯示的時間（例如「Turn=+15s」）。如果底部提示中沒有「Turn=」，就無法延長時間。
3. 隨時按 BACK 或滾輪即可停止，裝置會在瞬間停下。
4. 閱讀結束卡，按滾輪或 OK 繼續。

![執行畫面（倒數、停止、延長時間）：運作中的執行畫面](../images/start-runscreen-run.png)

<!-- section: result -->
### 結果代表什麼

結束卡一定是以下四種之一。DONE：找到了東西，或掃查提早結束並已完成。NOTHING FOUND：無線電（幾乎）全程都在監聽，但沒有任何發現。ERROR：某個元件缺少或無法運作，並附上原因。STOPPED：你提早停止，所以結果不完整。

<!-- section: next -->
### 下一步

如果出現 ERROR，請執行 Settings > 16. Hardware Self-Test。如果出現 NOTHING FOUND，請靠近一點再試，或監聽更久。

<!-- feature: start-btmode -->
## 藍牙模式

<!-- section: what -->
### 功能說明

使用藍牙時裝置必須重新啟動，因為語音和 Wi-Fi 無法與藍牙同時放進記憶體。裝置會重新啟動進入藍牙模式（約 10 秒），執行所選的藍牙項目，並一直停留在這個模式，直到你離開。

<!-- section: when -->
### 適用時機

當你選擇 4. BLE & 2.4G > 1. BLE Device Scan、2. Tracker/Skimmer 或 4. BadBLE HID Test，7. Voice & Mic > 4. Pair BT Headset，或 9. Settings > 5. Pair BT Audio/Mic 時，或 GUI 執行自我檢測的 BLE 部分時，都會自動切換。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。切換模式只是一次重新啟動；不會送出任何訊號，也不會啟動你沒有選擇的功能。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 選擇藍牙項目，例如 4. BLE & 2.4G > 1. BLE Device Scan。
2. 螢幕顯示「Restarting into Bluetooth mode (~10 s)」，裝置隨即重新啟動。
3. 頂端列現在顯示 BT MODE，掃描自動開始。BadBLE 是例外：它停在自己那一行，顯示「BT MODE READY / Not started automatically. / Press the wheel on it」，需要你自己按下滾輪。
4. 要離開，在 BLE 選單按 BACK（或在那裡選擇 [Back to Main]）、讓裝置閒置 5 分鐘，或選擇一個 Wi-Fi 或語音項目。裝置會重新啟動回到一般模式（約 10 秒）。

![藍牙模式：重新啟動卡片](../images/start-btmode-restart.png)

![藍牙模式：頂端顯示 BT MODE 的 BLE 選單](../images/start-btmode-header.png)

<!-- section: result -->
### 結果代表什麼

結果在重新啟動後仍會保留，並傳到 GUI 和報告中。在藍牙模式下，喚醒詞和語音指令會關閉，Wi-Fi 也可能關閉，所以請用 USB 線連接 GUI。「BT MODE FAILED」代表藍牙連續兩次啟動失敗，裝置已回到一般模式。

<!-- section: next -->
### 下一步

要檢查藍牙無線電本身，請在裝置處於藍牙模式時執行 Settings > 16. Hardware Self-Test。

<!-- feature: start-pairing -->
## 與 GUI 配對

**選單位置：** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### 功能說明

把你電腦上的 Axoltek 平台 GUI 與裝置連結起來，讓 Wireless 分頁可以顯示即時執行、啟動掃描並讀取結果。

<!-- section: when -->
### 適用時機

第一次在電腦上使用裝置時，或恢復原廠設定之後。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。透過 USB 線時，GUI 不需代碼即可配對。透過 Wi-Fi 時需要裝置上顯示的 6 位數代碼，輸錯的代碼會被鎖定。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 用 USB 線把裝置接到電腦。
2. 在 GUI 開啟 Wireless 分頁，選擇配對模式 Auto（或 USB Serial），然後按 Verify & Pair。
3. 沒有連接線時：把電腦連到裝置的 Wi-Fi 熱點 Axoltek-Field-Pair，在 GUI 選擇該模式，再於裝置上開啟 9. Settings > 4. GUI Pairing Code，把 6 位數代碼輸入 GUI。
4. 按裝置上的 BACK 關閉代碼畫面。

![與 GUI 配對：已選取的選單項目](../images/start-pairing-menu.png)

<!-- section: result -->
### 結果代表什麼

GUI 會顯示裝置已配對，並開始顯示它的畫面與狀態。從 GUI 進行變更（例如啟用網路陷阱或啟動執行）需要 USB 線。

裝置因進入或離開藍牙模式而重新啟動後，透過 USB 連線的 GUI 會自動重新配對；透過 Wi-Fi 連線時會再次要求輸入配對代碼。

隱私模式可從 GUI 或透過 USB 線開啟，用於截圖；它會遮蔽配對代碼、位址（192.168.x.x）、網路名稱（WiFi-01）、硬體位址、NFC 卡號、藍牙名稱和時鐘。它在藍牙模式重新啟動後仍然有效，但裝置關機後就會關閉。

<!-- section: next -->
### 下一步

開啟 GUI 中的「即時執行、自我檢測與擷取分析」卡片追蹤執行情況，按其中的「裝置指南」按鈕即可開啟本指南。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
