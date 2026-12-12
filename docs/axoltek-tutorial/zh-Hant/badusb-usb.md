<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB 與 USB 工具

[返回指南目錄](index.md)

語言：[English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

選單 6 包含 USB 安全檢查清單，以及與電腦分享 SD 卡的工具。

<!-- feature: usb-hidcards -->
## USB 安全檢查卡

**選單位置：** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### 功能說明

第 1 到 4 項（Safe HID Verify、Run DuckyScript、Check USB Lockout、Reset HID State）會顯示一張關於 USB 鍵盤攻擊的檢查卡：確認你的電腦在鎖定時會擋下陌生的 USB 鍵盤。在此韌體中它們不會輸入任何內容。

<!-- section: when -->
### 適用時機

檢討 USB 裝置政策時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 它們只顯示一張卡片。由於屬於按鍵測試一類，GUI 會要求輸入確認。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 6. BadUSB HID，選取第 1-4 項之一，按下滾輪。
2. 閱讀卡片並按下滾輪。

![USB 安全檢查卡：已選取的選單項目](../images/usb-hidcards-menu.png)

<!-- section: result -->
### 結果代表什麼

卡片會說明檢查項目（例如「Win+R Lock-Screen Check」）以及需要確認的政策。

卡片標題為 "GUIDANCE ONLY - not tested"：沒有向任何電腦傳送內容，因此它只是檢查清單，從不代表通過。

<!-- section: next -->
### 下一步

檢查你電腦上的 USB 裝置控管政策。

<!-- feature: usb-sddrive -->
## USB SD 磁碟（USB 測試工作階段）

**選單位置：** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### 功能說明

啟動一次 USB 測試工作階段：電腦會把裝置的 SD 卡當成 USB 隨身碟（唯讀或可讀寫）。需要插入 MicroSD 卡；沒有卡時工作階段無法啟動（請查看 Settings > 16. Hardware Self-Test 中的 MicroSD 一行）。工作階段期間 GUI 的 USB 連線會中斷，結束後裝置會重新啟動。

<!-- section: when -->
### 適用時機

不用 GUI、直接從 SD 卡複製擷取資料或紀錄檔時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 它會改變 USB 連線，因此需要實際按住滾輪 2 秒確認，而且絕不會從電腦啟動。可讀寫模式下，電腦可以修改或刪除檔案。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 6. BadUSB HID，選取 5. USB SD Drive，按下滾輪。
2. 轉到 SD drive read-only（建議）並按下滾輪。
3. 按住滾輪 2 秒確認（按 OK 取消）。
4. 複製檔案後，在裝置上結束工作階段。工作階段 15 分鐘後會自動結束，裝置隨即重新啟動。

![USB SD 磁碟（USB 測試工作階段）：已選取的選單項目](../images/usb-sddrive-menu.png)

<!-- section: result -->
### 結果代表什麼

電腦會出現一個新的磁碟機。重新啟動後，裝置回到一般的 USB 連接埠。

<!-- section: next -->
### 下一步

重新啟動後再次連接 GUI。

<!-- feature: usb-info -->
## USB 模式與版本

**選單位置：** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### 功能說明

說明目前執行的是哪個韌體版本（標準版或 USB 工具版），以及如何切換。

<!-- section: when -->
### 適用時機

裝置沒有如預期出現在電腦上時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。只顯示資訊。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 6. BadUSB HID，選取 6. USB Mode / Build，按下滾輪。
2. 轉動滾輪捲動；按 OK 離開。

![USB 模式與版本：已選取的選單項目](../images/usb-info-menu.png)

![USB 模式與版本：運作中的執行畫面](../images/usb-info-run.png)

<!-- section: result -->
### 結果代表什麼

顯示「USB MODE: DEFAULT BUILD」或「TOOLS BUILD」，以及復原步驟。

<!-- section: next -->
### 下一步

從 v2.9.5 起，如果裝置用電池運作時你拔下再插上線材後電腦看不到它，預設版本可能會在幾秒內自動重新連上電腦（這一點尚未在硬體上確認）。如果電腦仍然看不到裝置，請拔下再重新插上，或在插線時按住滾輪進入復原模式。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
