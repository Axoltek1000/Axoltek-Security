<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek 裝置指南

語言：[English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

本指南以淺白的文字說明 Axoltek 手持裝置（執行 Axoltek OS 的 LilyGO T-Embed CC1101 Plus）的每一項功能。每項功能都包含相同的六個部分：功能說明、適用時機、是否安全合法、確切的按鍵操作、結果代表什麼，以及下一步。

## 開始之前

- 只測試屬於你自己、或你已取得書面許可的設備、網路和卡片。
- 標示「會發射訊號」的功能會發出無線電、紅外線或 Wi-Fi 訊號，這些都受法規管理。發射地區預設鎖定為紐西蘭：在那裡 315 MHz 和 868 MHz 會被拒絕。變更地區需要 USB 線、在 GUI 中輸入地區名稱，並在裝置上按下滾輪。
- 每次發射都會依家電類型檢查：暖氣機在它自己的遙控器頁面以外只能被關閉（OFF）；大門、車庫門、警報器、門鎖和車輛會被拒絕。裝置不提供你不在裝置旁時的發射（無人值守或排程發射）。
- 已儲存的遙控器、NFC 標籤和家用遙控器都存放在裝置的家用儲存空間。如果裝置沒有網路時間，請從 GUI 設定時鐘（使用電腦的時鐘）。
- 請先閱讀[入門](getting-started.md)：說明滾輪、BACK 鍵，以及所有掃描都會用到的執行畫面。
- 藍牙項目會讓裝置重新啟動進入藍牙模式（約 10 秒；頂端列顯示 BT MODE，喚醒詞關閉）。在 BLE 選單按 BACK、閒置 5 分鐘，或選擇 Wi-Fi 或語音項目即可離開。見[藍牙模式](getting-started.md)。
- 如果掃描什麼都沒找到或顯示「無線電故障」，請執行 Settings > 16. Hardware Self-Test。

## 頁面

1. [入門](getting-started.md)：按鍵、滾輪、BACK、執行畫面、藍牙模式，以及與 GUI 配對。
2. [Wi-Fi 與網路工具](wifi-network.md)：Wi-Fi 掃描、流量監聽、強制登入頁測試與網路工具。
3. [Sub-GHz 無線電（遙控器）](sub-ghz.md)：遙控器：擷取、分辨固定碼與滾動碼、重送、頻譜。
4. [NFC 卡片與標籤（13.56 MHz）](nfc.md)：門禁卡與標籤：讀取、檢查金鑰、模擬。
5. [藍牙（BLE）與 2.4 GHz](ble-24ghz.md)：藍牙裝置、追蹤器與 2.4 GHz 鍵盤接收器。
6. [紅外線](infrared.md)：電視、投影機與家用遙控器：擷取、重送、Find my code、學習你自己的遙控器、匯入檔案、通用關機。
7. [BadUSB 與 USB 工具](badusb-usb.md)：USB 檢查卡、USB 測試工作階段與 USB 版本資訊。
8. [語音與音訊](voice-audio.md)：語音指令、喚醒詞、噪音計與 AI 提示。
9. [引導式現場巡查](field-walk.md)：依序經過五個檢查點的現場巡查。
10. [設定與硬體自我檢測](settings-selftest.md)：Wi-Fi、AI、配對、時鐘、聲音、顯示、重設與硬體自我檢測。
11. [應變室（給做決定的人）](war-room.md)：寫給兩位核准人，不需要懂電腦：手機通知、如何閱讀卡片、同意、拒絕還是等待，以及撤銷。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。

Axoltek 手持裝置及其韌體為專有產品，不包含在本儲存庫中。韌體未公開，也不受 Apache License 2.0 約束。
