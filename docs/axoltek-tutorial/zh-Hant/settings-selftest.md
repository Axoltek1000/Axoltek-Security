<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 設定與硬體自我檢測

[返回指南目錄](index.md)

語言：[English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

選單 9 包含裝置設定。在主選單選取 Settings 時按 OK，即可直接開啟這份清單。

<!-- feature: settings-wifi -->
## 連上 Wi-Fi

**選單位置：** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### 功能說明

搜尋網路，讓你選擇一個並用滾輪輸入密碼，然後儲存。

<!-- section: when -->
### 適用時機

使用網路工具、NTP 校時、網路電台或 Ollama 之前。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。密碼儲存在裝置上，絕不會出現在截圖中。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 1. Connect Local WiFi，按下滾輪。
2. 轉到你的網路並按下滾輪。
3. 輸入密碼：轉到每個字元並按下滾輪。按 OK（或選擇 [SAVE]）儲存。

![連上 Wi-Fi: 已選取的選單項目](../images/settings-wifi-menu.png)

<!-- section: result -->
### 結果代表什麼

裝置連上網路，狀態列顯示已連線。你也可以從 GUI 傳送 Wi-Fi 資訊。

<!-- section: next -->
### 下一步

設定時區（7. Time Zone），讓時鐘自動同步。

<!-- feature: settings-ai -->
## AI 連線（Ollama 主機、API 金鑰、服務供應商）

**選單位置：** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### 功能說明

2. Set Ollama IP/Host 和 3. Set LLM API Key 用滾輪輸入。10. Add LLM / Voice 說明雲端服務供應商要從 GUI 新增。

<!-- section: when -->
### 適用時機

使用 AI 提示或語音服務供應商時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。金鑰保存在裝置上，不會出現在截圖中。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 2. Set Ollama IP/Host，按下滾輪。
2. 輸入位址和連接埠（例如 192.168.x.x:11434，換成你的伺服器位址），按 OK 儲存。
3. 金鑰可用 3. Set LLM API Key 以同樣方式輸入，或貼到 GUI 中。

![AI 連線（Ollama 主機、API 金鑰、服務供應商）：已選取的選單項目](../images/settings-ai-menu.png)

<!-- section: result -->
### 結果代表什麼

儲存的值會給 7. Voice & Mic > 1. Ask Ollama Voice 使用。

<!-- section: next -->
### 下一步

用 1. Ask Ollama Voice 測試看看。

<!-- feature: settings-pairing -->
## GUI 配對代碼

**選單位置：** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### 功能說明

顯示 GUI 透過 Wi-Fi 配對所需的 6 位數代碼，也可以產生新代碼。

<!-- section: when -->
### 適用時機

透過 Wi-Fi 熱點配對時，或要切斷知道舊代碼的電腦時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。產生新代碼也會結束所有現有的 Wi-Fi 工作階段。這個畫面永遠不會被擷取成圖片。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 4. GUI Pairing Code，按下滾輪。
2. 在 GUI 中輸入代碼。
3. 如需新代碼，轉到 New PIN 並按下滾輪。按 BACK 離開。

![GUI 配對代碼：已選取的選單項目](../images/settings-pairing-menu.png)

<!-- section: result -->
### 結果代表什麼

GUI 會顯示裝置已配對。

<!-- section: next -->
### 下一步

另見「入門」中的「與 GUI 配對」。

<!-- feature: settings-bt -->
## 配對藍牙音訊或麥克風

**選單位置：** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### 功能說明

與 Voice & Mic > 4 相同的藍牙音訊畫面：此晶片不支援傳統藍牙音訊。它的搜尋會讓裝置重新啟動進入藍牙模式（約 10 秒）。

<!-- section: when -->
### 適用時機

只在需要確認這項限制時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 5. Pair BT Audio/Mic，按下滾輪。
2. 閱讀訊息，選擇最後一行離開。

![配對藍牙音訊或麥克風：已選取的選單項目](../images/settings-bt-menu.png)

<!-- section: result -->
### 結果代表什麼

「BT AUDIO UNAVAILABLE」。

<!-- section: next -->
### 下一步

使用內建喇叭和麥克風。要離開藍牙模式：在 BLE 選單按 BACK、閒置 5 分鐘，或選擇任一 Wi-Fi 或語音項目。

<!-- feature: settings-clock -->
## 時鐘、計時器與時區

**選單位置：** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### 功能說明

6. Set Clock & Timer 設定星期、時間和倒數計時器（關閉、5、15、30 或 60 分鐘）。7. Time Zone 選擇你的時區，並透過 Wi-Fi 同步時間。

<!-- section: when -->
### 適用時機

第一次使用後，或時鐘不準時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 7. Time Zone 並按下滾輪；轉到你的時區再按下滾輪。
2. 要手動設定時間，請開啟 6. Set Clock & Timer：轉到某個欄位，按下進入編輯，轉動修改，再按一次。
3. 選擇 Save & Exit（或按 OK）儲存。

![時鐘、計時器與時區：已選取的選單項目](../images/settings-clock-menu.png)

<!-- section: result -->
### 結果代表什麼

有 Wi-Fi 時顯示「TIME ZONE SET」和「Synced」；否則只儲存時區，稍後再同步。

沒有網路時間？在裝置以 USB 線連接時，開啟 GUI 中的「Home Assist 基礎（儲存、時鐘、發射地區）」面板，按下「用這台電腦同步裝置時鐘」：裝置會採用電腦的時鐘（「已用這台電腦設定裝置時鐘。」）。

<!-- section: next -->
### 下一步

不需要其他操作；紀錄和檢查點現在都會帶有正確的時間。

<!-- feature: settings-radio -->
## 網路電台與裝置音量

**選單位置：** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### 功能說明

8. Internet Radio 透過內建喇叭播放電台（需要 Wi-Fi）。9. Device Volume 設定提示音、語音和電台的音量。

<!-- section: when -->
### 適用時機

想播放背景音，或調大調小提示音時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 9. Device Volume，按下滾輪，轉動設定音量，再按下滾輪儲存。
2. 播放電台請開啟 8. Internet Radio，轉到某個電台並按下滾輪；選擇 Stop 停止。按 OK 可調高音量。

![網路電台與裝置音量：已選取的選單項目](../images/settings-radio-menu.png)

<!-- section: result -->
### 結果代表什麼

顯示「VOLUME SAVED」和音量（0-21）。「RADIO START FAILED」代表沒有 Wi-Fi 或連不上電台。

<!-- section: next -->
### 下一步

不需要其他操作。

<!-- feature: settings-display -->
## 螢幕旋轉與亮度

**選單位置：** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### 功能說明

11. Rotate Screen 180 把螢幕上下翻轉。12. Brightness/Stealth 依序切換 100%、65%、35% 和 Stealth（關閉 LED 燈環）。

<!-- section: when -->
### 適用時機

用左手操作時，或需要低調時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 11. Rotate Screen 180 或 12. Brightness/Stealth，按下滾輪。
2. 再按一次可繼續切換。

![螢幕旋轉與亮度：已選取的選單項目](../images/settings-display-menu.png)

<!-- section: result -->
### 結果代表什麼

卡片會確認新的模式；設定會被儲存，重新啟動後依然有效。

<!-- section: next -->
### 下一步

不需要其他操作。

<!-- feature: settings-clear -->
## 清除擷取資料

**選單位置：** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### 功能說明

清除所有已儲存的遙控器、NFC 標籤和巡查紀錄，包括存放在裝置家用儲存空間中的副本。Wi-Fi 和 AI 設定會保留。

<!-- section: when -->
### 適用時機

測試結束後，確保裝置上不留下擷取的訊號。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它會先詢問，預設選取 NO。（在已儲存清單中，[Clear All Remotes] 也會先詢問「Delete all N remotes?」；[Clear Saved NFC Tags] 這一行不會詢問，會立即清除。）使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 13. Clear Captures，按下滾輪。
2. 轉到 YES 並按下滾輪即可清除，或在 NO 上按下滾輪取消。

![清除擷取資料：已選取的選單項目](../images/settings-clear-menu.png)

<!-- section: result -->
### 結果代表什麼

「CAPTURE VAULT CLEARED!」：已儲存的清單已清空。「VAULT NOT FULLY CLEARED」表示無法刪除家用儲存空間中的副本；恢復原廠設定（Factory Reset）會將其清除。

<!-- section: next -->
### 下一步

清除之前，先把需要的發現事項寫進報告。

<!-- feature: settings-protected -->
## 恢復原廠設定與關機

**選單位置：** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### 功能說明

14. Factory Reset 會清除所有設定、金鑰、配對代碼和擷取資料，並重新啟動裝置。15. Power Off Device 會關機。

<!-- section: when -->
### 適用時機

把裝置交給別人之前（恢復原廠），或想省電時（關機）。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 兩者都受保護：只能在裝置本身上選擇，絕不能透過電腦或語音執行。恢復原廠會先詢問，預設選取 NO。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 14. Factory Reset 或 15. Power Off Device。
2. 按下滾輪。若是恢復原廠，轉到 YES 並按下滾輪確認。

![恢復原廠設定與關機：已選取的選單項目](../images/settings-protected-menu.png)

<!-- section: result -->
### 結果代表什麼

恢復原廠後，裝置會以預設設定和新的配對代碼重新啟動。

<!-- section: next -->
### 下一步

重新與 GUI 配對，並設定 Wi-Fi 和時區。

<!-- feature: settings-selftest -->
## 硬體自我檢測

**選單位置：** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### 功能說明

檢查 9 個元件：Sub-GHz 無線電 CC1101（晶片 ID 和即時雜訊測試）、PN532 NFC 讀卡機、紅外線接收器、2.4 GHz nRF24 模組、MicroSD 卡、麥克風、喇叭迴路測試、內部 RAM 和 BLE 無線電。每個元件都會顯示 PASS 或 FAIL 以及修正方式。紅外線一項也會檢查用於紅外線擷取和重放的計時硬體能否啟動。

<!-- section: when -->
### 適用時機

現場檢查之前、裝置摔落之後，或掃描回報故障、總是什麼都找不到時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只讀取硬體，從不發射。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 9. Settings，選取 16. Hardware Self-Test，按下滾輪。
2. 等待最多約 20 秒，讓每個元件完成檢查；也可能提早結束。GUI 始終保持回應，也能在藍牙模式下執行自我檢測。
3. 閱讀摘要卡片。在 GUI 中，「硬體自我檢測」面板會顯示每一行。

![硬體自我檢測：已選取的選單項目](../images/settings-selftest-menu.png)

![硬體自我檢測：運作中的執行畫面](../images/settings-selftest-run.png)

![硬體自我檢測：摘要卡片](../images/settings-selftest-done.png)

<!-- section: result -->
### 結果代表什麼

「SELF-TEST: N/M OK」，其中 M 是實際檢查的元件數（跳過的 BLE 一行不計入）。每個失敗的元件都會附上修正方式，例如「Reseat the CC1101 module」，nRF24 則為「Module not fitted on this board revision」。

自我測試現在會播放一聲短促的 1 kHz 提示音並用麥克風監聽，並向 NFC 讀卡機查詢韌體版本。靜音的喇叭會顯示為 "not tested"，而不是通過。

BLE 一行：在一般模式下不會探測 BLE 無線電。這一行會回報開機以來最近一次進入藍牙模式時的結果，或顯示「Not checked: BLE runs in BT mode only」（代表略過，不是失敗）。修正方式：執行一次 BLE 掃描（裝置會重新啟動進入藍牙模式），然後在該模式下執行自我檢測。

MicroSD 一行：未插卡時顯示 FAIL 及修正方式。如果你沒有卡，這是正常的；它只影響 USB SD 磁碟和記錄功能。

<!-- section: next -->
### 下一步

修好失敗的元件之前，不要相信依賴它們的掃描結果。缺少 nRF24 只會影響 MouseJack 檢查。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
