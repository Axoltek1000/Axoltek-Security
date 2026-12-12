<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi 與網路工具

[返回指南目錄](index.md)

語言：[English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

選單 1 檢查你周圍的 Wi-Fi；裝置連上你自己的網路後，還會監看該網路是否有入侵者。

在藍牙模式下，選擇任何 Wi-Fi 項目都會先讓裝置重新啟動回到一般模式（約 10 秒）。之後 LAN 工具、Net diagnostics 和 WireGuard 會最多等待 20 秒，讓裝置連上已儲存的 Wi-Fi。

<!-- feature: wifi-scan -->
## 掃描並檢查存取點

**選單位置：** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### 功能說明

列出你周圍的 Wi-Fi 網路（主動與被動共掃描三輪，最多約 12 秒），並為每個網路評等：開放、舊式 WEP/WPA、僅 WPA2、隱藏，或訊號強烈外洩。

<!-- section: when -->
### 適用時機

檢查你自己 Wi-Fi 的安全性，或看看外人在街上能看到什麼。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只收聽網路的廣播，從不連線。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 1. Wi-Fi，選取 1. Scan & Inspect APs，按下滾輪。
2. 等待掃描完成（最多約 12 秒；各輪掃描結束後就立即完成）。
3. 轉動滾輪逐一查看網路，風險最高的排在前面。
4. 按滾輪或 OK 離開。

![掃描並檢查存取點：已選取的選單項目](../images/wifi-scan-menu.png)

![掃描並檢查存取點：網路清單（名稱已遮蔽）](../images/wifi-scan-run.png)

<!-- section: result -->
### 結果代表什麼

每張卡片顯示嚴重程度（CRIT、HIGH、MED、LOW 或 PASS）、頻道和訊號強度、弱點（WEAK）以及修正方式（FIX），例如「Enable WPA3-SAE/PMF」。截圖中的網路名稱已遮蔽為 WiFi-01。

<!-- section: next -->
### 下一步

先在路由器上修正最弱的網路。語音指令「scan network」也會啟動同樣的掃描。

<!-- feature: wifi-sniff -->
## 探測要求與 EAPOL 監聽

**選單位置：** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### 功能說明

監聽 Wi-Fi 流量 120 秒，統計探測要求（手機在尋找已知網路）、EAPOL 交握（裝置正在連線）和解除驗證封包的數量。

<!-- section: when -->
### 適用時機

想了解周圍裝置有多「活躍」，或是否有人在把裝置踢出 Wi-Fi 時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 它只接收，但也會統計路人手機送出的封包。只收集測試需要的內容。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 1. Wi-Fi，選取 2. Probe/EAPOL Sniff，按下滾輪。
2. 觀察倒數（120 秒）。轉動滾輪可 +60 秒，按 BACK 可提早停止。
3. 第 2 行說明它是在頻道 1-13 之間切換，還是固定在一個頻道（例如裝置已連上 Wi-Fi 時）。
4. 閱讀結束卡，按滾輪或 OK。

![探測要求與 EAPOL 監聽：已選取的選單項目](../images/wifi-sniff-menu.png)

![探測要求與 EAPOL 監聽：運作中的執行畫面](../images/wifi-sniff-run.png)

<!-- section: result -->
### 結果代表什麼

顯示探測、EAPOL、解除驗證和信標的數量。連信標都是 0，代表環境非常安靜或 Wi-Fi 接收故障。紅色的解除驗證封包代表可能有網路正遭受攻擊。

<!-- section: next -->
### 下一步

如果在你自己的網路上看到解除驗證封包，請在路由器啟用 Protected Management Frames（802.11w）。

<!-- feature: wifi-portal -->
## 強制登入頁安全意識測試

**選單位置：** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### 功能說明

開啟一個帶登入頁面的假訪客 Wi-Fi 熱點，測試大家是否會連上陌生網路。它只統計頁面瀏覽與同意次數，從不要求或保存密碼。

<!-- section: when -->
### 適用時機

只能在你自己場所內、經過許可、事先規劃好的員工安全意識演練中使用。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 它會發射一個真人可以連上的 Wi-Fi 網路。只在取得同意後使用，用完立即關閉。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 1. Wi-Fi，選取 3. Captive Portal AP，按下滾輪。會開啟一份設定清單，此時還沒有發射任何訊號。
2. 選用：轉到 2. Tpl 並按下，可更換頁面樣式。
3. 轉到 1. [START Captive Portal]，按下滾輪啟動。注意：選擇 3. Preset、4. CloneAP 或 5. Custom SSID 也會以該名稱啟動熱點。
4. 結束後選擇 1. [STOP Portal AP]，再選擇 6. [Back to Menu]。

![強制登入頁安全意識測試：已選取的選單項目](../images/wifi-portal-menu.png)

<!-- section: result -->
### 結果代表什麼

標題顯示 PORTAL ON，以及 V（瀏覽次數）和 C（按下同意的人數）。數字越高，代表員工越需要訓練。

<!-- section: next -->
### 下一步

停止登入頁，刪除不需要的統計，並向員工說明連上陌生 Wi-Fi 的風險。

<!-- feature: wifi-wids -->
## 解除驗證 WIDS 檢查

**選單位置：** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### 功能說明

與側錄監聽類似的 60 秒監聽，專門注意解除驗證攻擊（一個簡單的無線入侵偵測器）。

<!-- section: when -->
### 適用時機

Wi-Fi 沒有明顯原因卻一直斷線時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只接收；裝置從不送出解除驗證封包。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 1. Wi-Fi，選取 4. Deauth WIDS Check，按下滾輪。
2. 讓它執行 60 秒（轉動可 +30 秒，BACK 停止）。
3. 閱讀結束卡。

![解除驗證 WIDS 檢查：已選取的選單項目](../images/wifi-wids-menu.png)

![解除驗證 WIDS 檢查：運作中的執行畫面](../images/wifi-wids-run.png)

<!-- section: result -->
### 結果代表什麼

「Deauth/WIDS Alerts」大於 0（紅色）代表附近發現了解除驗證封包。

<!-- section: next -->
### 下一步

在存取點附近再測一次；如果仍有警示，請在路由器啟用 802.11w 並通知網路管理者。

<!-- feature: wifi-tripwire -->
## 網路陷阱（LAN Tripwire）

**選單位置：** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### 功能說明

在裝置自己的網路位址上開放誘餌服務連接埠（例如 SSH、SMB、RDP）。正常情況下沒有人會連線過來，所以任何連線本身就是警報。

<!-- section: when -->
### 適用時機

作為家用或辦公室網路中低成本的早期預警感測器。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只在裝置本身監聽，從不主動對外連線。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先連上你的 Wi-Fi：9. Settings > 1. Connect Local WiFi。
2. 開啟 1. Wi-Fi，選取 5. LAN Tripwire，按下滾輪。
3. 按下滾輪可啟用或停用。轉動滾輪可瀏覽觸發紀錄。
4. 按 OK/BACK（或長按滾輪）離開；陷阱會在背景持續運作。在藍牙模式下，裝置會先重新啟動回到一般模式，並等待連上已儲存的 Wi-Fi。

![網路陷阱（LAN Tripwire）：已選取的選單項目](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### 結果代表什麼

每筆紀錄顯示時間、來訪者位址和連接埠，以及它送出的前幾個位元組（「peek」）。只要有紀錄，就代表有東西在探查你的網路。

<!-- section: next -->
### 下一步

找出該位址對應的裝置。GUI 的警示服務可以把這些警報傳到你的手機。

<!-- feature: wifi-baseline -->
## 設定網路基準

**選單位置：** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### 功能說明

溫和地掃過你的網路（每秒約 17 個要求，最多 45 秒），儲存目前存在的裝置清單。掃查可能提早結束，這算是完成。新裝置監看會拿它來比對。

<!-- section: when -->
### 適用時機

在你確定網路上所有裝置都屬於你時，執行一次。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只是詢問「誰在線上」，從不登入或掃描這些裝置。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先連上你的 Wi-Fi（9. Settings > 1）。
2. 開啟 1. Wi-Fi，選取 6. Set LAN Baseline，按下滾輪。
3. 按下滾輪開始掃描並儲存，這會取代舊的基準。
4. 等待進度列完成，再按 OK/BACK 離開（掃描期間按 OK 會取消）。

![設定網路基準：已選取的選單項目](../images/wifi-baseline-menu.png)

<!-- section: result -->
### 結果代表什麼

「Saved baseline: N devs」是記錄下來的裝置數量。

<!-- section: next -->
### 下一步

開啟 7. New-Device Watch。

<!-- feature: wifi-watch -->
## 新裝置監看

**選單位置：** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### 功能說明

每隔幾分鐘（預設 10 分鐘）掃描一次網路，提醒你出現新裝置、路由器位址改變（ARP 偽冒的跡象）、DNS 回應疑似遭挾持，以及強制登入頁的變化。

<!-- section: when -->
### 適用時機

在你清楚哪些裝置應該在線的家庭或小型辦公室。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。與基準相同的溫和掃描，從不掃描連接埠。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先設定基準（6. Set LAN Baseline）。
2. 開啟 1. Wi-Fi，選取 7. New-Device Watch，按下滾輪。
3. 按下滾輪可開啟或關閉監看。轉動可瀏覽警示。
4. 按 OK/BACK 離開；監看會持續進行。

![新裝置監看：已選取的選單項目](../images/wifi-watch-menu.png)

<!-- section: result -->
### 結果代表什麼

「Base」和「Now」顯示預期的裝置數與目前看到的裝置數。紅色的 DNS:HIJACK? 或 Net:PORTAL 需要注意。使用隨機位址的手機每天看起來都可能像新裝置。

<!-- section: next -->
### 下一步

在 8. Show LAN Devices 和路由器上檢查陌生裝置。

<!-- feature: wifi-devices -->
## 顯示網路裝置

**選單位置：** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### 功能說明

列出在你網路中找到的裝置，包括位址和硬體 ID。掃查最多需要 45 秒，也可能提早結束（算是完成）。截圖中的位址和硬體 ID 已遮蔽。

<!-- section: when -->
### 適用時機

想知道你的網路上現在有哪些裝置時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。唯讀清單；按下滾輪會進行與基準相同的溫和掃描。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 1. Wi-Fi，選取 8. Show LAN Devices，按下滾輪。
2. 轉動滾輪捲動。按下滾輪重新掃描。
3. 按 OK/BACK 離開。

![顯示網路裝置：已選取的選單項目](../images/wifi-devices-menu.png)

<!-- section: result -->
### 結果代表什麼

紅色 * 代表該裝置不在基準中。r 代表隨機（私人）位址，手機上很常見。路由器以綠色顯示。

<!-- section: next -->
### 下一步

逐一確認每個標有 * 的裝置。如有陌生裝置，請更改 Wi-Fi 密碼。

<!-- feature: wifi-diag -->
## 網路診斷

**選單位置：** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### 功能說明

一個口袋型網路測試器：Wi-Fi 連線詳細資料、IP/閘道/DNS、ping、DNS 查詢、單一 TCP 連接埠檢查，以及延遲和速度。一次執行最多 50 秒；GUI 保持回應，並且可以停止它。

<!-- section: when -->
### 適用時機

當「網路很慢」或某台裝置連不上伺服器時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。每項測試只在你要求時針對一個目標。它不是連接埠掃描器。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先連上 Wi-Fi（9. Settings > 1）。
2. 開啟 1. Wi-Fi，選取 9. Net Diagnostics，按下滾輪。
3. 轉到某項測試，按下滾輪執行。用 Target> 和 Port> 變更測試對象。
4. 按 OK/BACK（或選擇 [Back]）離開。

![網路診斷：已選取的選單項目](../images/wifi-diag-menu.png)

![網路診斷：運作中的執行畫面](../images/wifi-diag-run.png)

<!-- section: result -->
### 結果代表什麼

顯示 PING OK 或 PING FAILED、DNS OK 或 DNS FAILED，以及花費時間。閘道 ping 失敗代表問題出在 Wi-Fi；ping 正常但 DNS 失敗代表問題出在 DNS。

<!-- section: next -->
### 下一步

從第一個失敗的環節開始修正（依序為 Wi-Fi、路由器、DNS、伺服器）。

<!-- feature: wifi-wireguard -->
## WireGuard VPN

**選單位置：** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### 功能說明

把裝置連到你自己的 WireGuard VPN 伺服器，讓它在不受信任的網路上的流量經過你的 VPN。

<!-- section: when -->
### 適用時機

在公共 Wi-Fi 上，或從外部連回家用網路時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。金鑰只能透過 USB 線從 GUI 匯入，從不顯示或回傳。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 透過 USB 從 GUI 匯入 VPN 設定（Wireless 分頁 > WireGuard VPN）。
2. 在裝置上開啟 1. Wi-Fi > 10. WireGuard VPN。
3. 選擇 Connect VPN 並按下滾輪。Status / Details 會顯示狀態。
4. 結束後選擇 Disconnect VPN；按 OK/BACK 離開。

![WireGuard VPN：已選取的選單項目](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### 結果代表什麼

標題顯示 UP 代表已連線，READY 代表已設定但未連線，NO CFG 代表尚未匯入設定。

<!-- section: next -->
### 下一步

只有在希望裝置每次連上 Wi-Fi 都使用 VPN 時，才開啟 Auto-connect。

<!-- feature: wifi-travel -->
## 旅行路由器

**選單位置：** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### 功能說明

把裝置已連上的 Wi-Fi（例如飯店的）以裝置自己的受保護熱點分享出去，讓你的筆電和手機只看得到這台裝置。到達計時（預設 60 分鐘）後自動關閉。

<!-- section: when -->
### 適用時機

旅行時，讓你的裝置遠離共用網路。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 它會發射一個 Wi-Fi 熱點。只給你自己的裝置使用。密碼只會顯示在裝置螢幕上。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先連上上游 Wi-Fi（9. Settings > 1）。
2. 開啟 1. Wi-Fi，選取 11. Travel Router，按下滾輪。
3. 選擇 Start Hotspot。選擇 Show SSID + Password 可在裝置上查看連線資訊。
4. 結束後選擇 Stop Hotspot。選擇 [Back] 離開時熱點會在背景繼續運作。

![旅行路由器：已選取的選單項目](../images/wifi-travel-menu.png)

<!-- section: result -->
### 結果代表什麼

狀態列顯示已連線的用戶端數量和關閉時間。運作期間，裝置的配對熱點會關閉：請用 USB 線連接 GUI。

<!-- section: next -->
### 下一步

離開時關閉熱點。與新的一群人分享前，先使用 New Password。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
