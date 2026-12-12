<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sub-GHz 無線電（遙控器）

[返回指南目錄](index.md)

語言：[English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

選單 2 處理大門、車庫、警報器和插座等使用的無線遙控器（315、433.92、868 和 915 MHz），並能告訴你遙控器是否容易被複製。

<!-- feature: subghz-band -->
## 切換頻段

**選單位置：** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### 功能說明

把 Sub-GHz 無線電切換到下一個頻段：433.92、315、868.35 和 915 MHz，並顯示該頻段的雜訊水準。

<!-- section: when -->
### 適用時機

擷取使用其他頻段的遙控器之前。在紐西蘭和澳洲，大多數遙控器使用 433.92 MHz。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只調整接收器的頻率。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 2. Sub-GHz，選取 1. Cycle Band (NZ/AU)，按下滾輪。
2. 重複操作，直到卡片顯示你要的頻段。
3. 按滾輪或 OK 關閉卡片。

![切換頻段：已選取的選單項目](../images/subghz-band-menu.png)

<!-- section: result -->
### 結果代表什麼

「Live Noise Floor」約為 -100 dBm 代表頻段安靜。紅色的「RADIO FAULT: CC1101 missing」代表無線電模組無法運作。

雜訊底以四次穩定讀數的範圍顯示（"Noise floor A..B dBm (4x)"）。"RSSI floor stuck" 表示射頻並未真正接收：請執行自我測試。

<!-- section: next -->
### 下一步

不確定頻段？一邊按遙控器一邊使用 2. Freq Hopper Sweep。

<!-- feature: subghz-hopper -->
## 跳頻掃描

**選單位置：** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### 功能說明

依序在 315、433.92、868 和 915 MHz 上監聽（每個頻段 1 秒，共 2 輪，合計 8 秒），並回報最強的訊號。

<!-- section: when -->
### 適用時機

要找出遙控器使用的頻段時：掃描期間持續按遙控器。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。它只接收。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 2. Sub-GHz，選取 2. Freq Hopper Sweep，按下滾輪。
2. 掃描期間，在裝置附近持續按遙控器按鍵。
3. 閱讀結束卡。

![跳頻掃描：已選取的選單項目](../images/subghz-hopper-menu.png)

![跳頻掃描：運作中的執行畫面](../images/subghz-hopper-run.png)

<!-- section: result -->
### 結果代表什麼

「Strongest: X MHz」且峰值高於 -82 dBm，代表在該頻率找到了訊號。「No carrier」代表沒有聽到強訊號。「CC1101 RSSI floor stuck」是無線電故障，不代表頻段安靜。

掃描在 4 個頻段上各監聽 1 秒，共兩輪。掃描期間請一直按住遙控器按鍵：短按一次很容易被漏掉。

<!-- section: next -->
### 下一步

把頻段調到最強的頻率，再進行擷取。

<!-- feature: subghz-capture -->
## 擷取遙控器並檢查能否被複製

**選單位置：** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### 功能說明

最多用 30 秒等待無線遙控器同一個按鍵的最多 3 次按壓（每次按壓之間會等你放開，所以一次長按不會被算成兩次），比較這些按壓，並告訴你遙控器用的是固定碼（容易複製）還是每按一次就改變的滾動碼。只有 FIXED 代碼（幾次按壓完全相同）才會以可播放項目存入 8 個位置的清單。ROLLING 或 UNKNOWN 代碼只會當作證據保存，絕不會被重送。只按一次絕不會被存成可播放項目。紅外線遙控器從第一次按壓就會被擷取。

<!-- section: when -->
### 適用時機

檢查你自己的大門、車庫、警報器或插座遙控器有多安全時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 它只接收。只擷取你自己的遙控器。絕對不要擷取或重送汽車鑰匙。滾動碼遙控器只會被擷取和分類，絕不會被重送。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先設定正確的頻段（1. Cycle Band）。
2. 開啟 2. Sub-GHz，選取 3. Capture Remote，按下滾輪（或在主選單選取 Sub-GHz 時按 OK）。
3. 把遙控器靠近裝置，按同一個按鍵最多 3 次，每次間隔約 1 秒，中間要放開（畫面顯示「Press 1/3」和「Release the button」）。如需更多時間，轉動滾輪 +30 秒。
4. 閱讀卡片：「FIXED CODE SAVED!」表示已存成可播放項目；「EVIDENCE ONLY: ...」（「Kept as evidence only - rolling/unknown: no replay」）表示已記錄但絕不會被重送。按下滾輪關閉卡片。
5. 在 GUI 的「擷取分析與發現事項」中按「載入分析」查看判定。GUI 的「判定遙控器（按 3 次）」按鈕可在一次執行中完成三次按鍵。

![擷取遙控器並檢查能否被複製：已選取的選單項目](../images/subghz-capture-menu.png)

![擷取遙控器並檢查能否被複製：運作中的執行畫面](../images/subghz-capture-run.png)

<!-- section: result -->
### 結果代表什麼

FIXED（High）：每按一次都是同一個代碼，任何人錄下一次就能重送。ROLLING（Low）：代碼每次都會改變，能抵擋簡單的重送。UNKNOWN（Info）：幾次按鍵對不起來；請靠近天線重新擷取。「1 press: press 2-3 times」代表只聽到一次按壓：請重新執行並多按幾次。「Nothing in 30 s」代表無線電正常，但什麼都沒聽到。ROLLING 和 UNKNOWN 代碼只會當作證據保存（不儲存其原始時序），裝置絕不會重送它們。

代碼標籤說明解碼出的內容：「OOK PT2262/EV1527」只用於完整的 24 位元或 25 位元訊框；其他完整的訊框顯示為「OOK fixed-length (N-bit frame)」；過短或損壞的訊框顯示為「Unknown OOK (partial N bits)」，並算作 UNKNOWN。

<!-- section: next -->
### 下一步

若為 FIXED 遙控器，請把接收器換成滾動碼機型或更新其韌體。在 GUI 使用「寫入發現事項」把判定放進報告。

<!-- feature: subghz-saved -->
## 已儲存的遙控器（重送）

**選單位置：** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### 功能說明

列出你擷取的遙控器（無線和紅外線共用一份 8 個位置的清單）。選擇一個來播放（送出一份乾淨副本）或刪除。只有 FIXED 代碼和完整的紅外線代碼可以播放。標示 [?] 的無線項目不能播放：滾動碼顯示「ROLLING: never replayed」，未經驗證的代碼（例如舊韌體儲存的）顯示「UNKNOWN: re-capture to verify」。

<!-- section: when -->
### 適用時機

在你自己的設備上證明固定碼遙控器可以被複製時。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 會發射訊號。只對你自己的設備重送。滾動碼和未經驗證的遙控器絕不會被重送。發射地區預設鎖定為紐西蘭，裝置會拒絕該地區不允許的頻段（在紐西蘭為 315 MHz 和 868 MHz）。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 2. Sub-GHz，選取 4. Saved Remotes (Play)，按下滾輪。
2. 轉到一個已儲存的遙控器（RF 或 IR，附代碼）並按下滾輪：會開啟有 Play、Delete 和 Back 的卡片（不能播放的項目顯示「Play (locked)」）。
3. 選擇 Play：立即送出一個訊框。在結果卡片上按下滾輪可回到 Play / Delete / Back 卡片，按 OK 則離開。
4. 若要刪除單一項目，選擇 Delete：「DELETE REMOTE N?」（Click = Yes，OK = No）。[Clear All Remotes] 只有在回答「Delete all N remotes?」（Click = Yes，OK = No）之後，才會刪除所有紅外線和 Sub-GHz 項目。請先記錄好你的發現。

![已儲存的遙控器（重送）：已選取的選單項目](../images/subghz-saved-menu.png)

<!-- section: result -->
### 結果代表什麼

「SINGLE-FRAME PLAY TX!」代表已送出：一個乾淨的訊框以及遙控器在訊框之間留下的間隔，像按住按鍵一樣送出 5 次，並使用擷取時的精確頻率。IR 項目會顯示可更換載波重送的紅外線卡片（見「紅外線」）。「PLAY FAILED」代表沒有送出任何內容（例如頻段被封鎖或無線模組缺少）。「NOT PLAYABLE」加上「Kept as evidence only - rolling/unknown: no replay」代表該項目是滾動碼或未經驗證的代碼：請按 2-3 次重新擷取。「REMOTES CLEARED」代表 Clear All Remotes 已清空整份清單。在 GUI 中，「裝置上已儲存的遙控器」面板會列出相同的項目，每個項目都有刪除按鈕（只有可播放的項目才能播放，而且需要輸入確認文字）。

<!-- section: next -->
### 下一步

如果你的接收器對副本有反應，請記錄為發現事項，並規劃升級為滾動碼。

<!-- feature: subghz-universal -->
## 通用遙控器

**選單位置：** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### 功能說明

以紅外線送出 9 個電視和投影機品牌的電源代碼（LG/Vizio、Samsung、Sony、Panasonic、Philips RC5 和 RC6、TCL/Hisense Roku、Toshiba 以及 Epson 投影機，每個品牌使用自己的協定和載波），再送出一段短的 433.92 MHz 訊號，附進度顯示和停止。冷氣、熱泵、暖氣機、電風扇和其他智慧家庭裝置不在這次發送範圍內：這些設備請使用 3. Capture Remote 和紅外線選單中的 Teach & test。

<!-- section: when -->
### 適用時機

在你自己的螢幕上檢查它們是否會回應通用遙控器時。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 按下滾輪後立即發射。可能會關掉附近的螢幕，請事先告知周圍的人。433.92 MHz 訊號會先通過地區檢查。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 在 1-2 公尺外，把裝置左側（紅外線 LED 所在位置）對準你的電視或投影機。
2. 開啟 2. Sub-GHz，選取 5. Universal Remote，按下滾輪。
3. 觀察進度；隨時按 BACK 停止。
4. 閱讀卡片並按下滾輪。

![通用遙控器：已選取的選單項目](../images/subghz-universal-menu.png)

<!-- section: result -->
### 結果代表什麼

顯示「IR codes sent: N/9 brands」，以及「433.92MHz burst: SENT」、「blocked: <原因>」（被地區規則擋下）或「no CC1101」。

送出後，裝置會詢問「DID THE TARGET REACT?」。只有親眼看到螢幕有反應時才選 YES；只有這樣，測試才會被儲存為結果。

<!-- section: next -->
### 下一步

如果沒有任何反應，用手機相機檢查外殼左側的紅外線 LED（會看到紫色閃光）。

<!-- feature: subghz-spectrum -->
## 頻譜檢視

**選單位置：** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### 功能說明

以即時長條圖和捲動的瀑布圖顯示某個無線頻段有多忙碌，並附有標記。

<!-- section: when -->
### 適用時機

查看遙控器、感測器或警報器是否正在發射，或尋找安靜的頻道時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。只接收，從不發射。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 2. Sub-GHz，選取 6. Spectrum View，按下滾輪。
2. 按下滾輪切換預設頻段。轉動滾輪移動標記。
3. 按 OK（或長按滾輪）離開。

![頻譜檢視：已選取的選單項目](../images/subghz-spectrum-menu.png)

![頻譜檢視：運作中的執行畫面](../images/subghz-spectrum-run.png)

<!-- section: result -->
### 結果代表什麼

峰值代表正在發射的裝置。平坦的線可能只是頻段安靜；在附近按一下遙控器即可確認畫面正常。「CC1101 not detected」代表缺少無線電模組。

<!-- section: next -->
### 下一步

用 3. Capture Remote 擷取你看到的訊號。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
