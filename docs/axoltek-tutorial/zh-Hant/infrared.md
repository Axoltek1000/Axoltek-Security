<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 紅外線

[返回指南目錄](index.md)

語言：[English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

選單 5 處理電視、投影機、電風扇、燈和熱泵（冷氣）的遙控器。紅外線完全沒有安全保護：複製下來的代碼都能直接使用。紅外線 LED 和紅外線接收器都位於外殼左側，所以請一律讓左側（「LEFT side IR window」）對準遙控器或家電。從韌體 v2.9.8 起，2. Universal Remote 會開啟類別選擇畫面 UNIVERSAL REMOTE：依類別（電視、投影機、聲霸、機上盒、熱泵（僅關機）、電風扇、LED 燈、空氣清淨機）提供電源掃描和 Find my brand，另有 Learn or capture 和 My remotes。從 v2.9.7 起，5. Home Remotes 是你自己家電的日常遙控器，6. Rooms 依房間列出它們。

<!-- feature: ir-capture -->
## 擷取紅外線遙控器

**選單位置：** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### 功能說明

最多等待 20 秒接收一次紅外線遙控器按鍵（一擷取到代碼就停止；轉動滾輪可 +20 秒），並以 1 µs 的硬體計時記錄下來。可解碼 NEC、Samsung、Sony（12、15 或 20 位元）、Panasonic、Philips RC5/RC6、LG、Sharp 和 JVC，從 v2.9.6 起還能解碼 RCA、Midea24、RC6-6-32（Windows Media Center）和 Symphony；其他訊號以原始時序保存。分成幾段送達的較長熱泵/冷氣代碼會被接成一個完整的幀（最多 4 段）。它也會記錄按住按鍵時遙控器是否重複送出代碼，然後保存。

<!-- section: when -->
### 適用時機

複製你自己的電視、投影機或冷氣遙控器，或查看哪些設備可以用紅外線控制時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 它只接收。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 5. Infrared，選取 1. Capture IR Remote，按下滾輪。
2. 畫面顯示「Aim at LEFT side IR window」：把遙控器靠近並對準裝置左側，按一下按鍵。
3. 閱讀卡片。

![擷取紅外線遙控器：已選取的選單項目](../images/ir-capture-menu.png)

![擷取紅外線遙控器：運作中的執行畫面](../images/ir-capture-run.png)

<!-- section: result -->
### 結果代表什麼

「IR SAVED TO REMOTE LIST!」會顯示協定、位址和指令（或原始邊緣數）、聽到的重複次數，以及重放時送出的幀數。所有紅外線代碼都能被複製（Info），只對安全設備有影響。「Frame incomplete: retry」表示裝置只擷取到長代碼的一部分：請再按一次按鍵。「IR receiver stuck LOW」是故障，常由陽光或燈光造成。「RMT ... busy」表示接收硬體無法啟動，請執行自我檢測。

結果卡片還提供 **Teach & test（學習與測試）**：按下滾輪，然後再按 2 次遙控器上的同一個按鍵。裝置會比較這些擷取（解碼結果相同，或原始時序在容差內），顯示 TEACH: CONSISTENT 或 TEACH: INCONSISTENT。擷取不會發射。

<!-- section: next -->
### 下一步

在 3. Saved Remotes (Play) 中重送，確認它有效。若要保存整支遙控器（每個按鍵並附名稱），請改用家用遙控器中的 Learn a remote。

要找到真正能在你的電視或設備上生效的重播方式，請使用學習與測試（見已儲存的紅外線遙控）。

<!-- feature: ir-universal -->
## Universal Remote（依類別的電源掃描、尋找品牌、學習、你的遙控器）

**選單位置：** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### 功能說明

從韌體 v2.9.8 起，2. Universal Remote 會開啟 UNIVERSAL REMOTE 畫面：一個依類別整理的預設遙控器，收錄約 1,070 組代碼，來自 Axoltek 自己的表格和開放授權的代碼集（NOTICE 和 PROVENANCE 檔案隨原始碼提供）。類別為 TV、Projector、Soundbar / AV、Set-top box、Heat pump / AC (OFF)、Fan、LED light 和 Air purifier，之後是 Learn or capture 和 My remotes。每個類別包含：

- **Power sweep**：按一次即依紐西蘭的普及順序發送各品牌的電源碼（TV：約 300 個代碼），螢幕上顯示品牌。對於熱泵和冷氣，這是 **OFF sweep**：只發送各品牌的關機碼。
- **TV power sweep (quick)**（僅 TV）：舊的 9 品牌掃描，隨後是 433.92 MHz 脈衝。
- **Find my brand**：選擇品牌（或 "I don't know the brand"），每按一次試一組代碼。
- **Brand list A-Z**：同上，但品牌依字母順序排列。

Learn or capture 會逐個按鍵複製你自己的遙控器；My remotes 列出你找到、學習或安裝的所有遙控器。透過關機掃描找到的熱泵 / 冷氣只包含關機碼；如需完整控制（模式、溫度、風速），請使用 Heat pump / AC > Full remote set-up（見下文的熱泵 / 冷氣遙控器）。

<!-- section: when -->
### 適用時機

當你不知道電視、投影機、聲霸、機上盒、電風扇、LED 燈或空氣清淨機使用哪種代碼時（例如在你造訪的住所）用來開關它們，用來關閉熱泵，或用來示範紅外線設備會服從視線範圍內的任何遙控器。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 掃描、Find my brand、測試發送和你的遙控器都會發射紅外線（快速 TV 掃描還會發送 433.92 MHz 脈衝）。掃描只有在裝置上按下滾輪後才會開始，然後每個品牌發送一個代碼，中間有短暫間隔；按 OK 立即停止。其他每次發送都需要單獨按一次滾輪。GUI 只能開啟掃描的開始卡片（需要輸入 TRANSMIT 確認）；它可以在清單中移動，但永遠不能開始掃描或發送，此時裝置會顯示 "Press the wheel on device"。每個代碼都會依電器類型檢查：熱泵和冷氣只會收到關機碼，暖氣機永遠不會被掃描，大門、車庫門、警報器、門鎖和車輛會被拒絕。GUI 的 Universal Remote 按鈕（需輸入確認）也只能開啟快速 TV 掃描的開始卡片；掃描要在裝置上按下滾輪才會開始。只在你自己的設備上或取得擁有者許可後使用。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 5. Infrared，選取 2. Universal Remote 並按下滾輪。UNIVERSAL REMOTE 清單開啟（轉動移動，按滾輪開啟，OK 返回）。
2. 選擇類別，例如 TV，然後選擇 Power sweep（Heat pump / AC：OFF sweep）。
3. 將裝置左側對準電器，距離 1-3 公尺，在開始卡片上按下滾輪。各品牌的代碼會依序發送，螢幕上顯示品牌名稱。
4. 電器一有反應就按下滾輪（"it reacted"）。按 OK 則停止掃描。
5. 如果你按 OK 停止或掃描已結束，請回答 "DID IT REACT?"：只有電器有反應時才轉到 YES 並按滾輪。預設選取 NO。
6. 在 "WHICH ONE?" 中，裝置顯示停止前的那個代碼。按滾輪重新發送；轉動可切換到前一個或後一個代碼。每按一次發送一次。
7. 電器有反應時回答 YES：該品牌的整組遙控器會被儲存（"REMOTE BOUND"）並出現在 My remotes 中。選擇 NO 會顯示前一個代碼。
8. Find my brand 或 Brand list A-Z：選擇品牌；每組代碼都有自己的 SEND 卡片（按滾輪），然後回答 DID IT REACT?。
9. Learn or capture：選擇類型，將你自己遙控器的每個按鍵對準左側 IR 視窗進行擷取。My remotes：開啟一個遙控器，在按鍵上按滾輪即可發送。

![Universal Remote：選單項目（反白）](../images/ir-universal-menu.png)

<!-- section: result -->
### 結果代表什麼

"REMOTE BOUND ... Saved as <id>"：該品牌的代碼有效，整組遙控器已儲存。"NO REACTION ... Nothing was saved."：沒有代碼讓電器有反應；請試試 Find my brand、換個角度或 Learn or capture。"Not sent: <原因>" 表示發射檢查拒絕了該代碼，沒有發送任何內容。找到的遙控器會作為註明品牌的 Info 級發現儲存到報告中：紅外線沒有密碼，視線範圍內的任何人（即使隔著窗戶）都能控制該電器。

<!-- section: next -->
### 下一步

從 My remotes 或 Home Remotes 使用已儲存的遙控器。在 GUI 的 Home remotes 面板中，Universal sweep 會在裝置上準備某個類別的掃描（輸入 TRANSMIT，透過 USB 線）；滾輪仍需在裝置上按下。讓紅外線控制的設備遠離窗外視線。如果完全沒有反應，請用手機相機檢查外殼左側的 IR LED。

<!-- feature: ir-home-files -->
## 匯入與匯出遙控器檔案（GUI）

**選單位置：** 平台 GUI 的 Home remotes 面板（Find my code、匯入、已安裝的遙控器），裝置需透過 USB 線連接。

<!-- section: what -->
### 功能說明

讀取你自己電腦上的遙控器編碼檔案，檢查後以家用遙控器安裝到裝置上。格式：Flipper .ir、Pronto Hex、LIRC (raw)、IRDB CSV 和 Climate JSON。從 Flipper 檔案讀取 NEC、NECext、Samsung32、SIRC、RC5、RC6、RCA、Pioneer 和 raw 編碼；其他協定會附帶警告略過，絕不猜測。裝置也能傳送新協定 NECext、RC6-6-32（Windows Media Center）、RCA、Pioneer、Denon、Symphony、Midea24 和 LEGO Power Functions。同一面板可以列出裝置上的遙控器、把其中一個匯出為 Flipper .ir 檔案，以及刪除一個。

已簽署的程式庫套件（.axopack 檔案）是新增遙控代碼的另一種方式：由維護者使用平台的打包工具建置並簽署（開發者說明見 [docs/CHANGELOG.md](../../CHANGELOG.md)）。在維護者建立發行金鑰之前，裝置會拒絕所有套件。套件中永遠不會包含暖氣類或保全類電器（暖氣機、警報器、大門、門鎖等）。

<!-- section: when -->
### 適用時機

想重複使用已有的遙控器檔案、備份在裝置上學習的遙控器，或整理裝置上的遙控器時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 檢查與安裝檔案只是透過 USB 線上傳編碼，不會向任何家電傳送任何東西。傳送仍在裝置上進行，每次傳送按一次滾輪。IRDB CSV 檔案有自己的限制性授權：閱讀說明後，只匯入你自己取得的檔案，並只用於你自己的設備。由 IRDB 檔案或來源不明的檔案產生的遙控器只保留在你的電腦和裝置上，不會進入任何分享套件。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 用 USB 線連接裝置，在 GUI 中開啟 Home remotes 面板。
2. 在檔案匯入處選擇格式、家電類型、檔案來源和名稱，然後選擇編碼檔案（最大 512 KB）。
3. 若是 IRDB CSV 檔案，請閱讀授權說明，並勾選確認你自己取得該檔案且只在自己設備上使用的核取方塊。
4. 按檢查檔案按鈕。對每個已就緒的遙控器，按安裝到裝置按鈕。
5. 在裝置遙控器清單中，按載入清單按鈕。Export .ir 把遙控器儲存為檔案；刪除按鈕在確認後將其刪除。

<!-- section: result -->
### 結果代表什麼

檢查後會顯示有多少遙控器已就緒、略過了多少編碼。安裝後，該遙控器會出現在裝置的 HOME REMOTES 中。超過 512 KB 的檔案不會被讀取。在 v2.9.9 中，熱泵 / 冷氣檔案（Climate JSON）仍只儲存供學習用，不能傳送；如需完整控制熱泵，請在裝置上使用 Heat pump / AC > Full remote set-up。

<!-- section: next -->
### 下一步

在裝置上開啟 5. Infrared > 5. Home Remotes，依名稱選擇遙控器來傳送它的按鍵（每次傳送按一次滾輪）。

<!-- feature: ir-home-remotes -->
## Home Remotes（日常遙控器、大按鈕、測試器、對準和距離）

**選單位置：** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### 功能說明

從韌體 v2.9.7 起，5. Home Remotes 把裝置變成你已設定的家電（透過 Find my code、Learn a remote 或 GUI 匯入）的日常遙控器。HOME REMOTES 清單包含：

- **依名稱排列的遙控器。** 每個都會開啟一個全螢幕遙控頁面：每頁 12 個按鈕（電源、音量、靜音、頻道、輸入、方向鍵和 OK、數字、節目表、播放 / 暫停 / 停止、倒轉 / 快轉），最後一格是 Options。
- **By type**：TV、Sound / AV / players（聲霸、AV 擴大機、DVD / 藍光、遊戲機、媒體電腦）、Projector / screen、Set-top box / media（Freeview 盒子、Roku 播放器、Windows MCE / Kodi）、Lights、Fans、Heaters、Heat pumps / AC、Other。
- **Big buttons: ON / OFF**：大字體、高對比度的遙控器，每個家電 4 到 7 個大按鈕（例如電視上的 Power、Vol +、Vol -、Ch +、Ch -、Mute），MORE 顯示全部按鈕。
- **Remote tester**：檢查遙控器是否正常。它只接收，從不儲存。
- **Aim helper**：用最多 6 種方式（依學習的原樣、發送 2 次或 3 次、載波 38、36 或 40 kHz）嘗試一個無害按鍵（Mute、Info 等），並保留家電有反應的那一種。
- **Range test (1/3/5 m)**：在 1、3 或 5 公尺處發送無害按鍵 10 次；成功率儲存到報告中。
- **Set up remotes**：2. Universal Remote 的畫面（類別選擇畫面 UNIVERSAL REMOTE：電源掃描、Find my brand、Learn or capture、My remotes）。

依類型：投影機的關機是「Off x2」按鈕（間隔 1.5 秒發送兩次），之後 90 秒內拒絕開機（燈泡冷卻）；電動布幕有 Scr down、Scr up 和 Scr stop；LED 燈有開、關、亮度和顏色，閃爍或頻閃模式從不發送。學習的熱泵 / 冷氣遙控器只發送關機；預置的遙控器（Heat pump / AC > Full remote set-up，見下文）會開啟它自己的熱泵遙控畫面。

<!-- section: when -->
### 適用時機

每天作為你自己的電視、聲霸、投影機、機上盒或 LED 燈的遙控器；喜歡大而清楚按鈕的家人用 Big buttons；遙控器似乎壞了時用測試器；在房間另一頭依賴裝置之前，先用對準助手和距離測試。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 每個按鈕都會發射紅外線，每次發送都是在裝置本身上按一次滾輪。按住滾輪只會重複 Vol、Ch、方向鍵和亮度（約每秒 3 次，最多 10 次），放開即停。GUI、語音命令和遠端控制都不能替你按：遙控頁面拒絕遠端選擇、旋轉和返回，從 GUI 啟動 5. Home Remotes 或 6. Rooms 不會開啟任何東西，也不會發送任何訊號。不會透過計時器或排程發送。每次發送都要通過依家電類型的檢查：可能把暖氣機打開的按鈕會先顯示紅色 HEATER WARNING，且從不重複；大門、車庫門、警報器、門鎖和車輛一律拒絕。測試器只接收。只用於你自己的設備。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 5. Infrared，選取 5. Home Remotes 並按下滾輪。HOME REMOTES 清單開啟（轉動移動，按滾輪開啟，OK 返回）。
2. 依名稱選擇遙控器，或選 By type，再選類型，然後選遙控器。它的遙控頁面開啟：轉動滾輪在按鈕間移動，按滾輪發送一次選取的按鈕，按 OK 返回。
3. 要快速調整音量、頻道、方向鍵或亮度，就在該按鈕上按住滾輪：半秒後約每秒再發送 3 次，最多 10 次，直到你放開。
4. Big buttons：在清單中選擇「Big buttons: OFF」即可開啟（設定會被記住）。之後遙控器以 4 到 7 個大按鈕開啟；MORE 顯示全部按鈕。
5. Options（完整遙控頁面的最後一格）：此遙控器的 All buttons / Big buttons、Room、Aim helper、Range test (1/3/5 m) 或 Button list / delete。
6. Remote tester：選擇它，把你自己的遙控器對準裝置左側，按任意按鈕。卡片顯示收到的代碼，以及它是否屬於你的某個遙控器。按 OK 停止。
7. Aim helper：選擇遙控器，把裝置左側對準家電，在每張 AIM 卡片上按滾輪發送一次測試按鍵，並回答 DID IT REACT?（只有家電有反應才選 YES）。
8. Range test：站在離家電 1、3 或 5 公尺處，選擇遙控器和距離，然後在 10 張 RANGE 卡片上各按一次滾輪，每次發送後回答 DID IT REACT?。在其他距離重複。熱泵請先關機：測試發送的是它的關機按鈕。
9. Set up remotes 開啟與 2. Universal Remote 相同的畫面（類別選擇畫面 UNIVERSAL REMOTE：電源掃描、Find my brand、Learn or capture、My remotes）。

![Home Remotes：已選取的選單項目](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### 結果代表什麼

底部顯示「Sent: <按鈕>」（按住的按鈕帶「x N」）。帶原因的「NOT SENT」表示發射檢查拒絕了這次發送。投影機關機後顯示「OFF sent twice. Cooling down」；「Cooling down: wait N s」表示仍拒絕開機。熱泵 / 冷氣顯示「Learned remote: OFF only」。

Aim helper：「AIM SAVED」表示該遙控器以後每次發送都使用這種方式；「NO VARIANT WORKED」表示沒有任何變更。Range test：「RANGE 3 m: 9/10」以及 RELIABLE（9 或 10 次有反應）、PARTIAL（5 到 8 次）或 UNRELIABLE（少於 5 次）。不到 10 次就停止的測試為 NOT EVALUATED。每個結果都作為 Info 儲存到報告中（這是裝置的量測值，不是你家的弱點），並列在 GUI 的 Home remotes 面板的紅外線距離測試中。Remote tester：「REMOTE WORKS: N HEARD」以及協定和代碼；「Nothing heard yet」表示請檢查遙控器電池和方向。

<!-- section: next -->
### 下一步

把每個遙控器放入房間（Options > Room，或在 GUI 中），並使用 6. Rooms。對著電視和熱泵室內機在 1、3、5 公尺處做距離測試。學習的熱泵遙控器用它的關機按鈕測試；預置的遙控器在它自己的遙控畫面上用「Send OFF now」從 1、3、5 公尺處檢查。讓紅外線控制的設備避開窗外視線。

<!-- feature: ir-heat-pump -->
## 熱泵 / 冷氣遙控（預設，所有主要品牌）

**選單位置：** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### 功能說明

從韌體 v2.9.9 起，無需學習任何按鍵，裝置即可作為所有主要品牌熱泵和冷氣的完整遙控器。它按 NZ 順序掌握 22 個品牌（Panasonic、Mitsubishi Electric、Daikin、Fujitsu、Samsung、LG、Toshiba、Hitachi、Mitsubishi Heavy、Midea、Haier、Gree、Carrier、Kelvinator、Hisense、TCL、Electrolux、Sharp、Hyundai、Teco 等）的遙控協定，每個品牌有多個型號系列。設定時每個系列做一次關機測試：裝置傳送該系列的關機訊號，你回答機組是否已關閉。儲存後的遙控顯示完整狀態：電源、模式（自動、冷氣、暖氣、除濕、僅送風）、機組範圍內 16-31 C 的設定溫度、風速、擺風、機組具備時的靜音 / 強力 / 節能，以及機組自帶的關機定時。在裝置內，專有韌體使用 IRremoteESP8266 函式庫（v2.9.0，LGPL-2.1）產生訊號並採用其協定編號，再透過裝置的一般紅外線發射器傳送。平台的封包建置工具傳送到裝置的熱泵目錄只包含協定事實（協定編號、型號編號和溫度範圍），不含任何函式庫程式碼。

<!-- section: when -->
### 適用時機

想在房間另一頭設定熱泵，或原廠遙控器遺失或損壞時使用。紅外線是單向的：機組不會回傳，因此螢幕顯示裝置最後傳送的狀態（遙控器傳送切換碼的機組標有 "~"）。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 每次傳送都是在 OFF TEST 卡片或 SEND 列上按一下裝置滾輪。變更設定從不傳送任何內容。GUI 只能預備狀態或開啟設定，不能替你按下，在 SEND 上的遠端選擇會被拒絕。沒有開機定時也沒有排程：只有機組自帶的關機定時。掃描和場景仍然僅限關機，暖氣機也仍然僅限關機（熱泵不是暖氣機）。只在你自己的設備上使用。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 5. Infrared，選取 2. Universal Remote 並按下滾輪。選擇 Heat pump / AC，再選擇 Full remote set-up。
2. 選擇品牌（NZ 順序）。標有 "(learn only)" 的品牌沒有內建代碼：請改用 Learn a remote 或關機掃描。
3. 選擇 "Try each in order"（建議）或你自己遙控器上印的型號。用機組自帶遙控器開機，並把裝置的左側對準室內機。
4. 在每張 OFF TEST 卡片上按一下滾輪：裝置傳送該系列的關機訊號。在裝置上回答 DID IT TURN OFF?（預設 NO）。NO 顯示下一個系列；YES 儲存遙控並開啟它。
5. 在熱泵遙控畫面轉動滾輪到某項設定（Power、Mode、Temp、Fan、Swing、Quiet、Powerful、Econo、Off timer），按下滾輪進行變更。變更設定時不會傳送任何內容；有未傳送的變更時首列顯示 SEND*。
6. 選取 SEND 並按下滾輪：整個狀態傳送一次。"Send OFF now" 立即傳送關機。按 OK 返回。
7. 之後可在 5. Home Remotes 中開啟（依名稱，或 By type > Heat pumps / AC）。在 GUI 的 Home remotes 面板中可以預備狀態：它會出現在裝置上，只有在 SEND 上按下滾輪時才傳送。

<!-- section: result -->
### 結果代表什麼

帶狀態的 "SENT"（例如 "ON Heat 21C"）表示訊號已發出；"Unit state saved" 表示裝置已將其記為假定狀態，"State assumed (toggle)" 標示使用切換碼的機組。帶原因的 "NOT SENT" 表示發射檢查拒絕了它。"NONE TURNED IT OFF" 表示該品牌沒有任何系列有效：未儲存任何內容。機組需要時鐘時，定時列會顯示提示（請先從電腦同步裝置時鐘）。

<!-- section: next -->
### 下一步

把熱泵指定到一個房間（Home Remotes 的選項或 GUI），並在你常坐的位置用 "Send OFF now" 檢查距離。如果沒有系列有效，請使用 Learn a remote：學習得到的熱泵按鍵仍然僅限關機。

<!-- feature: ir-rooms -->
## 房間

**選單位置：** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### 功能說明

6. Rooms 依房間列出你的遙控器：Lounge、Bedroom、Kids room、Garage、Kitchen、Dining room、Office 和 Outdoor（以及 GUI 匯入時設定的房間），每個都顯示遙控器數量，然後是「No room」和「How to put one in a room」。選擇一個房間查看其中的遙控器，再選擇一個遙控器開啟它的遙控頁面，與 5. Home Remotes 中的頁面相同。房間與每個遙控器一起儲存在裝置的家庭儲存空間中。

<!-- section: when -->
### 適用時機

當你有好幾個遙控器並依房間來考慮時，例如把客廳的電視、聲霸和投影機放在一起。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 從房間開啟的遙控頁面與 5. Home Remotes 完全一樣地發射紅外線：每次發送按一次滾輪，不會自行發送，依家電類型的檢查也相同。選擇或變更房間不會發送任何訊號。只用於你自己的設備。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 把遙控器放入房間：在 5. Home Remotes 中開啟它，選擇 Options 格，再選 Room，然後選擇房間（或 No room）。「ROOM SAVED」表示已確認。
2. 開啟 5. Infrared，選取 6. Rooms 並按下滾輪。
3. 選擇一個房間，再選擇一個遙控器。像在 Home Remotes 中一樣發送按鈕（每次發送按一次滾輪）；OK 返回。
4. 在 GUI 中（裝置接著 USB 線）：Home remotes 面板 > Remotes on the device > Load list。每個遙控器都有房間下拉清單；變更它即把房間儲存到裝置上。

![房間：已選取的選單項目](../images/ir-rooms-menu.png)

<!-- section: result -->
### 結果代表什麼

每個房間顯示其中的遙控器數量，例如「Lounge (3)」。「No remotes here yet.」表示該房間是空的。「Home storage not ready.」表示家庭儲存空間未掛載（參見 9. Settings 和 GUI 中的 Home 資訊）；你的遙控器並沒有遺失。

<!-- section: next -->
### 下一步

房間名稱只保留在你的裝置和你自己的備份中；在公開報告中會被遮蔽。每天從房間開啟你最常用的遙控器。

<!-- feature: ir-saved -->
## 已儲存的紅外線遙控器（重送）

**選單位置：** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### 功能說明

依原遙控器的方式送出已擷取的紅外線代碼：相同的協定、相同的載波頻率和時序，並像真實按鍵一樣重複。清單與 Sub-GHz 已儲存遙控器共用。

<!-- section: when -->
### 適用時機

展示複製的紅外線代碼在你自己的設備上有效時。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 會發射紅外線。只用於你自己的設備。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 5. Infrared，選取 3. Saved Remotes (Play)，按下滾輪。
2. 轉到一個 IR 項目並按下滾輪：會開啟有 Play、Delete 和 Back 的卡片。選擇 Play 送出。
3. 如果設備沒有反應，轉動滾輪選擇其他載波（36、38、40 或 56 kHz），再按下滾輪重新送出。
4. 按 OK 返回清單。若要刪除單一項目，開啟它並選擇 Delete：「DELETE REMOTE N?」（Click = Yes，OK = No）。[Clear All Remotes] 只有在回答「Delete all N remotes?」（Click = Yes，OK = No）之後，才會刪除所有紅外線和 Sub-GHz 項目（清單是共用的）。

**學習與測試**（從 1. Capture IR Remote 的結果卡片進入）:

5. 在結果卡片上按下滾輪，然後再按 2 次遙控器上的同一個按鍵。
6. 按下滾輪開始測試，在 1-2 公尺（已測試的距離）處把裝置左側對準設備，在 SEND 卡片上按下滾輪送出一種方式。
7. 在裝置上回答 DID THE DEVICE RESPOND?:YES 將生效的方式隨遙控器儲存，NO 提供下一種方式。按 OK 停止。

![已儲存的紅外線遙控器（重送）：已選取的選單項目](../images/ir-saved-menu.png)

<!-- section: result -->
### 結果代表什麼

「IR SENT」顯示協定、使用的載波以及送出的幀數。「IR PLAY FAILED」顯示未能送出的原因。如果某個原始代碼只在一種載波下有效，那就是您遙控器使用的載波。只儲存了一部分的原始代碼會顯示「RAW frame truncated」（清單中標示 [!]，卡片上顯示「Play (locked)」）且不會送出：請重新擷取。GUI 的「裝置上已儲存的遙控器」面板會列出相同的項目，每個項目都有刪除按鈕。

學習與測試依以下順序嘗試：解碼後的協定、原始時序、38、36、40 和 56 kHz 載波、重複 1、2 或 3 次，以及（僅原始代碼）接收補償 0、60 或 120 µs。每次發送都需要在裝置上按下滾輪；GUI 只顯示提示並可取消。YES 會儲存該方式（清單中標記為 [T]），並記錄「可重播（無滾動碼、無認證）」：電視為 Info，如果紅外線控制門、閘門或警報則為 High。如果沒有方式生效，則不儲存任何內容，結果中會說明。

<!-- section: next -->
### 下一步

紅外線無法加上保護；請用其他方式保護與安全相關的設備（遮住接收窗、關閉紅外線控制）。

<!-- feature: ir-projector -->
## 測試投影機紅外線

**選單位置：** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### 功能說明

對投影機或顯示器送出一個 Epson/BenQ 電源代碼和一個 Sony 代碼。

<!-- section: when -->
### 適用時機

檢查會議室的投影機是否能在室內被關閉時。

<!-- section: safe -->
### 是否安全合法？

> **會發射訊號。** 按下滾輪後立即發射。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 在 1-2 公尺外，把裝置左側（紅外線 LED 所在位置）對準投影機。
2. 開啟 5. Infrared，選取 4. Test Projector IR，按下滾輪。
3. 閱讀卡片。

![測試投影機紅外線：已選取的選單項目](../images/ir-projector-menu.png)

<!-- section: result -->
### 結果代表什麼

如果投影機有反應，代表房間裡的任何人都能控制它。

傳送後，裝置會詢問 "DID THE TARGET REACT?"。只有親眼看到投影機有反應時才選擇 YES；只有這樣測試才會儲存為結果。

<!-- section: next -->
### 下一步

如有必要，在投影機設定中關閉紅外線控制。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
