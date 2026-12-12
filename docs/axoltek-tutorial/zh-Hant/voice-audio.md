<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 語音與音訊

[返回指南目錄](index.md)

語言：[English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

選單 7 涵蓋麥克風、喇叭、離線語音指令與 AI 助手。

<!-- feature: voice-ollama -->
## 詢問 Ollama（AI 提示）

**選單位置：** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### 功能說明

把最近掃描的簡短摘要送到你本機的 Ollama AI 伺服器，並顯示一行安全提示。沒有 Wi-Fi 或 Ollama 時，會改為顯示內建提示。

<!-- section: when -->
### 適用時機

掃描之後，想要一個淺白易懂的快速提示時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。只送出數量和頻率，而且只送到你設定的 Ollama 位址。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先設定伺服器：9. Settings > 2. Set Ollama IP/Host，並連上 Wi-Fi。
2. 開啟 7. Voice & Mic，選取 1. Ask Ollama Voice，按下滾輪。
3. 等待最多 60 秒（這段時間無法延長），然後閱讀卡片。這段期間 GUI 保持回應。

![詢問 Ollama（AI 提示）：已選取的選單項目](../images/voice-ollama-menu.png)

<!-- section: result -->
### 結果代表什麼

「OLLAMA AI RESPONSE」顯示 AI 的提示。「ON-DEVICE AI ADVISOR」代表沒有連上伺服器，顯示的是內建提示。

<!-- section: next -->
### 下一步

把提示當作參考，並與完整報告對照確認。

<!-- feature: voice-dbmeter -->
## 噪音計（dB）

**選單位置：** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### 功能說明

量測 30 秒內的聲音大小（轉動滾輪可 +30 秒），顯示平均值、最小值、最大值，以及是否聽到人聲。

<!-- section: when -->
### 適用時機

檢查房間是否夠安靜、適合機密談話，或測試麥克風時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。不錄音也不傳送任何內容，只測量音量。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 7. Voice & Mic，選取 2. Acoustic dB Meter，按下滾輪。
2. 觀察即時音量。轉動可 +30 秒；BACK 停止。
3. 閱讀卡片。

![噪音計（dB）：已選取的選單項目](../images/voice-dbmeter-menu.png)

![噪音計（dB）：運作中的執行畫面](../images/voice-dbmeter-run.png)

<!-- section: result -->
### 結果代表什麼

顯示「Average: N dB SPL」以及「Voice / Conversation: ACTIVE」或「Quiet Room」。「Mic returns silence」是麥克風故障。

現在顯示 "Leq N dB(A) uncal." 以及 Lmin 和 Lmax：整個測量期間聲能的 A 加權平均值。麥克風未經校準，請在測量之間互相比較，而不要與噪音計比較。

<!-- section: next -->
### 下一步

如果談話聲會傳到公共區域，可加裝聲音遮蔽設備或改變開會地點。

<!-- feature: voice-fox -->
## 訊號尋蹤音（獵狐）

**選單位置：** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### 功能說明

開啟一個提示音，Sub-GHz 訊號越強音調越高，帶你走向隱藏的發射器。

<!-- section: when -->
### 適用時機

尋找你在頻譜檢視中看到的發射器時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。只在目前頻段上接收。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 先調好頻段（2. Sub-GHz > 1. Cycle Band）。
2. 開啟 7. Voice & Mic，選取 3. RF Fox-Hunt Tone，按下滾輪開啟。
3. 四處走動；音調越高，代表越接近。
4. 再次選擇該項目即可關閉。

![訊號尋蹤音（獵狐）：已選取的選單項目](../images/voice-fox-menu.png)

<!-- section: result -->
### 結果代表什麼

顯示「RF FOX-HUNT TONE: ON」以及頻段和目前訊號強度。

<!-- section: next -->
### 下一步

找到後，用 2. Sub-GHz > 3. Capture Remote 擷取該訊號。

<!-- feature: voice-bt -->
## 配對藍牙耳機

**選單位置：** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### 功能說明

搜尋藍牙音訊裝置。裝置的晶片只支援低功耗藍牙，所以傳統耳機無法連線，畫面會說明這一點。

<!-- section: when -->
### 適用時機

只在需要確認這項限制時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 7. Voice & Mic，選取 4. Pair BT Headset，按下滾輪。
2. 選擇搜尋那一行：裝置會重新啟動進入藍牙模式（約 10 秒）。接著選任一個耳機行，閱讀訊息。
3. 選擇最後一行離開。

![配對藍牙耳機：已選取的選單項目](../images/voice-bt-menu.png)

<!-- section: result -->
### 結果代表什麼

「BT AUDIO UNAVAILABLE」：請使用內建喇叭。在藍牙模式下訊息也一樣。

<!-- section: next -->
### 下一步

要離開藍牙模式：在 BLE 選單按 BACK、閒置 5 分鐘，或選擇任一 Wi-Fi 或語音項目（例如 5. Voice Commands）；裝置會重新啟動回到一般模式。

<!-- feature: voice-commands -->
## 語音指令

**選單位置：** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### 功能說明

不需網路，在裝置上辨識簡短的英語語音指令：先說「Hi ESP」，再說一個指令，例如「scan network」、「battery status」、「start canary」或「volume up」。指令會開啟與選單相同的畫面。

<!-- section: when -->
### 適用時機

在現場需要空出雙手操作時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。語音在裝置上處理。會變更設定的指令（canary 開/關、音量）會等你轉到 YES 並按下滾輪；語音從不發射訊號。在藍牙模式下語音指令關閉；選擇 5. Voice Commands 會先讓裝置重新啟動回到一般模式。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 7. Voice & Mic，選取 5. Voice Commands，按下滾輪。
2. 說「Hi ESP」，等提示音後說出指令。也可以按下滾輪，不用喚醒詞直接說。
3. 若是會變更設定的指令，請在 15 秒內轉到 YES 並按下滾輪。
4. 按 OK（或長按滾輪）離開。

![語音指令：已選取的選單項目](../images/voice-commands-menu.png)

![語音指令：運作中的執行畫面](../images/voice-commands-run.png)

<!-- section: result -->
### 結果代表什麼

「Heard:」顯示聽到的指令，「Result:」顯示結果。「scan network」會開啟 Wi-Fi 掃描的執行畫面。「Unavailable」代表沒有安裝語音模型。

<!-- section: next -->
### 下一步

開啟 6. Wake Word On/Off，就能不進入此畫面也使用語音。

<!-- feature: voice-wake -->
## 開啟或關閉喚醒詞

**選單位置：** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### 功能說明

開啟或關閉在背景監聽「Hi ESP」。開啟後，在主選單也能使用語音指令，而且重新啟動後設定仍會保留。

<!-- section: when -->
### 適用時機

希望隨時都能用語音控制時。

<!-- section: safe -->
### 是否安全合法？

**不發射訊號。** 是的。會多耗一些電量。其他麥克風功能執行時會暫停它。使用任何發射功能之前，請先閱讀 [docs/LEGAL.md](../../LEGAL.md)（第 3 節）的規定。

<!-- section: steps -->
### 操作步驟

1. 開啟 7. Voice & Mic，選取 6. Wake Word On/Off，按下滾輪。
2. 閱讀卡片（WAKE WORD: ON 或 OFF）。

![開啟或關閉喚醒詞：已選取的選單項目](../images/voice-wake-menu.png)

<!-- section: result -->
### 結果代表什麼

ON：隨時說「Hi ESP」再說指令。OFF：麥克風被釋放。在藍牙模式下喚醒詞一律關閉；裝置重新啟動回到一般模式後會恢復。

<!-- section: next -->
### 下一步

不需要時請關閉，以節省電量。

---

本指南是 Axoltek 的一部分，與其他文件一樣以 Apache-2.0 授權發布（見 REUSE.toml）。截圖取自處於隱私模式的實際裝置，因此位址、網路名稱和代碼都已遮蔽；所有語言共用同一套截圖。
