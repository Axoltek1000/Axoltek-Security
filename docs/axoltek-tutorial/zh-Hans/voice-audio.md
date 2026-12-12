<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 语音和音频

[返回指南目录](index.md)

语言：[English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

菜单 7 涵盖麦克风、扬声器、离线语音命令和 AI 助手。

<!-- feature: voice-ollama -->
## 询问 Ollama（AI 提示）

**菜单位置：** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### 功能说明

把最近扫描的简短摘要发送到你本地的 Ollama AI 服务器，并显示一行安全提示。如果没有 Wi-Fi 或 Ollama，则显示内置提示。

<!-- section: when -->
### 适用场景

扫描之后，想要一个通俗易懂的快速提示时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。只发送数量和频率，而且只发送到你设置的 Ollama 地址。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先设置服务器：9. Settings > 2. Set Ollama IP/Host，并连接 Wi-Fi。
2. 打开 7. Voice & Mic，选中 1. Ask Ollama Voice，按下滚轮。
3. 等待最多 60 秒（此时间无法延长），然后阅读卡片。在此期间 GUI 保持响应。

![询问 Ollama（AI 提示）：已选中的菜单项](../images/voice-ollama-menu.png)

<!-- section: result -->
### 结果含义

“OLLAMA AI RESPONSE”显示 AI 的提示。“ON-DEVICE AI ADVISOR”表示没有连上服务器，显示的是内置提示。

<!-- section: next -->
### 下一步

把提示当作参考，并与完整报告对照核实。

<!-- feature: voice-dbmeter -->
## 声级计（dB）

**菜单位置：** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### 功能说明

测量 30 秒内的声音大小（转动滚轮可 +30 秒），显示平均值、最小值、最大值，以及是否听到人声。

<!-- section: when -->
### 适用场景

检查房间是否足够安静、适合保密谈话，或测试麦克风时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。不录音也不发送任何内容，只测量音量。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 7. Voice & Mic，选中 2. Acoustic dB Meter，按下滚轮。
2. 观察实时音量。转动可 +30 秒；BACK 停止。
3. 阅读卡片。

![声级计（dB）：已选中的菜单项](../images/voice-dbmeter-menu.png)

![声级计（dB）：运行中的运行界面](../images/voice-dbmeter-run.png)

<!-- section: result -->
### 结果含义

显示“Average: N dB SPL”以及“Voice / Conversation: ACTIVE”或“Quiet Room”。“Mic returns silence”是麦克风故障。

现在显示 "Leq N dB(A) uncal." 以及 Lmin 和 Lmax：整个测量期间声能的 A 计权平均值。麦克风未经校准，请在测量之间相互比较，而不要与声级计比较。

<!-- section: next -->
### 下一步

如果谈话声能传到公共区域，可以加装声音掩蔽设备或调整会议地点。

<!-- feature: voice-fox -->
## 信号寻踪音（猎狐）

**菜单位置：** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### 功能说明

打开一个提示音，Sub-GHz 信号越强音调越高，帮助你走向隐藏的发射器。

<!-- section: when -->
### 适用场景

寻找你在频谱视图中看到的发射器时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。只在当前频段上接收。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先调好频段（2. Sub-GHz > 1. Cycle Band）。
2. 打开 7. Voice & Mic，选中 3. RF Fox-Hunt Tone，按下滚轮打开。
3. 四处走动；音调越高，离得越近。
4. 再次选择该项即可关闭。

![信号寻踪音（猎狐）：已选中的菜单项](../images/voice-fox-menu.png)

<!-- section: result -->
### 结果含义

显示“RF FOX-HUNT TONE: ON”以及频段和当前信号强度。

<!-- section: next -->
### 下一步

找到后，用 2. Sub-GHz > 3. Capture Remote 捕获该信号。

<!-- feature: voice-bt -->
## 配对蓝牙耳机

**菜单位置：** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### 功能说明

搜索蓝牙音频设备。设备的芯片只支持低功耗蓝牙，所以传统耳机无法连接，屏幕会说明这一点。

<!-- section: when -->
### 适用场景

仅在需要确认这一限制时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 7. Voice & Mic，选中 4. Pair BT Headset，按下滚轮。
2. 选择搜索行：设备会重启进入蓝牙模式（约 10 秒）。然后选择任意一个耳机行，阅读提示信息。
3. 选择最后一行退出。

![配对蓝牙耳机：已选中的菜单项](../images/voice-bt-menu.png)

<!-- section: result -->
### 结果含义

“BT AUDIO UNAVAILABLE”：请使用内置扬声器。在蓝牙模式下提示也一样。

<!-- section: next -->
### 下一步

要退出蓝牙模式：在 BLE 菜单按 BACK、闲置 5 分钟，或选择任意 Wi-Fi 或语音项目（例如 5. Voice Commands）；设备会重启回到普通模式。

<!-- feature: voice-commands -->
## 语音命令

**菜单位置：** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### 功能说明

无需联网，在设备上识别简短的英语语音命令：先说“Hi ESP”，再说一个命令，例如“scan network”、“battery status”、“start canary”或“volume up”。命令会打开与菜单相同的界面。

<!-- section: when -->
### 适用场景

在现场需要解放双手操作时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。语音在设备上处理。会更改设置的命令（canary 开/关、音量）会等待你转到 YES 并按下滚轮；语音从不发射信号。在蓝牙模式下语音命令关闭；选择 5. Voice Commands 会先把设备重启回到普通模式。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 7. Voice & Mic，选中 5. Voice Commands，按下滚轮。
2. 说“Hi ESP”，等提示音后说出命令。也可以按下滚轮，不用唤醒词直接说。
3. 对于会更改设置的命令，在 15 秒内转到 YES 并按下滚轮。
4. 按 OK（或长按滚轮）退出。

![语音命令：已选中的菜单项](../images/voice-commands-menu.png)

![语音命令：运行中的运行界面](../images/voice-commands-run.png)

<!-- section: result -->
### 结果含义

“Heard:”显示听到的命令，“Result:”显示结果。“scan network”会打开 Wi-Fi 扫描的运行界面。“Unavailable”表示没有安装语音模型。

<!-- section: next -->
### 下一步

打开 6. Wake Word On/Off，就能在不进入此界面的情况下使用语音。

<!-- feature: voice-wake -->
## 开启或关闭唤醒词

**菜单位置：** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### 功能说明

开启或关闭后台监听“Hi ESP”。开启后，在主菜单也能使用语音命令，且重启后设置仍然保留。

<!-- section: when -->
### 适用场景

希望随时用语音控制时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它会多耗一些电量。其他麦克风功能运行时会暂停它。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 7. Voice & Mic，选中 6. Wake Word On/Off，按下滚轮。
2. 阅读卡片（WAKE WORD: ON 或 OFF）。

![开启或关闭唤醒词：已选中的菜单项](../images/voice-wake-menu.png)

<!-- section: result -->
### 结果含义

ON：随时说“Hi ESP”再说命令。OFF：麦克风被释放。在蓝牙模式下唤醒词始终关闭；设备重启回到普通模式后会恢复。

<!-- section: next -->
### 下一步

不需要时请关闭，以节省电量。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
