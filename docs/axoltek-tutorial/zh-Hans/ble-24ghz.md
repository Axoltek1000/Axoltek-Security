<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 蓝牙（BLE）和 2.4 GHz

[返回指南目录](index.md)

语言：[English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

菜单 4 列出附近的低功耗蓝牙设备，查找追踪器，并检查无线键盘接收器。蓝牙项目会先把设备重启进入蓝牙模式（见[蓝牙模式](getting-started.md)）。

<!-- feature: ble-scan -->
## BLE 设备扫描

**菜单位置：** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### 功能说明

在 15 秒内扫描低功耗蓝牙设备，报告数量、追踪器、疑似读卡器盗刷器（skimmer）和信号最强的设备。

<!-- section: when -->
### 适用场景

想知道周围有哪些蓝牙设备时，例如在会议室里。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 它只监听，但设备名称和地址可能属于个人信息。只保留需要的内容。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 4. BLE & 2.4G，选中 1. BLE Device Scan，按下滚轮。
2. 屏幕显示“Restarting into Bluetooth mode (~10 s)”，设备随即重启。之后顶部栏显示 BT MODE，扫描会自动运行 15 秒（转动可 +15 秒，BACK 停止）。结果在重启后仍会保留，并传到 GUI。
3. 阅读卡片。

![BLE 设备扫描：已选中的菜单项](../images/ble-scan-menu.png)

![BLE 设备扫描：运行中的运行界面](../images/ble-scan-run.png)

<!-- section: result -->
### 结果含义

“BLE devices: N”。橙色显示的追踪器值得留意。截图中的蓝牙设备名称已遮盖。“No BLE advertisers”表示无线电正常但附近没有设备。“The BLE radio did not start”是故障。

<!-- section: next -->
### 下一步

使用 2. Tracker/Skimmer 专门查找追踪器。要退出蓝牙模式：在此菜单按 BACK、让设备闲置 5 分钟，或选择任意 Wi-Fi 或语音项目；设备会重启回到普通模式。

<!-- feature: ble-tracker -->
## 追踪器和盗刷器扫描

**菜单位置：** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### 功能说明

在蓝牙模式下进行 30 秒蓝牙扫描，专门关注已知类型的追踪器（如类似 AirTag 的标签）和疑似盗刷器的设备。

<!-- section: when -->
### 适用场景

怀疑有人在跟踪你，或支付终端被动了手脚时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只监听。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 4. BLE & 2.4G，选中 2. Tracker/Skimmer，按下滚轮。
2. 设备重启进入蓝牙模式后，在 30 秒内慢慢走动；转动可 +30 秒。
3. 阅读卡片。

![追踪器和盗刷器扫描：已选中的菜单项](../images/ble-tracker-menu.png)

<!-- section: result -->
### 结果含义

“Trackers:”显示找到的追踪器类型。一个走到哪里都跟着你的强信号就是警示信号。

<!-- section: next -->
### 下一步

检查你的包和车；如果是盗刷器，请告知终端的所有者。要退出蓝牙模式：在此菜单按 BACK、让设备闲置 5 分钟，或选择任意 Wi-Fi 或语音项目；设备会重启回到普通模式。

<!-- feature: ble-mousejack -->
## nRF24 MouseJack 检查

**菜单位置：** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### 功能说明

扫描许多无线键盘和鼠标使用的 2.4 GHz 信道，查找可能接受注入按键的接收器。

<!-- section: when -->
### 适用场景

检查你自己的无线键盘和鼠标时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 它只接收。只测试你自己的键盘和鼠标。此功能需要可选的 nRF24 模块。它不需要蓝牙模式。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 4. BLE & 2.4G，选中 3. nRF24 MouseJack，按下滚轮。
2. 扫描期间在附近使用键盘或鼠标。
3. 阅读卡片。

![nRF24 MouseJack 检查：已选中的菜单项](../images/ble-mousejack-menu.png)

<!-- section: result -->
### 结果含义

“RISK: HID Dongle Candidate!”表示发现了可能存在漏洞的接收器。带有“may not be fitted”的 ERROR 表示这块板子没有 nRF24 模块，因此没有判定。

<!-- section: next -->
### 下一步

更新接收器固件（例如 Logitech Unifying），或换成蓝牙型号。

<!-- feature: ble-badble -->
## BadBLE HID 检查

**菜单位置：** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### 功能说明

扫描附近电脑可能与之配对的蓝牙键盘和其他输入设备，持续 20 秒（转动可 +10 秒）。

<!-- section: when -->
### 适用场景

检查你的电脑是否会与陌生蓝牙键盘配对时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 在此固件中它只做扫描。由于它属于按键测试一类，GUI 仍会要求输入确认。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 4. BLE & 2.4G，选中 4. BadBLE HID Test，按下滚轮。设备会重启进入蓝牙模式，并回到这一行，显示“BT MODE READY / Not started automatically. / Press the wheel on it”：它绝不会自动开始，需要再按一次滚轮才会运行。
2. 阅读卡片。

![BadBLE HID 检查：已选中的菜单项](../images/ble-badble-menu.png)

<!-- section: result -->
### 结果含义

“WARN: Open BLE HID in range”表示附近有蓝牙输入设备在广播。“PASS: No Rogue BLE HID Found”是好结果。

<!-- section: next -->
### 下一步

确保你的电脑只在用户批准后才与蓝牙设备配对。要退出蓝牙模式：在此菜单按 BACK、让设备闲置 5 分钟，或选择任意 Wi-Fi 或语音项目；设备会重启回到普通模式。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
