<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 入门

[返回指南目录](index.md)

语言：[English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

操作方法学一次就够了：设备上的每项功能都用同样的方式操作。

<!-- feature: start-controls -->
## 按键、滚轮和 BACK

<!-- section: what -->
### 功能说明

设备有一个可以转动和按下的滚轮，还有一个独立的侧键，屏幕上称它为 OK 或 BACK。转动滚轮移动选中项，按下滚轮打开或启动选中项，BACK 用于返回或停止。

自固件 v2.9.9 起，侧键在每个屏幕上都是返回（BACK）键。BACK 总是后退一步，绝不会发送、保存、删除或回答 YES；删除确认总是先选中 NO。本指南中说“按 OK 返回”或“按 OK 停止”时，指的就是这个侧键。

<!-- section: when -->
### 适用场景

每次不连电脑使用设备时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。在菜单中移动不会自行启动任何功能。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 在主菜单中转动滚轮，选中九个模块之一（1. Wi-Fi 到 9. Settings）。
2. 按下滚轮打开该模块的列表，第一项会被选中。
3. 转动滚轮到想要的项目，然后按下滚轮启动它。
4. 按 BACK 关闭列表，或选择最后一项 [Back to Main]。
5. 快捷方式：在主菜单按 OK 会启动该模块的主要项目（Sub-GHz：3. Capture Remote；Settings：打开列表）。
6. 在任何功能界面中，长按滚轮约一秒即可退出。

![按键、滚轮和 BACK：主菜单](../images/start-controls-home.png)

<!-- section: result -->
### 结果含义

高亮的行表示你当前的位置。功能结束后，会回到启动它的列表。

<!-- section: next -->
### 下一步

阅读下一节关于运行界面的内容，然后试试 Settings > 16. Hardware Self-Test。

<!-- feature: start-runscreen -->
## 运行界面（倒计时、停止、延长时间）

<!-- section: what -->
### 功能说明

每次扫描、捕获或监听都会打开同一个运行界面：功能名称、类似“Listening 00:12/00:30”的倒计时、进度条、实时信息行，以及底部提示。底部提示为“BACK/Click=Stop Turn=+15s”（可增加的时间，因项目而异），无法延长时则为“BACK or Click = Stop”。

每个定时项目都会显示预计时间。扫查类项目（Wi-Fi 扫描、LAN 基线、Show LAN Devices、Net diagnostics、自检）可能在时间到之前就结束，这算作完成，而不是停止。捕获类项目（红外捕获、Sub-GHz 捕获、NFC 读取）一捕获到内容就会停止。运行期间 GUI 保持连接，其 Stop 按钮也可以使用。

<!-- section: when -->
### 适用场景

每当某个功能需要的时间不止一瞬间时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。运行界面本身从不发射信号，也不会替你确认任何操作。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 启动任意扫描，例如 Sub-GHz > 3. Capture Remote。
2. 观察倒计时。将滚轮转动一格，可增加底部提示中显示的时间（例如“Turn=+15s”）。如果底部提示中没有“Turn=”，则无法延长时间。
3. 随时按 BACK 或滚轮即可停止，设备会在瞬间停下。
4. 阅读结束卡片，按滚轮或 OK 继续。

![运行界面（倒计时、停止、延长时间）：运行中的运行界面](../images/start-runscreen-run.png)

<!-- section: result -->
### 结果含义

结束卡片总是以下四种之一。DONE：找到了内容，或扫查提前结束并已完成。NOTHING FOUND：无线电（几乎）全程都在监听，但没有发现任何东西。ERROR：某个部件缺失或不工作，并附原因。STOPPED：你提前停止了，因此结果不完整。

<!-- section: next -->
### 下一步

如果出现 ERROR，请运行 Settings > 16. Hardware Self-Test。如果出现 NOTHING FOUND，请靠近后重试，或监听更长时间。

<!-- feature: start-btmode -->
## 蓝牙模式

<!-- section: what -->
### 功能说明

使用蓝牙时设备需要重启，因为语音和 Wi-Fi 无法与蓝牙同时放进内存。设备会重启进入蓝牙模式（约 10 秒），运行所选的蓝牙项目，并一直停留在该模式，直到你退出。

<!-- section: when -->
### 适用场景

当你选择 4. BLE & 2.4G > 1. BLE Device Scan、2. Tracker/Skimmer 或 4. BadBLE HID Test，7. Voice & Mic > 4. Pair BT Headset，或 9. Settings > 5. Pair BT Audio/Mic 时，或者 GUI 运行自检的 BLE 部分时，都会自动切换。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。切换模式只是一次重启；不会发送任何信号，也不会启动你没有选择的功能。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 选择蓝牙项目，例如 4. BLE & 2.4G > 1. BLE Device Scan。
2. 屏幕显示“Restarting into Bluetooth mode (~10 s)”，设备随即重启。
3. 顶部栏现在显示 BT MODE，扫描自动开始。BadBLE 是例外：它停在自己那一行，显示“BT MODE READY / Not started automatically. / Press the wheel on it”，需要你自己按下滚轮。
4. 要退出，在 BLE 菜单按 BACK（或在那里选择 [Back to Main]）、让设备闲置 5 分钟，或选择一个 Wi-Fi 或语音项目。设备会重启回到普通模式（约 10 秒）。

![蓝牙模式：重启卡片](../images/start-btmode-restart.png)

![蓝牙模式：顶部显示 BT MODE 的 BLE 菜单](../images/start-btmode-header.png)

<!-- section: result -->
### 结果含义

结果在重启后仍会保留，并传到 GUI 和报告中。在蓝牙模式下，唤醒词和语音命令关闭，Wi-Fi 也可能关闭，因此请用 USB 线连接 GUI。“BT MODE FAILED”表示蓝牙连续两次启动失败，设备已回到普通模式。

<!-- section: next -->
### 下一步

要检查蓝牙无线电本身，请在设备处于蓝牙模式时运行 Settings > 16. Hardware Self-Test。

<!-- feature: start-pairing -->
## 与 GUI 配对

**菜单位置：** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### 功能说明

把你电脑上的 Axoltek 平台 GUI 与设备连接起来，让 Wireless 标签页可以显示实时运行、启动扫描并读取结果。

<!-- section: when -->
### 适用场景

第一次在电脑上使用设备时，或恢复出厂设置之后。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。通过 USB 线时，GUI 无需代码即可配对。通过 Wi-Fi 时需要设备上显示的 6 位代码，输错的代码会被锁定。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 用 USB 线把设备连接到电脑。
2. 在 GUI 中打开 Wireless 标签页，选择配对模式 Auto（或 USB Serial），然后点击 Verify & Pair。
3. 没有线缆时：把电脑连接到设备的 Wi-Fi 热点 Axoltek-Field-Pair，在 GUI 中选择该模式，然后在设备上打开 9. Settings > 4. GUI Pairing Code，把 6 位代码输入 GUI。
4. 按设备上的 BACK 关闭代码界面。

![与 GUI 配对：已选中的菜单项](../images/start-pairing-menu.png)

<!-- section: result -->
### 结果含义

GUI 会显示设备已配对，并开始显示它的屏幕和状态。从 GUI 进行更改（例如启用网络陷阱或启动运行）需要 USB 线。

设备因进入或退出蓝牙模式而重启后，通过 USB 连接的 GUI 会自动重新配对；通过 Wi-Fi 连接时会再次要求输入配对代码。

隐私模式可在 GUI 或通过 USB 线打开，用于截图；它会遮盖配对代码、地址（192.168.x.x）、网络名称（WiFi-01）、硬件地址、NFC 卡号、蓝牙名称和时钟。它在蓝牙模式重启后仍然有效，但设备关机后会关闭。

<!-- section: next -->
### 下一步

打开 GUI 中的“实时运行、自检与捕获分析”卡片跟踪运行情况，点击其中的“设备指南”按钮即可打开本指南。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
