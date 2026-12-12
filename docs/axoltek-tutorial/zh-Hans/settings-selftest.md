<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 设置和硬件自检

[返回指南目录](index.md)

语言：[English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

菜单 9 包含设备设置。在主菜单中选中 Settings 时按 OK，可直接打开这个列表。

<!-- feature: settings-wifi -->
## 连接 Wi-Fi

**菜单位置：** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### 功能说明

搜索网络，让你选择一个并用滚轮输入密码，然后保存。

<!-- section: when -->
### 适用场景

使用网络工具、NTP 校时、网络电台或 Ollama 之前。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。密码保存在设备上，绝不会出现在截图中。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 1. Connect Local WiFi，按下滚轮。
2. 转到你的网络并按下滚轮。
3. 输入密码：转到每个字符并按下滚轮。按 OK（或选择 [SAVE]）保存。

![连接 Wi-Fi: 已选中的菜单项](../images/settings-wifi-menu.png)

<!-- section: result -->
### 结果含义

设备连上网络，状态栏显示已连接。你也可以从 GUI 发送 Wi-Fi 信息。

<!-- section: next -->
### 下一步

设置时区（7. Time Zone），让时钟自动同步。

<!-- feature: settings-ai -->
## AI 连接（Ollama 主机、API 密钥、服务商）

**菜单位置：** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### 功能说明

2. Set Ollama IP/Host 和 3. Set LLM API Key 用滚轮输入。10. Add LLM / Voice 说明云端服务商需在 GUI 中添加。

<!-- section: when -->
### 适用场景

使用 AI 提示或语音服务商时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。密钥保存在设备上，不会出现在截图中。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 2. Set Ollama IP/Host，按下滚轮。
2. 输入地址和端口（例如 192.168.x.x:11434，换成你的服务器地址），按 OK 保存。
3. 密钥可用 3. Set LLM API Key 以同样方式输入，或粘贴到 GUI 中。

![AI 连接（Ollama 主机、API 密钥、服务商）：已选中的菜单项](../images/settings-ai-menu.png)

<!-- section: result -->
### 结果含义

保存的值供 7. Voice & Mic > 1. Ask Ollama Voice 使用。

<!-- section: next -->
### 下一步

用 1. Ask Ollama Voice 测试一下。

<!-- feature: settings-pairing -->
## GUI 配对代码

**菜单位置：** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### 功能说明

显示 GUI 通过 Wi-Fi 配对所需的 6 位代码，也可以生成新代码。

<!-- section: when -->
### 适用场景

通过 Wi-Fi 热点配对时，或要断开知道旧代码的电脑时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。生成新代码也会结束所有现有的 Wi-Fi 会话。此界面永远不会被截取为图片。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 4. GUI Pairing Code，按下滚轮。
2. 在 GUI 中输入该代码。
3. 如需新代码，转到 New PIN 并按下滚轮。按 BACK 退出。

![GUI 配对代码：已选中的菜单项](../images/settings-pairing-menu.png)

<!-- section: result -->
### 结果含义

GUI 显示设备已配对。

<!-- section: next -->
### 下一步

另见“入门”中的“与 GUI 配对”。

<!-- feature: settings-bt -->
## 配对蓝牙音频或麦克风

**菜单位置：** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### 功能说明

与 Voice & Mic > 4 相同的蓝牙音频界面：此芯片不支持传统蓝牙音频。其搜索会把设备重启进入蓝牙模式（约 10 秒）。

<!-- section: when -->
### 适用场景

仅在需要确认这一限制时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 5. Pair BT Audio/Mic，按下滚轮。
2. 阅读提示信息，选择最后一行退出。

![配对蓝牙音频或麦克风：已选中的菜单项](../images/settings-bt-menu.png)

<!-- section: result -->
### 结果含义

“BT AUDIO UNAVAILABLE”。

<!-- section: next -->
### 下一步

使用内置扬声器和麦克风。要退出蓝牙模式：在 BLE 菜单按 BACK、闲置 5 分钟，或选择任意 Wi-Fi 或语音项目。

<!-- feature: settings-clock -->
## 时钟、计时器和时区

**菜单位置：** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### 功能说明

6. Set Clock & Timer 设置星期、时间和倒计时器（关闭、5、15、30 或 60 分钟）。7. Time Zone 选择你的时区，并通过 Wi-Fi 同步时间。

<!-- section: when -->
### 适用场景

首次使用后，或时钟不准时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 7. Time Zone 并按下滚轮；转到你的时区再按下滚轮。
2. 手动设置时间请打开 6. Set Clock & Timer：转到某个字段，按下进入编辑，转动修改，再按一次。
3. 选择 Save & Exit（或按 OK）保存。

![时钟、计时器和时区：已选中的菜单项](../images/settings-clock-menu.png)

<!-- section: result -->
### 结果含义

有 Wi-Fi 时显示“TIME ZONE SET”和“Synced”；否则只保存时区，稍后再同步。

没有网络时间？在设备通过 USB 线缆连接时，打开 GUI 中的“Home Assist 基础（存储、时钟、发射地区）”面板，点击“用这台电脑同步设备时钟”：设备会采用电脑的时钟（“已用这台电脑设置设备时钟。”）。

<!-- section: next -->
### 下一步

无需其他操作；日志和检查点现在都带有正确的时间。

<!-- feature: settings-radio -->
## 网络电台和设备音量

**菜单位置：** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### 功能说明

8. Internet Radio 通过内置扬声器播放电台（需要 Wi-Fi）。9. Device Volume 设置提示音、语音和电台的音量。

<!-- section: when -->
### 适用场景

想播放背景音，或调大调小提示音时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 9. Device Volume，按下滚轮，转动设定音量，再按下滚轮保存。
2. 播放电台请打开 8. Internet Radio，转到某个电台并按下滚轮；选择 Stop 停止。按 OK 可调高音量。

![网络电台和设备音量：已选中的菜单项](../images/settings-radio-menu.png)

<!-- section: result -->
### 结果含义

显示“VOLUME SAVED”和音量级别（0-21）。“RADIO START FAILED”表示没有 Wi-Fi 或无法连接电台。

<!-- section: next -->
### 下一步

无需其他操作。

<!-- feature: settings-display -->
## 屏幕旋转和亮度

**菜单位置：** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### 功能说明

11. Rotate Screen 180 把屏幕上下翻转。12. Brightness/Stealth 依次切换 100%、65%、35% 和 Stealth（关闭 LED 灯环）。

<!-- section: when -->
### 适用场景

左手使用时，或需要保持低调时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 11. Rotate Screen 180 或 12. Brightness/Stealth，按下滚轮。
2. 再按一次可继续切换。

![屏幕旋转和亮度：已选中的菜单项](../images/settings-display-menu.png)

<!-- section: result -->
### 结果含义

卡片会确认新的模式；设置会被保存，重启后依然有效。

<!-- section: next -->
### 下一步

无需其他操作。

<!-- feature: settings-clear -->
## 清除捕获

**菜单位置：** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### 功能说明

清除所有已保存的遥控器、NFC 标签和巡查记录，包括保存在设备家用存储中的副本。Wi-Fi 和 AI 设置会保留。

<!-- section: when -->
### 适用场景

测试结束后，确保设备上不留下捕获的信号。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它会先询问，默认选中 NO。（在已保存列表中，[Clear All Remotes] 也会先询问“Delete all N remotes?”；[Clear Saved NFC Tags] 行不会询问，会立即清除。）使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 13. Clear Captures，按下滚轮。
2. 转到 YES 并按下滚轮即可清除，或在 NO 上按下滚轮取消。

![清除捕获：已选中的菜单项](../images/settings-clear-menu.png)

<!-- section: result -->
### 结果含义

“CAPTURE VAULT CLEARED!”：已保存的列表已清空。“VAULT NOT FULLY CLEARED”表示无法删除家用存储中的副本；恢复出厂设置（Factory Reset）会将其清除。

<!-- section: next -->
### 下一步

清除之前，先把需要的发现项写入报告。

<!-- feature: settings-protected -->
## 恢复出厂设置和关机

**菜单位置：** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### 功能说明

14. Factory Reset 会清除所有设置、密钥、配对代码和捕获，并重启设备。15. Power Off Device 会关机。

<!-- section: when -->
### 适用场景

把设备交给别人之前（恢复出厂），或想省电时（关机）。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 两者都受保护：只能在设备本身上选择，绝不能通过电脑或语音执行。恢复出厂会先询问，默认选中 NO。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 14. Factory Reset 或 15. Power Off Device。
2. 按下滚轮。如果是恢复出厂，转到 YES 并按下滚轮确认。

![恢复出厂设置和关机：已选中的菜单项](../images/settings-protected-menu.png)

<!-- section: result -->
### 结果含义

恢复出厂后，设备会以默认设置和新的配对代码重新启动。

<!-- section: next -->
### 下一步

重新与 GUI 配对，并设置 Wi-Fi 和时区。

<!-- feature: settings-selftest -->
## 硬件自检

**菜单位置：** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### 功能说明

检查 9 个部件：Sub-GHz 无线电 CC1101（芯片 ID 和实时噪声测试）、PN532 NFC 读卡器、红外接收器、2.4 GHz nRF24 模块、MicroSD 卡、麦克风、扬声器回环、内部 RAM 和 BLE 无线电。每个部件都会显示 PASS 或 FAIL 以及修复方法。红外一项还会检查用于红外捕获和重放的计时硬件能否启动。

<!-- section: when -->
### 适用场景

现场检查之前、设备摔落之后，或扫描报告故障、总是什么都找不到时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只读取硬件，从不发射。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 9. Settings，选中 16. Hardware Self-Test，按下滚轮。
2. 等待最多约 20 秒，让每个部件完成检查；也可能提前结束。GUI 始终保持响应，也可以在蓝牙模式下运行自检。
3. 阅读摘要卡片。在 GUI 中，“硬件自检”面板会显示每一行。

![硬件自检：已选中的菜单项](../images/settings-selftest-menu.png)

![硬件自检：运行中的运行界面](../images/settings-selftest-run.png)

![硬件自检：汇总卡片](../images/settings-selftest-done.png)

<!-- section: result -->
### 结果含义

“SELF-TEST: N/M OK”，其中 M 是实际检查的部件数（跳过的 BLE 一行不计入）。每个失败的部件都会附带修复方法，例如“Reseat the CC1101 module”，nRF24 则为“Module not fitted on this board revision”。

自检现在会播放一声短促的 1 kHz 提示音并用麦克风监听，并向 NFC 读卡器查询固件版本。静音的扬声器会显示为 "not tested"，而不是通过。

BLE 一行：在普通模式下不会探测 BLE 无线电。这一行会报告开机以来最近一次进入蓝牙模式时的结果，或显示“Not checked: BLE runs in BT mode only”（表示跳过，不是失败）。修复方法：运行一次 BLE 扫描（设备会重启进入蓝牙模式），然后在该模式下运行自检。

MicroSD 一行：未插卡时显示 FAIL 及修复方法。如果你没有卡，这是正常的；它只影响 USB SD 驱动器和日志记录。

<!-- section: next -->
### 下一步

在修好失败的部件之前，不要相信依赖它们的扫描结果。缺少 nRF24 只影响 MouseJack 检查。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
