<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek 设备指南

语言：[English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

本指南用通俗的语言介绍 Axoltek 手持设备（运行 Axoltek OS 的 LilyGO T-Embed CC1101 Plus）的每一项功能。每项功能都包含相同的六个部分：功能说明、适用场景、是否安全合法、具体按键操作、结果含义和下一步。

## 开始之前

- 只测试属于你自己、或你已获得书面许可的设备、网络和卡片。
- 标有“会发射信号”的功能会发出无线电、红外或 Wi-Fi 信号，这些都受法规管理。发射地区默认锁定为新西兰：在那里 315 MHz 和 868 MHz 会被拒绝。更改地区需要 USB 线缆、在 GUI 中输入地区名称，并在设备上按下滚轮。
- 每次发射都会按电器类型检查：取暖器在其自己的遥控器页面之外只能被关闭（OFF）；大门、车库门、警报器、门锁和车辆会被拒绝。设备不提供你不在设备旁时的发射（无人值守或定时发射）。
- 已保存的遥控器、NFC 标签和家用遥控器都保存在设备的家用存储中。如果设备没有网络时间，请从 GUI 设置时钟（使用电脑的时钟）。
- 请先阅读[入门](getting-started.md)：它介绍滚轮、BACK 键以及所有扫描都会用到的运行界面。
- 蓝牙项目会把设备重启进入蓝牙模式（约 10 秒；顶部栏显示 BT MODE，唤醒词关闭）。在 BLE 菜单按 BACK、闲置 5 分钟，或选择 Wi-Fi 或语音项目即可退出。见[蓝牙模式](getting-started.md)。
- 如果扫描什么都没找到或提示“无线电故障”，请运行 Settings > 16. Hardware Self-Test。

## 页面

1. [入门](getting-started.md)：按键、滚轮、BACK、运行界面、蓝牙模式以及与 GUI 配对。
2. [Wi-Fi 和网络工具](wifi-network.md)：Wi-Fi 扫描、流量监听、强制门户测试和网络工具。
3. [Sub-GHz 无线电（遥控器）](sub-ghz.md)：遥控器：捕获、区分固定码与滚动码、重放、频谱。
4. [NFC 卡片和标签（13.56 MHz）](nfc.md)：门禁卡和标签：读取、检查密钥、模拟。
5. [蓝牙（BLE）和 2.4 GHz](ble-24ghz.md)：蓝牙设备、追踪器和 2.4 GHz 键盘接收器。
6. [红外](infrared.md)：电视、投影仪和家用遥控器：捕获、重放、Find my code、学习你自己的遥控器、导入文件、通用关机。
7. [BadUSB 和 USB 工具](badusb-usb.md)：USB 检查卡片、USB 测试会话和 USB 版本信息。
8. [语音和音频](voice-audio.md)：语音命令、唤醒词、声级计和 AI 提示。
9. [引导式现场巡查](field-walk.md)：在场地内依次经过五个检查点的巡查。
10. [设置和硬件自检](settings-selftest.md)：Wi-Fi、AI、配对、时钟、声音、显示、重置和硬件自检。
11. [作战室（给做决定的人）](war-room.md)：写给两位审批人，不需要懂电脑：手机通知、如何阅读卡片、同意、拒绝还是等待，以及撤销。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。

Axoltek 手持设备及其固件为专有产品，不包含在本仓库中。固件未公开，也不受 Apache License 2.0 约束。
