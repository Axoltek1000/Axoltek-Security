<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB 和 USB 工具

[返回指南目录](index.md)

语言：[English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

菜单 6 包含 USB 安全检查清单，以及与电脑共享 SD 卡的工具。

<!-- feature: usb-hidcards -->
## USB 安全检查卡片

**菜单位置：** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### 功能说明

第 1 到 4 项（Safe HID Verify、Run DuckyScript、Check USB Lockout、Reset HID State）会显示一张关于 USB 键盘攻击的检查卡片：确认你的电脑在锁定时会阻止陌生 USB 键盘。在此固件中它们不会输入任何内容。

<!-- section: when -->
### 适用场景

审查 USB 设备策略时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 它们只显示一张卡片。由于属于按键测试一类，GUI 会要求输入确认。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 6. BadUSB HID，选中第 1-4 项之一，按下滚轮。
2. 阅读卡片并按下滚轮。

![USB 安全检查卡片：已选中的菜单项](../images/usb-hidcards-menu.png)

<!-- section: result -->
### 结果含义

卡片会说明检查项目（例如“Win+R Lock-Screen Check”）以及需要确认的策略。

卡片标题为 "GUIDANCE ONLY - not tested"：没有向任何电脑发送内容，因此它只是检查清单，从不代表通过。

<!-- section: next -->
### 下一步

检查你电脑上的 USB 设备控制策略。

<!-- feature: usb-sddrive -->
## USB SD 驱动器（USB 测试会话）

**菜单位置：** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### 功能说明

启动一次 USB 测试会话：电脑会把设备的 SD 卡识别为 U 盘（只读或读写）。需要插入 MicroSD 卡；没有卡时会话无法启动（请查看 Settings > 16. Hardware Self-Test 中的 MicroSD 一行）。会话期间 GUI 的 USB 连接会断开，结束后设备会重启。

<!-- section: when -->
### 适用场景

不用 GUI、直接从 SD 卡复制捕获或日志时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 它会改变 USB 连接，因此需要实际按住滚轮 2 秒确认，且绝不会从电脑启动。读写模式下，电脑可以修改或删除文件。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 6. BadUSB HID，选中 5. USB SD Drive，按下滚轮。
2. 转到 SD drive read-only（推荐）并按下滚轮。
3. 按住滚轮 2 秒确认（按 OK 取消）。
4. 复制文件后，在设备上结束会话。会话会在 15 分钟后自动结束，设备随后重启。

![USB SD 驱动器（USB 测试会话）：已选中的菜单项](../images/usb-sddrive-menu.png)

<!-- section: result -->
### 结果含义

电脑上会出现一个新驱动器。重启后，设备恢复到正常的 USB 端口。

<!-- section: next -->
### 下一步

重启后重新连接 GUI。

<!-- feature: usb-info -->
## USB 模式和版本

**菜单位置：** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### 功能说明

说明当前运行的是哪个固件版本（默认版或 USB 工具版）以及如何切换。

<!-- section: when -->
### 适用场景

设备没有按预期出现在电脑上时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。仅显示信息。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 6. BadUSB HID，选中 6. USB Mode / Build，按下滚轮。
2. 转动滚轮滚动；按 OK 退出。

![USB 模式和版本：已选中的菜单项](../images/usb-info-menu.png)

![USB 模式和版本：运行中的运行界面](../images/usb-info-run.png)

<!-- section: result -->
### 结果含义

显示“USB MODE: DEFAULT BUILD”或“TOOLS BUILD”，以及恢复步骤。

<!-- section: next -->
### 下一步

从 v2.9.5 起，如果设备用电池运行时你拔下再插上线缆后电脑看不到它，默认版本可能会在几秒内自动重新连接到电脑（这一点尚未在硬件上确认）。如果电脑仍然看不到设备，请拔下再重新插上，或在插线时按住滚轮进入恢复模式。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
