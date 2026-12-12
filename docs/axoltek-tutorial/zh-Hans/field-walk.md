<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 引导式现场巡查

[返回指南目录](index.md)

语言：[English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

菜单 8 在你巡视场地时，于五个检查点记录无线信号读数。

<!-- feature: walk-checkpoints -->
## 记录检查点并前往下一个

**菜单位置：** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### 功能说明

一个五步巡查（街道边界、前台、工位、大门/车库、机房）。记录检查点时，会保存该处的 Wi-Fi 和 Sub-GHz 信号强度。

<!-- section: when -->
### 适用场景

巡视场地时，查看信号会泄露到多远。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只记录信号强度。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 走到显示为当前的检查点（从 1. Street Boundary 开始）。
2. 打开 8. Field Walk，选中 1. Mark Checkpoint，按下滚轮。
3. 测量需要 5 秒（转动可 +5 秒）。阅读卡片，上面会显示下一个检查点。用 2. Next Checkpoint 可跳过一个。在蓝牙模式下，Mark Checkpoint 需要 Wi-Fi，因此设备会先重启回到普通模式。

![记录检查点并前往下一个：已选中的菜单项](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### 结果含义

显示“CHECKPOINT LOGGED!”以及 Wi-Fi 峰值和 Sub-GHz 强度。街道边界处 Wi-Fi 很强，说明在外面也能收到你的网络。

Wi-Fi 数值是在该位置实时测量 5 秒得到的某个接入点的最强读数：即 Wi-Fi 扫描中选中的网络，否则为列表第一个。"Target AP not heard here" 表示在此检查点没有收到它。

<!-- section: next -->
### 下一步

记录全部五个检查点，然后查看 4. Walk Summary。

<!-- feature: walk-summary -->
## 巡查摘要和重置

**菜单位置：** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### 功能说明

显示已完成的检查点数量和关键读数。3. Reset Walk Log 会清除全部五个检查点，以便重新开始。

<!-- section: when -->
### 适用场景

巡查结束时，或开始新巡查之前。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 8. Field Walk，选中 4. Walk Summary，按下滚轮。
2. 如需重新开始，改为选择 3. Reset Walk Log。

![巡查摘要和重置：已选中的菜单项](../images/walk-summary-menu.png)

<!-- section: result -->
### 结果含义

显示“Completed: N of 5 Checkpoints”以及街道 Wi-Fi 和大门 Sub-GHz 读数。GUI 会读取同一份记录用于第 13 域报告。

<!-- section: next -->
### 下一步

从 GUI 写入无线发现项。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
