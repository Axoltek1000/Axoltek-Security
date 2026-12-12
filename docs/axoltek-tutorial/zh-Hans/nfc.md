<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# NFC 卡片和标签（13.56 MHz）

[返回指南目录](index.md)

语言：[English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

菜单 3 读取贴在设备背面的门禁卡、交通卡和标签，并告诉你它们有多容易被克隆。

<!-- feature: nfc-capture -->
## 捕获 NFC 卡

**菜单位置：** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### 功能说明

最多用 15 秒寻找 13.56 MHz 卡片，读取其 ID 和类型（MIFARE Classic、DESFire EV1/EV2/EV3、NTAG 等），并连同安全判定一起保存（8 个槽位）。一读到卡片就停止；转动滚轮可 +15 秒。读卡器只支持 13.56 MHz 的卡片和标签（MIFARE、DESFire、NTAG、ISO 14443），不支持 125 kHz 的感应卡或钥匙扣。

<!-- section: when -->
### 适用场景

检查你自己的门禁卡或交通卡有多安全时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 只读取。只读取你自己的卡。绝不要复制工作证。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 3. NFC，选中 1. Capture NFC Badge，按下滚轮。
2. 把卡片平放在设备背面。如果没有找到，把卡片沿背面和边缘慢慢移动。
3. 阅读出现的卡片，按滚轮或 OK。

![捕获 NFC 卡：已选中的菜单项](../images/nfc-capture-menu.png)

![捕获 NFC 卡：运行中的运行界面](../images/nfc-capture-run.png)

<!-- section: result -->
### 结果含义

会显示 UID 和类型。在 GUI 的分析列表中：CLONEABLE 或 DEFAULT-KEYS 为 High（卡片可被复制），没有默认密钥的 MIFARE Classic 为 Medium，DESFire EV2/EV3 为 HARDENED（Low）。“PN532 not detected”是读卡器故障，而不是空结果。等满 15 秒后出现“NOTHING FOUND”并不是故障：范围内没有 13.56 MHz 卡片。卡片会说明原因：“Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges.” 许多楼宇门禁扣和较旧的感应卡是 125 kHz，这个硬件完全无法读取；请用手机的 NFC 读取功能确认卡片类型。截图中的卡号（UID）已遮盖。

<!-- section: next -->
### 下一步

接着运行 2. MIFARE Key Audit。如果是 High，请计划改用 DESFire EV2/EV3 卡。

<!-- feature: nfc-keyaudit -->
## MIFARE 密钥审计

**菜单位置：** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### 功能说明

在最近捕获的卡上尝试众所周知的出厂默认密钥。

<!-- section: when -->
### 适用场景

捕获 MIFARE Classic 卡之后。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 只读取你自己的卡。密钥本身从不发送到电脑，也不会写进报告。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先捕获卡片（1. Capture NFC Badge）。
2. 打开 3. NFC，选中 2. MIFARE Key Audit，按下滚轮。
3. 把卡片保持在设备背面，直到结果卡片出现。如需更多时间，转动滚轮 +15 秒。

![MIFARE 密钥审计：已选中的菜单项](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### 结果含义

红色的“MIFARE KEY VULNERABLE!”表示卡片仍在使用出厂密钥，可以被读取和复制。“Default Keys Rejected”是好结果。STOPPED 或读卡器故障不会给出判定。

拒绝时的卡片现在显示 "KeyA sector-0 only: 4/4 rejected"。只用 4 个出厂密钥测试了扇区 0 的密钥 A，因此不能证明所有扇区都安全。

<!-- section: next -->
### 下一步

请卡片供应商更换密钥，或改用 DESFire EV2/EV3。

<!-- feature: nfc-saved -->
## 已保存标签：模拟或克隆

**菜单位置：** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### 功能说明

列出已捕获的卡片。选择一张后，设备会冒充这张卡 4 秒；列表后面的一行会把第一张已保存的卡写入空白卡。

<!-- section: when -->
### 适用场景

在你自己的读卡器上测试它是否接受复制的卡号时。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 它会作用于其他设备（卡模拟和写卡）。只用于你自己的读卡器和卡片。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 3. NFC，选中 3. Saved Tags / Play，按下滚轮。
2. 转到一个已保存的标签并按下滚轮，然后在 4 秒内把设备背面贴近你的读卡器。
3. 要克隆，选择标签后面的一行，并把空白卡或“魔术卡”贴在背面。
4. 选择最后一行退出。注意：[Clear Saved NFC Tags] 会一次性删除所有已保存的标签，且不会确认。

![已保存标签：模拟或克隆：已选中的菜单项](../images/nfc-saved-menu.png)

<!-- section: result -->
### 结果含义

“NFC READER POLLED!”表示读卡器与设备进行了通信。如果你的门或读卡器接受了它，说明该系统只信任卡号。“NFC TAGS CLEARED”表示清除行已清空列表。

<!-- section: next -->
### 下一步

记录一个 High 发现项，并计划使用更安全的卡（DESFire EV2/EV3）和更好的读卡器设置。

<!-- feature: nfc-reset -->
## 重置 PN532 总线

**菜单位置：** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### 功能说明

重新建立与 NFC 读卡器和电池电量计的连接。

<!-- section: when -->
### 适用场景

NFC 读取提示缺少读卡器或反复失败时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只重新建立连接。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 3. NFC，选中 4. Reset PN532 Bus，按下滚轮。
2. 阅读卡片并按下滚轮。

![重置 PN532 总线：已选中的菜单项](../images/nfc-reset-menu.png)

<!-- section: result -->
### 结果含义

“PN532 (0x24): ONLINE”表示读卡器已恢复。STANDBY 表示它仍然没有响应。

<!-- section: next -->
### 下一步

如果仍为 STANDBY，请重新插好模块并运行 Settings > 16. Hardware Self-Test。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
