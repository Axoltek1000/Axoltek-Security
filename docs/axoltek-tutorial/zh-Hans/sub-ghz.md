<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sub-GHz 无线电（遥控器）

[返回指南目录](index.md)

语言：[English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

菜单 2 处理大门、车库、报警器和插座等使用的无线遥控器（315、433.92、868 和 915 MHz），并能告诉你遥控器是否容易被复制。

<!-- feature: subghz-band -->
## 切换频段

**菜单位置：** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### 功能说明

把 Sub-GHz 无线电切换到下一个频段：433.92、315、868.35 和 915 MHz，并显示该频段的噪声水平。

<!-- section: when -->
### 适用场景

在捕获使用其他频段的遥控器之前。在新西兰和澳大利亚，大多数遥控器使用 433.92 MHz。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只调谐接收机。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 2. Sub-GHz，选中 1. Cycle Band (NZ/AU)，按下滚轮。
2. 重复操作，直到卡片显示你想要的频段。
3. 按滚轮或 OK 关闭卡片。

![切换频段：已选中的菜单项](../images/subghz-band-menu.png)

<!-- section: result -->
### 结果含义

“Live Noise Floor”约为 -100 dBm 表示频段安静。红色的“RADIO FAULT: CC1101 missing”表示无线电模块不工作。

噪声底以四次稳定读数的范围显示（"Noise floor A..B dBm (4x)"）。"RSSI floor stuck" 表示射频并未真正接收：请运行自检。

<!-- section: next -->
### 下一步

不确定频段？一边按遥控器一边使用 2. Freq Hopper Sweep。

<!-- feature: subghz-hopper -->
## 跳频扫描

**菜单位置：** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### 功能说明

依次在 315、433.92、868 和 915 MHz 上监听（每个频段 1 秒，共 2 轮，总计 8 秒），并报告最强的信号。

<!-- section: when -->
### 适用场景

要找出遥控器使用的频段时：扫描期间持续按遥控器。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只接收。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 2. Sub-GHz，选中 2. Freq Hopper Sweep，按下滚轮。
2. 扫描期间，在设备附近持续按遥控器按钮。
3. 阅读结束卡片。

![跳频扫描：已选中的菜单项](../images/subghz-hopper-menu.png)

![跳频扫描：运行中的运行界面](../images/subghz-hopper-run.png)

<!-- section: result -->
### 结果含义

“Strongest: X MHz”且峰值高于 -82 dBm，表示在该频率找到了信号。“No carrier”表示没有听到强信号。“CC1101 RSSI floor stuck”是无线电故障，不代表频段安静。

扫描在 4 个频段上各监听 1 秒，共两轮。扫描期间请一直按住遥控器按键：短按一次很容易被漏掉。

<!-- section: next -->
### 下一步

把频段调到最强的频率，然后进行捕获。

<!-- feature: subghz-capture -->
## 捕获遥控器并检查能否被复制

**菜单位置：** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### 功能说明

最多用 30 秒等待无线遥控器同一个按钮的最多 3 次按键（每次按键之间会等你松手，所以一次长按不会被算作两次），比较这些按键，并告诉你遥控器使用的是固定码（容易复制）还是每次按下都会变化的滚动码。只有 FIXED 代码（几次按键完全相同）才会作为可播放条目保存到 8 槽位列表中。ROLLING 或 UNKNOWN 代码只作为证据保存，绝不会被重放。只按一次绝不会被保存为可播放条目。红外遥控器从第一次按键起就会被捕获。

<!-- section: when -->
### 适用场景

检查你自己的大门、车库、报警器或插座遥控器有多安全时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 它只接收。只捕获你自己的遥控器。绝不要捕获或重放汽车钥匙。滚动码遥控器只会被捕获和分类，绝不会被重放。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先设置正确的频段（1. Cycle Band）。
2. 打开 2. Sub-GHz，选中 3. Capture Remote，按下滚轮（或在主菜单选中 Sub-GHz 时按 OK）。
3. 把遥控器靠近设备，按同一个按钮最多 3 次，每次间隔约 1 秒，中间要松手（屏幕显示“Press 1/3”和“Release the button”）。如需更多时间，转动滚轮 +30 秒。
4. 阅读卡片：“FIXED CODE SAVED!”表示已保存为可播放条目；“EVIDENCE ONLY: ...”（“Kept as evidence only - rolling/unknown: no replay”）表示已记录但绝不会被重放。按下滚轮关闭卡片。
5. 在 GUI 的“捕获分析与发现项”中点击“加载分析”查看判定。GUI 的“判定遥控器（按 3 次）”按钮可在一次运行中完成三次按键。

![捕获遥控器并检查能否被复制：已选中的菜单项](../images/subghz-capture-menu.png)

![捕获遥控器并检查能否被复制：运行中的运行界面](../images/subghz-capture-run.png)

<!-- section: result -->
### 结果含义

FIXED（High）：每次按下都是同一个代码，任何人录下一次就能重放。ROLLING（Low）：代码每次都会变化，能抵御简单重放。UNKNOWN（Info）：几次按键对不上；请靠近天线重新捕获。“1 press: press 2-3 times”表示只听到一次按键：请重新运行并多按几次。“Nothing in 30 s”表示无线电正常，但什么也没听到。ROLLING 和 UNKNOWN 代码只作为证据保存（不保存其原始时序），设备绝不会重放它们。

代码标签说明解码出的内容：“OOK PT2262/EV1527”只用于完整的 24 位或 25 位帧；其他完整的帧显示为“OOK fixed-length (N-bit frame)”；过短或损坏的帧显示为“Unknown OOK (partial N bits)”，并算作 UNKNOWN。

<!-- section: next -->
### 下一步

对于 FIXED 遥控器，请把接收器换成滚动码型号或更新其固件。在 GUI 中使用“写入发现项”把判定写进报告。

<!-- feature: subghz-saved -->
## 已保存的遥控器（重放）

**菜单位置：** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### 功能说明

列出你捕获的遥控器（无线和红外共用一个 8 槽位列表）。选择一个来播放（发送一份干净副本）或删除。只有 FIXED 代码和完整的红外代码可以播放。标有 [?] 的无线条目不能播放：滚动码显示“ROLLING: never replayed”，未经验证的代码（例如旧固件保存的）显示“UNKNOWN: re-capture to verify”。

<!-- section: when -->
### 适用场景

在你自己的设备上证明固定码遥控器可以被复制时。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 会发射信号。只向你自己的设备重放。滚动码和未经验证的遥控器绝不会被重放。发射地区默认锁定为新西兰，设备会拒绝该地区不允许的频段（在新西兰为 315 MHz 和 868 MHz）。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 2. Sub-GHz，选中 4. Saved Remotes (Play)，按下滚轮。
2. 转到一个已保存的遥控器（RF 或 IR，带代码）并按下滚轮：会打开带有 Play、Delete 和 Back 的卡片（不能播放的条目显示“Play (locked)”）。
3. 选择 Play：立即发送一帧。在结果卡片上按下滚轮可回到 Play / Delete / Back 卡片，按 OK 则退出。
4. 要删除单个条目，选择 Delete：“DELETE REMOTE N?”（Click = Yes，OK = No）。[Clear All Remotes] 只有在回答“Delete all N remotes?”（Click = Yes，OK = No）之后，才会删除所有红外和 Sub-GHz 条目。请先记录好你的发现。

![已保存的遥控器（重放）：已选中的菜单项](../images/subghz-saved-menu.png)

<!-- section: result -->
### 结果含义

“SINGLE-FRAME PLAY TX!”表示已发送：一个干净的帧以及遥控器在帧之间留下的间隔，像按住按键一样发送 5 次，并使用捕获时的精确频率。IR 条目会显示可更换载波重发的红外卡片（见“红外”）。“PLAY FAILED”表示没有发送任何内容（例如频段被阻止或无线模块缺失）。“NOT PLAYABLE”加上“Kept as evidence only - rolling/unknown: no replay”表示该条目是滚动码或未经验证的代码：请按 2-3 次重新捕获。“REMOTES CLEARED”表示 Clear All Remotes 已清空整个列表。在 GUI 中，“设备上已保存的遥控器”面板会列出相同的条目，每个条目都有删除按钮（只有可播放的条目才能播放，并且需要输入确认文字）。

<!-- section: next -->
### 下一步

如果你的接收器对副本有反应，请记录为发现项，并计划升级为滚动码。

<!-- feature: subghz-universal -->
## 通用遥控器

**菜单位置：** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### 功能说明

以红外发送 9 个电视和投影仪品牌的电源代码（LG/Vizio、Samsung、Sony、Panasonic、Philips RC5 和 RC6、TCL/Hisense Roku、Toshiba 以及 Epson 投影仪，每个品牌使用自己的协议和载波），再发送一段短的 433.92 MHz 信号，带进度显示和停止。空调、热泵、取暖器、风扇和其他智能家居设备不在此发送范围内：这些设备请使用 3. Capture Remote 和红外菜单中的 Teach & test。

<!-- section: when -->
### 适用场景

在你自己的屏幕上检查它们是否会响应通用遥控器时。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 按下滚轮后立即发射。可能会关闭附近的屏幕，请事先告知周围的人。433.92 MHz 信号会先通过地区检查。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 在 1-2 米外，把设备左侧（红外 LED 所在位置）对准你的电视或投影仪。
2. 打开 2. Sub-GHz，选中 5. Universal Remote，按下滚轮。
3. 观察进度；随时按 BACK 停止。
4. 阅读卡片并按下滚轮。

![通用遥控器：已选中的菜单项](../images/subghz-universal-menu.png)

<!-- section: result -->
### 结果含义

显示“IR codes sent: N/9 brands”，以及“433.92MHz burst: SENT”、“blocked: <原因>”（被地区规则阻止）或“no CC1101”。

发送后，设备会询问“DID THE TARGET REACT?”。只有亲眼看到屏幕有反应时才选择 YES；只有这样，测试才会作为结果保存。

<!-- section: next -->
### 下一步

如果没有任何反应，用手机摄像头检查外壳左侧的红外 LED（会看到紫色闪光）。

<!-- feature: subghz-spectrum -->
## 频谱视图

**菜单位置：** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### 功能说明

用实时柱状图和滚动瀑布图显示某个无线频段的繁忙程度，并带有标记。

<!-- section: when -->
### 适用场景

查看遥控器、传感器或报警器是否正在发射，或寻找安静的信道时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。仅接收，从不发射。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 2. Sub-GHz，选中 6. Spectrum View，按下滚轮。
2. 按下滚轮切换预设频段。转动滚轮移动标记。
3. 按 OK（或长按滚轮）退出。

![频谱视图：已选中的菜单项](../images/subghz-spectrum-menu.png)

![频谱视图：运行中的运行界面](../images/subghz-spectrum-run.png)

<!-- section: result -->
### 结果含义

峰值代表正在发射的设备。平直的线可能只是频段安静；在附近按一下遥控器即可确认视图正常。“CC1101 not detected”表示缺少无线电模块。

<!-- section: next -->
### 下一步

用 3. Capture Remote 捕获你看到的信号。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
