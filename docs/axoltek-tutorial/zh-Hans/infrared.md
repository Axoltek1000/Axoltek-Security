<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 红外

[返回指南目录](index.md)

语言：[English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

菜单 5 处理电视、投影仪、风扇、灯和热泵（空调）的遥控器。红外完全没有安全保护：复制下来的代码都能直接使用。红外 LED 和红外接收器都位于外壳左侧，所以请始终让左侧（“LEFT side IR window”）对准遥控器或电器。从固件 v2.9.8 起，2. Universal Remote 会打开类别选择界面 UNIVERSAL REMOTE：按类别（电视、投影仪、回音壁、机顶盒、热泵（仅关机）、风扇、LED 灯、空气净化器）提供电源扫描和 Find my brand，另有 Learn or capture 和 My remotes。从 v2.9.7 起，5. Home Remotes 是你自己家电的日常遥控器，6. Rooms 按房间列出它们。

<!-- feature: ir-capture -->
## 捕获红外遥控器

**菜单位置：** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### 功能说明

最多等待 20 秒接收一次红外遥控器按键（一捕获到代码就停止；转动滚轮可 +20 秒），并以 1 µs 的硬件计时记录下来。可解码 NEC、Samsung、Sony（12、15 或 20 位）、Panasonic、Philips RC5/RC6、LG、Sharp 和 JVC，从 v2.9.6 起还可解码 RCA、Midea24、RC6-6-32（Windows Media Center）和 Symphony；其他信号以原始时序保存。分成几段到达的较长热泵/空调代码会被拼接成一个完整的帧（最多 4 段）。它还会记录按住按键时遥控器是否重复发送代码，然后保存。

<!-- section: when -->
### 适用场景

复制你自己的电视、投影仪或空调遥控器，或查看哪些设备可以用红外控制时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 它只接收。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 5. Infrared，选中 1. Capture IR Remote，按下滚轮。
2. 屏幕显示“Aim at LEFT side IR window”：把遥控器靠近并对准设备左侧，按一次按钮。
3. 阅读卡片。

![捕获红外遥控器：已选中的菜单项](../images/ir-capture-menu.png)

![捕获红外遥控器：运行中的运行界面](../images/ir-capture-run.png)

<!-- section: result -->
### 结果含义

“IR SAVED TO REMOTE LIST!”会显示协议、地址和命令（或原始边沿数）、听到的重复次数，以及重放时发送的帧数。所有红外代码都能被复制（Info），只对安防设备有影响。“Frame incomplete: retry”表示设备只捕获到长代码的一部分：请再按一次按钮。“IR receiver stuck LOW”是故障，常由阳光或灯光引起。“RMT ... busy”表示接收硬件无法启动，请运行自检。

结果卡片还提供 **Teach & test（学习与测试）**：按下滚轮，然后再按 2 次遥控器上的同一个按键。设备会比较这些采集（解码结果相同，或原始时序在容差内），显示 TEACH: CONSISTENT 或 TEACH: INCONSISTENT。采集不会发射。

<!-- section: next -->
### 下一步

在 3. Saved Remotes (Play) 中重放，确认它有效。要保存整个遥控器（每个按键并带名称），请改用家用遥控器中的 Learn a remote。

要找到真正能在你的电视或设备上生效的重放方式，请使用学习与测试（见已保存的红外遥控）。

<!-- feature: ir-universal -->
## Universal Remote（按类别的电源扫描、查找品牌、学习、你的遥控器）

**菜单位置：** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### 功能说明

从固件 v2.9.8 起，2. Universal Remote 会打开 UNIVERSAL REMOTE 屏幕：一个按类别整理的预设遥控器，收录了约 1,070 套代码，来自 Axoltek 自己的表格和开放许可的代码集（NOTICE 和 PROVENANCE 文件随源代码提供）。类别为 TV、Projector、Soundbar / AV、Set-top box、Heat pump / AC (OFF)、Fan、LED light 和 Air purifier，之后是 Learn or capture 和 My remotes。每个类别包含：

- **Power sweep**：按一次即按新西兰的普及顺序发送各品牌的电源码（TV：约 300 个代码），屏幕上显示品牌。对于热泵和空调，这是 **OFF sweep**：只发送各品牌的关机码。
- **TV power sweep (quick)**（仅 TV）：旧的 9 品牌扫描，随后是 433.92 MHz 脉冲。
- **Find my brand**：选择品牌（或 "I don't know the brand"），每按一次试一套代码。
- **Brand list A-Z**：同上，但品牌按字母顺序排列。

Learn or capture 会逐个按键复制你自己的遥控器；My remotes 列出你找到、学习或安装的所有遥控器。通过关机扫描找到的热泵 / 空调只包含关机码；如需完整控制（模式、温度、风速），请使用 Heat pump / AC > Full remote set-up（见下文的热泵 / 空调遥控器）。

<!-- section: when -->
### 适用场景

当你不知道电视、投影仪、回音壁、机顶盒、风扇、LED 灯或空气净化器使用哪种代码时（例如在你到访的住所）用来开关它们，用来关闭热泵，或者用来演示红外设备会服从视线范围内的任何遥控器。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 扫描、Find my brand、测试发送和你的遥控器都会发射红外（快速 TV 扫描还会发送 433.92 MHz 脉冲）。扫描只有在设备上按下滚轮后才会开始，然后每个品牌发送一个代码，中间有短暂间隔；按 OK 立即停止。其他每次发送都需要单独按一次滚轮。GUI 只能打开扫描的开始卡片（需要输入 TRANSMIT 确认）；它可以在列表中移动，但永远不能开始扫描或发送，此时设备会显示 "Press the wheel on device"。每个代码都会按电器类型检查：热泵和空调只会收到关机码，取暖器永远不会被扫描，大门、车库门、警报器、门锁和车辆会被拒绝。GUI 的 Universal Remote 按钮（需输入确认）也只能打开快速 TV 扫描的开始卡片；扫描要在设备上按下滚轮才会开始。只在你自己的设备上或获得所有者许可后使用。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 5. Infrared，选中 2. Universal Remote 并按下滚轮。UNIVERSAL REMOTE 列表打开（转动移动，按滚轮打开，OK 返回）。
2. 选择类别，例如 TV，然后选择 Power sweep（Heat pump / AC：OFF sweep）。
3. 将设备左侧对准电器，距离 1-3 米，在开始卡片上按下滚轮。各品牌的代码会依次发送，屏幕上显示品牌名称。
4. 电器一有反应就按下滚轮（"it reacted"）。按 OK 则停止扫描。
5. 如果你按 OK 停止或扫描已结束，请回答 "DID IT REACT?"：只有电器有反应时才转到 YES 并按滚轮。默认选中 NO。
6. 在 "WHICH ONE?" 中，设备显示停止前的那个代码。按滚轮重新发送；转动可切换到前一个或后一个代码。每按一次发送一次。
7. 电器有反应时回答 YES：该品牌的整套遥控器会被保存（"REMOTE BOUND"）并出现在 My remotes 中。选择 NO 会显示前一个代码。
8. Find my brand 或 Brand list A-Z：选择品牌；每套代码都有自己的 SEND 卡片（按滚轮），然后回答 DID IT REACT?。
9. Learn or capture：选择类型，将你自己遥控器的每个按键对准左侧 IR 窗口进行捕获。My remotes：打开一个遥控器，在按键上按滚轮即可发送。

![Universal Remote：菜单项（高亮）](../images/ir-universal-menu.png)

<!-- section: result -->
### 结果含义

"REMOTE BOUND ... Saved as <id>"：该品牌的代码有效，整套遥控器已保存。"NO REACTION ... Nothing was saved."：没有代码让电器有反应；请尝试 Find my brand、换个角度或 Learn or capture。"Not sent: <原因>" 表示发射检查拒绝了该代码，没有发送任何内容。找到的遥控器会作为注明品牌的 Info 级发现保存到报告中：红外没有密码，视线范围内的任何人（即使隔着窗户）都能控制该电器。

<!-- section: next -->
### 下一步

从 My remotes 或 Home Remotes 使用已保存的遥控器。在 GUI 的 Home remotes 面板中，Universal sweep 会在设备上准备某个类别的扫描（输入 TRANSMIT，通过 USB 线）；滚轮仍需在设备上按下。让红外控制的设备远离窗外视线。如果完全没有反应，请用手机摄像头检查外壳左侧的 IR LED。

<!-- feature: ir-home-files -->
## 导入和导出遥控器文件（GUI）

**菜单位置：** 平台 GUI 的 Home remotes 面板（Find my code、导入、已安装的遥控器），设备需通过 USB 线连接。

<!-- section: what -->
### 功能说明

读取你自己电脑上的遥控器编码文件，检查后作为家用遥控器安装到设备上。格式：Flipper .ir、Pronto Hex、LIRC (raw)、IRDB CSV 和 Climate JSON。从 Flipper 文件中读取 NEC、NECext、Samsung32、SIRC、RC5、RC6、RCA、Pioneer 和 raw 编码；其他协议会带警告跳过，绝不猜测。设备还能发送新协议 NECext、RC6-6-32（Windows Media Center）、RCA、Pioneer、Denon、Symphony、Midea24 和 LEGO Power Functions。同一面板可以列出设备上的遥控器、把其中一个导出为 Flipper .ir 文件以及删除一个。

已签名的库包（.axopack 文件）是添加遥控代码的另一种方式：由维护者使用平台的打包工具构建并签名（开发者说明见 [docs/CHANGELOG.md](../../CHANGELOG.md)）。在维护者创建发布密钥之前，设备会拒绝所有库包。库包中永远不会包含取暖类或安防类电器（取暖器、警报器、大门、门锁等）。

<!-- section: when -->
### 适用场景

想重用已有的遥控器文件、备份在设备上学习的遥控器，或整理设备上的遥控器时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 检查和安装文件只是通过 USB 线上传编码，不会向任何家电发送任何东西。发送仍在设备上进行，每次发送按一次滚轮。IRDB CSV 文件有自己的限制性许可：阅读说明后，只导入你自己获得的文件，并只用于你自己的设备。由 IRDB 文件或来源不明的文件生成的遥控器只保留在你的电脑和设备上，不会进入任何共享包。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 用 USB 线连接设备，在 GUI 中打开 Home remotes 面板。
2. 在文件导入处选择格式、家电类型、文件来源和名称，然后选择编码文件（最大 512 KB）。
3. 对于 IRDB CSV 文件，请阅读许可说明，并勾选确认你自己获得该文件且只在自己的设备上使用的复选框。
4. 按检查文件按钮。对每个已就绪的遥控器，按安装到设备按钮。
5. 在设备遥控器列表中，按加载列表按钮。Export .ir 把遥控器保存为文件；删除按钮在确认后将其删除。

<!-- section: result -->
### 结果含义

检查后会显示有多少遥控器已就绪、跳过了多少编码。安装后，该遥控器会出现在设备的 HOME REMOTES 中。超过 512 KB 的文件不会被读取。在 v2.9.9 中，热泵 / 空调文件（Climate JSON）仍只保存用于学习，不能发送；如需完整控制热泵，请在设备上使用 Heat pump / AC > Full remote set-up。

<!-- section: next -->
### 下一步

在设备上打开 5. Infrared > 5. Home Remotes，按名称选择遥控器来发送它的按键（每次发送按一次滚轮）。

<!-- feature: ir-home-remotes -->
## Home Remotes（日常遥控器、大按钮、测试器、对准和距离）

**菜单位置：** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### 功能说明

从固件 v2.9.7 起，5. Home Remotes 把设备变成你已设置的家电（通过 Find my code、Learn a remote 或 GUI 导入）的日常遥控器。HOME REMOTES 列表包含：

- **按名称排列的遥控器。** 每个都会打开一个全屏遥控页面：每页 12 个按钮（电源、音量、静音、频道、输入、方向键和 OK、数字、节目指南、播放 / 暂停 / 停止、快退 / 快进），最后一格是 Options。
- **By type**：TV、Sound / AV / players（回音壁、AV 功放、DVD / 蓝光、游戏机、媒体电脑）、Projector / screen、Set-top box / media（Freeview 盒子、Roku 播放器、Windows MCE / Kodi）、Lights、Fans、Heaters、Heat pumps / AC、Other。
- **Big buttons: ON / OFF**：大字体、高对比度的遥控器，每个家电 4 到 7 个大按钮（例如电视上的 Power、Vol +、Vol -、Ch +、Ch -、Mute），MORE 显示全部按钮。
- **Remote tester**：检查遥控器是否正常。它只接收，从不保存。
- **Aim helper**：用最多 6 种方式（按学习的原样、发送 2 次或 3 次、载波 38、36 或 40 kHz）尝试一个无害按键（Mute、Info 等），并保留家电有反应的那一种。
- **Range test (1/3/5 m)**：在 1、3 或 5 米处发送无害按键 10 次；成功率保存到报告中。
- **Set up remotes**：2. Universal Remote 的界面（类别选择界面 UNIVERSAL REMOTE：电源扫描、Find my brand、Learn or capture、My remotes）。

按类型：投影仪的关机是“Off x2”按钮（间隔 1.5 秒发送两次），之后 90 秒内拒绝开机（灯泡冷却）；电动幕布有 Scr down、Scr up 和 Scr stop；LED 灯有开、关、亮度和颜色，闪烁或频闪模式从不发送。学习的热泵 / 空调遥控器只发送关机；预置的遥控器（Heat pump / AC > Full remote set-up，见下文）会打开它自己的热泵遥控界面。

<!-- section: when -->
### 适用场景

每天作为你自己的电视、回音壁、投影仪、机顶盒或 LED 灯的遥控器；喜欢大而清晰按钮的家人用 Big buttons；遥控器似乎坏了时用测试器；在房间另一头依赖设备之前，先用对准助手和距离测试。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 每个按钮都会发射红外信号，每次发送都是在设备本身上按一次滚轮。按住滚轮只会重复 Vol、Ch、方向键和亮度（约每秒 3 次，最多 10 次），松开即停。GUI、语音命令和远程控制都不能替你按：遥控页面拒绝远程选择、旋转和返回，从 GUI 启动 5. Home Remotes 或 6. Rooms 不会打开任何东西，也不会发送任何信号。不会通过定时器或计划发送。每次发送都要通过按家电类型的检查：可能把取暖器打开的按钮会先显示红色 HEATER WARNING，且从不重复；大门、车库门、警报器、门锁和车辆一律拒绝。测试器只接收。只用于你自己的设备。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 5. Infrared，选中 5. Home Remotes 并按下滚轮。HOME REMOTES 列表打开（转动移动，按滚轮打开，OK 返回）。
2. 按名称选择遥控器，或选 By type，再选类型，然后选遥控器。它的遥控页面打开：转动滚轮在按钮间移动，按滚轮发送一次选中的按钮，按 OK 返回。
3. 要快速调节音量、频道、方向键或亮度，就在该按钮上按住滚轮：半秒后约每秒再发送 3 次，最多 10 次，直到你松开。
4. Big buttons：在列表中选择“Big buttons: OFF”即可开启（设置会被记住）。之后遥控器以 4 到 7 个大按钮打开；MORE 显示全部按钮。
5. Options（完整遥控页面的最后一格）：此遥控器的 All buttons / Big buttons、Room、Aim helper、Range test (1/3/5 m) 或 Button list / delete。
6. Remote tester：选择它，把你自己的遥控器对准设备左侧，按任意按钮。卡片显示收到的代码，以及它是否属于你的某个遥控器。按 OK 停止。
7. Aim helper：选择遥控器，把设备左侧对准家电，在每张 AIM 卡片上按滚轮发送一次测试按键，并回答 DID IT REACT?（只有家电有反应才选 YES）。
8. Range test：站在离家电 1、3 或 5 米处，选择遥控器和距离，然后在 10 张 RANGE 卡片上各按一次滚轮，每次发送后回答 DID IT REACT?。在其他距离重复。热泵请先关机：测试发送的是它的关机按钮。
9. Set up remotes 打开与 2. Universal Remote 相同的界面（类别选择界面 UNIVERSAL REMOTE：电源扫描、Find my brand、Learn or capture、My remotes）。

![Home Remotes：已选中的菜单项](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### 结果含义

底部显示“Sent: <按钮>”（按住的按钮带“x N”）。带原因的“NOT SENT”表示发射检查拒绝了这次发送。投影仪关机后显示“OFF sent twice. Cooling down”；“Cooling down: wait N s”表示仍拒绝开机。热泵 / 空调显示“Learned remote: OFF only”。

Aim helper：“AIM SAVED”表示该遥控器以后每次发送都使用这种方式；“NO VARIANT WORKED”表示没有任何更改。Range test：“RANGE 3 m: 9/10”以及 RELIABLE（9 或 10 次有反应）、PARTIAL（5 到 8 次）或 UNRELIABLE（少于 5 次）。不到 10 次就停止的测试为 NOT EVALUATED。每个结果都作为 Info 保存到报告中（这是设备的测量值，不是你家的弱点），并列在 GUI 的 Home remotes 面板的红外距离测试中。Remote tester：“REMOTE WORKS: N HEARD”以及协议和代码；“Nothing heard yet”表示请检查遥控器电池和方向。

<!-- section: next -->
### 下一步

把每个遥控器放入房间（Options > Room，或在 GUI 中），并使用 6. Rooms。对着电视和热泵室内机在 1、3、5 米处做距离测试。学习的热泵遥控器用它的关机按钮测试；预置的遥控器在它自己的遥控界面上用“Send OFF now”从 1、3、5 米处检查。让红外控制的设备避开窗外视线。

<!-- feature: ir-heat-pump -->
## 热泵 / 空调遥控（预设，所有主要品牌）

**菜单位置：** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### 功能说明

从固件 v2.9.9 起，无需学习任何按键，设备即可作为所有主要品牌热泵和空调的完整遥控器。它按 NZ 顺序掌握 22 个品牌（Panasonic、Mitsubishi Electric、Daikin、Fujitsu、Samsung、LG、Toshiba、Hitachi、Mitsubishi Heavy、Midea、Haier、Gree、Carrier、Kelvinator、Hisense、TCL、Electrolux、Sharp、Hyundai、Teco 等）的遥控协议，每个品牌有多个型号系列。设置时每个系列做一次关机测试：设备发送该系列的关机信号，你回答机组是否已关闭。保存后的遥控显示完整状态：电源、模式（自动、制冷、制热、除湿、仅送风）、机组范围内 16-31 C 的设定温度、风速、摆风、机组具备时的静音 / 强力 / 节能，以及机组自带的关机定时。在设备内，专有固件使用 IRremoteESP8266 库（v2.9.0，LGPL-2.1）生成信号并采用其协议编号，再通过设备的普通红外发射器发送。平台的包构建工具发送到设备的热泵目录只包含协议事实（协议编号、型号编号和温度范围），不含任何库代码。

<!-- section: when -->
### 适用场景

想在房间另一头设置热泵，或原装遥控器丢失或损坏时使用。红外是单向的：机组不会回传，因此屏幕显示设备最后发送的状态（遥控器发送切换码的机组标有 "~"）。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 每次发送都是在 OFF TEST 卡片或 SEND 行上按一下设备滚轮。更改设置从不发送任何内容。GUI 只能预备状态或打开设置，不能替你按下，在 SEND 上的远程选择会被拒绝。没有开机定时也没有日程：只有机组自带的关机定时。扫描和场景仍然仅限关机，取暖器也仍然仅限关机（热泵不是取暖器）。只在你自己的设备上使用。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 5. Infrared，选中 2. Universal Remote 并按下滚轮。选择 Heat pump / AC，再选择 Full remote set-up。
2. 选择品牌（NZ 顺序）。标有 "(learn only)" 的品牌没有内置代码：请改用 Learn a remote 或关机扫描。
3. 选择 "Try each in order"（推荐）或你自己遥控器上印的型号。用机组自带遥控器开机，并把设备的左侧对准室内机。
4. 在每张 OFF TEST 卡片上按一下滚轮：设备发送该系列的关机信号。在设备上回答 DID IT TURN OFF?（默认 NO）。NO 显示下一个系列；YES 保存遥控并打开它。
5. 在热泵遥控界面转动滚轮到某项设置（Power、Mode、Temp、Fan、Swing、Quiet、Powerful、Econo、Off timer），按下滚轮进行更改。更改设置时不会发送任何内容；有未发送的更改时首行显示 SEND*。
6. 选中 SEND 并按下滚轮：整个状态发送一次。"Send OFF now" 立即发送关机。按 OK 返回。
7. 之后可在 5. Home Remotes 中打开（按名称，或 By type > Heat pumps / AC）。在 GUI 的 Home remotes 面板中可以预备状态：它会出现在设备上，只有在 SEND 上按下滚轮时才发送。

<!-- section: result -->
### 结果含义

带状态的 "SENT"（例如 "ON Heat 21C"）表示信号已发出；"Unit state saved" 表示设备已将其记为假定状态，"State assumed (toggle)" 标示使用切换码的机组。带原因的 "NOT SENT" 表示发射检查拒绝了它。"NONE TURNED IT OFF" 表示该品牌没有任何系列有效：未保存任何内容。机组需要时钟时，定时行会显示提示（请先从电脑同步设备时钟）。

<!-- section: next -->
### 下一步

把热泵分配到一个房间（Home Remotes 的选项或 GUI），并在你常坐的位置用 "Send OFF now" 检查距离。如果没有系列有效，请使用 Learn a remote：学习得到的热泵按键仍然仅限关机。

<!-- feature: ir-rooms -->
## 房间

**菜单位置：** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### 功能说明

6. Rooms 按房间列出你的遥控器：Lounge、Bedroom、Kids room、Garage、Kitchen、Dining room、Office 和 Outdoor（以及 GUI 导入时设置的房间），每个都显示遥控器数量，然后是“No room”和“How to put one in a room”。选择一个房间查看其中的遥控器，再选择一个遥控器打开它的遥控页面，与 5. Home Remotes 中的页面相同。房间与每个遥控器一起保存在设备的家庭存储中。

<!-- section: when -->
### 适用场景

当你有好几个遥控器并按房间来考虑时，例如把客厅的电视、回音壁和投影仪放在一起。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 从房间打开的遥控页面与 5. Home Remotes 完全一样地发射红外信号：每次发送按一次滚轮，不会自行发送，按家电类型的检查也相同。选择或更改房间不会发送任何信号。只用于你自己的设备。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 把遥控器放入房间：在 5. Home Remotes 中打开它，选择 Options 格，再选 Room，然后选择房间（或 No room）。“ROOM SAVED”表示已确认。
2. 打开 5. Infrared，选中 6. Rooms 并按下滚轮。
3. 选择一个房间，再选择一个遥控器。像在 Home Remotes 中一样发送按钮（每次发送按一次滚轮）；OK 返回。
4. 在 GUI 中（设备连着 USB 线）：Home remotes 面板 > Remotes on the device > Load list。每个遥控器都有房间下拉列表；更改它即把房间保存到设备上。

![房间：已选中的菜单项](../images/ir-rooms-menu.png)

<!-- section: result -->
### 结果含义

每个房间显示其中的遥控器数量，例如“Lounge (3)”。“No remotes here yet.”表示该房间是空的。“Home storage not ready.”表示家庭存储未挂载（参见 9. Settings 和 GUI 中的 Home 信息）；你的遥控器并没有丢失。

<!-- section: next -->
### 下一步

房间名称只保留在你的设备和你自己的备份中；在公开报告中会被遮盖。每天从房间打开你最常用的遥控器。

<!-- feature: ir-saved -->
## 已保存的红外遥控器（重放）

**菜单位置：** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### 功能说明

按原遥控器的方式发送已捕获的红外代码：相同的协议、相同的载波频率和时序，并像真实按键一样重复。列表与 Sub-GHz 已保存遥控器共用。

<!-- section: when -->
### 适用场景

展示复制的红外代码在你自己的设备上有效时。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 会发射红外信号。只用于你自己的设备。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 5. Infrared，选中 3. Saved Remotes (Play)，按下滚轮。
2. 转到一个 IR 条目并按下滚轮：会打开带有 Play、Delete 和 Back 的卡片。选择 Play 发送。
3. 如果设备没有反应，转动滚轮选择其他载波（36、38、40 或 56 kHz），再按下滚轮重新发送。
4. 按 OK 返回列表。要删除单个条目，打开它并选择 Delete：“DELETE REMOTE N?”（Click = Yes，OK = No）。[Clear All Remotes] 只有在回答“Delete all N remotes?”（Click = Yes，OK = No）之后，才会删除所有红外和 Sub-GHz 条目（列表是共用的）。

**学习与测试**（从 1. Capture IR Remote 的结果卡片进入）:

5. 在结果卡片上按下滚轮，然后再按 2 次遥控器上的同一个按键。
6. 按下滚轮开始测试，在 1-2 米（已测试的距离）处把本设备左侧对准目标设备，在 SEND 卡片上按下滚轮发送一种方式。
7. 在设备上回答 DID THE DEVICE RESPOND?:YES 将生效的方式随遥控器保存，NO 提供下一种方式。按 OK 停止。

![已保存的红外遥控器（重放）：已选中的菜单项](../images/ir-saved-menu.png)

<!-- section: result -->
### 结果含义

“IR SENT”显示协议、所用载波以及发送的帧数。“IR PLAY FAILED”显示未能发送的原因。如果某个原始代码只在一种载波下有效，那就是您遥控器使用的载波。只保存了一部分的原始代码会显示“RAW frame truncated”（列表中标有 [!]，卡片上显示“Play (locked)”）且不会发送：请重新捕获。GUI 的“设备上已保存的遥控器”面板会列出相同的条目，每个条目都有删除按钮。

学习与测试按以下顺序尝试：解码后的协议、原始时序、38、36、40 和 56 kHz 载波、重复 1、2 或 3 次，以及（仅原始代码）接收补偿 0、60 或 120 µs。每次发送都需要在设备上按下滚轮；GUI 只显示提示并可取消。YES 会保存该方式（列表中标记为 [T]），并记录“可重放（无滚动码、无认证）”：电视为 Info，如果红外控制门、闸门或报警则为 High。如果没有方式生效，则不保存任何内容，结果中会说明。

<!-- section: next -->
### 下一步

红外无法加密保护；请用其他方式保护与安全相关的设备（遮住接收窗、关闭红外控制）。

<!-- feature: ir-projector -->
## 测试投影仪红外

**菜单位置：** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### 功能说明

向投影仪或显示器发送一个 Epson/BenQ 电源代码和一个 Sony 代码。

<!-- section: when -->
### 适用场景

检查会议室的投影仪能否在室内被关闭时。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 按下滚轮后立即发射。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 在 1-2 米外，把设备左侧（红外 LED 所在位置）对准投影仪。
2. 打开 5. Infrared，选中 4. Test Projector IR，按下滚轮。
3. 阅读卡片。

![测试投影仪红外：已选中的菜单项](../images/ir-projector-menu.png)

<!-- section: result -->
### 结果含义

如果投影仪有反应，说明房间里的任何人都能控制它。

发送后，设备会询问 "DID THE TARGET REACT?"。只有亲眼看到投影仪有反应时才选择 YES；只有这样测试才会保存为结果。

<!-- section: next -->
### 下一步

如有必要，在投影仪设置中关闭红外控制。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
