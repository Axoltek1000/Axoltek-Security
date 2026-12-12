<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi 和网络工具

[返回指南目录](index.md)

语言：[English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

菜单 1 检查你周围的 Wi-Fi；设备连上你自己的网络后，还会监视该网络中是否有入侵者。

在蓝牙模式下，选择任何 Wi-Fi 项目都会先把设备重启回到普通模式（约 10 秒）。之后 LAN 工具、Net diagnostics 和 WireGuard 会最多等待 20 秒，让设备连上已保存的 Wi-Fi。

<!-- feature: wifi-scan -->
## 扫描并检查接入点

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### 功能说明

列出你周围的 Wi-Fi 网络（主动和被动共扫描三轮，最多约 12 秒），并给每个网络评级：开放、旧的 WEP/WPA、仅 WPA2、隐藏，或信号强烈外泄。

<!-- section: when -->
### 适用场景

检查你自己 Wi-Fi 的安全性，或看看外人在街上能看到什么。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只收听网络的广播，从不连接。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 1. Wi-Fi，选中 1. Scan & Inspect APs，按下滚轮。
2. 等待扫描完成（最多约 12 秒；各轮扫描结束后立即完成）。
3. 转动滚轮逐个查看网络，风险最高的排在前面。
4. 按滚轮或 OK 退出。

![扫描并检查接入点：已选中的菜单项](../images/wifi-scan-menu.png)

![扫描并检查接入点：网络列表（名称已遮盖）](../images/wifi-scan-run.png)

<!-- section: result -->
### 结果含义

每张卡片显示严重程度（CRIT、HIGH、MED、LOW 或 PASS）、信道和信号强度、弱点（WEAK）以及修复方法（FIX），例如“Enable WPA3-SAE/PMF”。截图中的网络名称已遮盖为 WiFi-01。

<!-- section: next -->
### 下一步

先在路由器上修复最弱的网络。语音命令“scan network”也会启动同样的扫描。

<!-- feature: wifi-sniff -->
## 探测请求和 EAPOL 监听

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### 功能说明

监听 Wi-Fi 流量 120 秒，统计探测请求（手机在寻找已知网络）、EAPOL 握手（设备正在连接）和解除认证帧的数量。

<!-- section: when -->
### 适用场景

想了解周围设备有多“活跃”，或是否有人在把设备踢下 Wi-Fi 时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 它只接收，但也会统计路人手机发出的帧。只收集测试需要的内容。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 1. Wi-Fi，选中 2. Probe/EAPOL Sniff，按下滚轮。
2. 观察倒计时（120 秒）。转动滚轮可 +60 秒，按 BACK 可提前停止。
3. 第 2 行说明它是在信道 1-13 之间跳转，还是固定在一个信道上（例如设备已连接 Wi-Fi 时）。
4. 阅读结束卡片，按滚轮或 OK。

![探测请求和 EAPOL 监听：已选中的菜单项](../images/wifi-sniff-menu.png)

![探测请求和 EAPOL 监听：运行中的运行界面](../images/wifi-sniff-run.png)

<!-- section: result -->
### 结果含义

显示探测、EAPOL、解除认证和信标的数量。连信标都是 0，说明环境非常安静或 Wi-Fi 接收有故障。红色的解除认证帧表示可能有网络正在遭受攻击。

<!-- section: next -->
### 下一步

如果在你自己的网络上看到解除认证帧，请在路由器上启用 Protected Management Frames（802.11w）。

<!-- feature: wifi-portal -->
## 强制门户安全意识测试

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### 功能说明

启动一个带登录页面的假访客 Wi-Fi 热点，测试人们是否会连接陌生网络。它只统计页面访问和同意次数，从不索要或保存密码。

<!-- section: when -->
### 适用场景

只能在你自己场所内、经过许可、事先计划好的员工安全意识演练中使用。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 它会发射一个真实的人可以连接的 Wi-Fi 网络。仅在征得同意后使用，用完立即关闭。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 1. Wi-Fi，选中 3. Captive Portal AP，按下滚轮。会打开一个设置列表，此时还没有发射任何信号。
2. 可选：转到 2. Tpl 并按下，可更换页面样式。
3. 转到 1. [START Captive Portal]，按下滚轮启动。注意：选择 3. Preset、4. CloneAP 或 5. Custom SSID 也会以该名称启动热点。
4. 结束后选择 1. [STOP Portal AP]，再选择 6. [Back to Menu]。

![强制门户安全意识测试：已选中的菜单项](../images/wifi-portal-menu.png)

<!-- section: result -->
### 结果含义

标题显示 PORTAL ON，以及 V（访问次数）和 C（点击同意的人数）。数字越高，说明员工越需要培训。

<!-- section: next -->
### 下一步

停止门户，删除不需要的统计，并向员工说明连接陌生 Wi-Fi 的风险。

<!-- feature: wifi-wids -->
## 解除认证 WIDS 检查

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### 功能说明

与嗅探类似的 60 秒监听，专门关注解除认证攻击（一个简单的无线入侵检测器）。

<!-- section: when -->
### 适用场景

Wi-Fi 无缘无故反复掉线时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只接收；设备从不发送解除认证帧。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 1. Wi-Fi，选中 4. Deauth WIDS Check，按下滚轮。
2. 让它运行 60 秒（转动可 +30 秒，BACK 停止）。
3. 阅读结束卡片。

![解除认证 WIDS 检查：已选中的菜单项](../images/wifi-wids-menu.png)

![解除认证 WIDS 检查：运行中的运行界面](../images/wifi-wids-run.png)

<!-- section: result -->
### 结果含义

“Deauth/WIDS Alerts”大于 0（红色）表示附近发现了解除认证帧。

<!-- section: next -->
### 下一步

在接入点附近再测一次；如果仍有警报，请在路由器上启用 802.11w 并告知网络管理员。

<!-- feature: wifi-tripwire -->
## 网络陷阱（LAN Tripwire）

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### 功能说明

在设备自己的网络地址上开放诱饵服务端口（如 SSH、SMB、RDP）。正常情况下没有人会连接它们，所以任何连接本身就是警报。

<!-- section: when -->
### 适用场景

作为家庭或办公网络中低成本的早期预警传感器。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只在设备本身上监听，从不主动向外连接。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先连接你的 Wi-Fi：9. Settings > 1. Connect Local WiFi。
2. 打开 1. Wi-Fi，选中 5. LAN Tripwire，按下滚轮。
3. 按下滚轮可启用或关闭。转动滚轮可浏览触发记录。
4. 按 OK/BACK（或长按滚轮）退出；陷阱会在后台继续运行。在蓝牙模式下，设备会先重启回到普通模式，并等待连上已保存的 Wi-Fi。

![网络陷阱（LAN Tripwire）：已选中的菜单项](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### 结果含义

每条记录显示时间、访问者地址和端口，以及它发送的前几个字节（“peek”）。只要有记录，就说明有东西在探测你的网络。

<!-- section: next -->
### 下一步

找到该地址对应的设备。GUI 的告警服务可以把这些警报发送到你的手机。

<!-- feature: wifi-baseline -->
## 设置网络基线

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### 功能说明

温和地扫一遍你的网络（每秒约 17 个请求，最多 45 秒），保存当前存在的设备列表。扫查可能提前结束，这算作完成。新设备监视会与它进行比较。

<!-- section: when -->
### 适用场景

在你确定网络中的所有设备都属于你时，执行一次。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。它只是询问“谁在线”，从不登录或扫描这些设备。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先连接你的 Wi-Fi（9. Settings > 1）。
2. 打开 1. Wi-Fi，选中 6. Set LAN Baseline，按下滚轮。
3. 按下滚轮开始扫描并保存。这会替换旧的基线。
4. 等待进度条完成，然后按 OK/BACK 退出（扫描过程中按 OK 会取消）。

![设置网络基线：已选中的菜单项](../images/wifi-baseline-menu.png)

<!-- section: result -->
### 结果含义

“Saved baseline: N devs”是记录下来的设备数量。

<!-- section: next -->
### 下一步

打开 7. New-Device Watch。

<!-- feature: wifi-watch -->
## 新设备监视

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### 功能说明

每隔几分钟（默认 10 分钟）扫描一次网络，提醒你出现了新设备、路由器地址发生变化（ARP 欺骗的迹象）、DNS 应答疑似被劫持，以及强制门户的变化。

<!-- section: when -->
### 适用场景

在你清楚哪些设备应该在网的家庭或小型办公室。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。与基线相同的温和扫描，从不扫描端口。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先设置基线（6. Set LAN Baseline）。
2. 打开 1. Wi-Fi，选中 7. New-Device Watch，按下滚轮。
3. 按下滚轮可开启或关闭监视。转动可浏览警报。
4. 按 OK/BACK 退出；监视会继续进行。

![新设备监视：已选中的菜单项](../images/wifi-watch-menu.png)

<!-- section: result -->
### 结果含义

“Base”和“Now”显示预期的设备数和当前看到的设备数。红色的 DNS:HIJACK? 或 Net:PORTAL 需要注意。使用随机地址的手机可能每天看起来都像新设备。

<!-- section: next -->
### 下一步

在 8. Show LAN Devices 和路由器上检查陌生设备。

<!-- feature: wifi-devices -->
## 显示网络设备

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### 功能说明

列出在你网络中发现的设备，包括地址和硬件 ID。扫查最多需要 45 秒，也可能提前结束（算作完成）。截图中的地址和硬件 ID 已遮盖。

<!-- section: when -->
### 适用场景

想知道你的网络中现在有哪些设备时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。只读列表；按下滚轮会进行与基线相同的温和扫描。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 打开 1. Wi-Fi，选中 8. Show LAN Devices，按下滚轮。
2. 转动滚轮滚动。按下滚轮重新扫描。
3. 按 OK/BACK 退出。

![显示网络设备：已选中的菜单项](../images/wifi-devices-menu.png)

<!-- section: result -->
### 结果含义

红色 * 表示该设备不在基线中。r 表示随机（私有）地址，手机上很常见。路由器显示为绿色。

<!-- section: next -->
### 下一步

逐一确认每个带 * 的设备。如有陌生设备，请修改 Wi-Fi 密码。

<!-- feature: wifi-diag -->
## 网络诊断

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### 功能说明

一个口袋式网络测试仪：Wi-Fi 链路详情、IP/网关/DNS、ping、DNS 查询、单个 TCP 端口检查，以及延迟和速度。一次运行最多 50 秒；GUI 保持响应，并可以停止它。

<!-- section: when -->
### 适用场景

当“网速很慢”或某台设备连不上服务器时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。每项测试只在你要求时针对一个目标。它不是端口扫描器。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先连接 Wi-Fi（9. Settings > 1）。
2. 打开 1. Wi-Fi，选中 9. Net Diagnostics，按下滚轮。
3. 转到某个测试，按下滚轮运行。用 Target> 和 Port> 修改测试对象。
4. 按 OK/BACK（或选择 [Back]）退出。

![网络诊断：已选中的菜单项](../images/wifi-diag-menu.png)

![网络诊断：运行中的运行界面](../images/wifi-diag-run.png)

<!-- section: result -->
### 结果含义

显示 PING OK 或 PING FAILED、DNS OK 或 DNS FAILED，以及耗时。网关 ping 失败说明问题在 Wi-Fi；ping 正常但 DNS 失败说明问题在 DNS。

<!-- section: next -->
### 下一步

从第一个失败的环节开始修复（Wi-Fi、路由器、DNS、服务器依次排查）。

<!-- feature: wifi-wireguard -->
## WireGuard VPN

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### 功能说明

把设备连接到你自己的 WireGuard VPN 服务器，使它在不可信网络上的流量经过你的 VPN。

<!-- section: when -->
### 适用场景

在公共 Wi-Fi 上，或从外部访问家庭网络时。

<!-- section: safe -->
### 是否安全合法？

**不发射信号。** 是的。密钥只能通过 USB 线从 GUI 导入，从不显示或回传。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 通过 USB 从 GUI 导入 VPN 设置（Wireless 标签页 > WireGuard VPN）。
2. 在设备上打开 1. Wi-Fi > 10. WireGuard VPN。
3. 选择 Connect VPN 并按下滚轮。Status / Details 显示当前状态。
4. 结束后选择 Disconnect VPN；按 OK/BACK 退出。

![WireGuard VPN：已选中的菜单项](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### 结果含义

标题显示 UP 表示已连接，READY 表示已配置但未连接，NO CFG 表示尚未导入设置。

<!-- section: next -->
### 下一步

只有在希望设备每次连上 Wi-Fi 都使用 VPN 时，才打开 Auto-connect。

<!-- feature: wifi-travel -->
## 旅行路由器

**菜单位置：** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### 功能说明

把设备已连接的 Wi-Fi（例如酒店的）以设备自己的受保护热点共享出去，让你的笔记本和手机只看到这台设备。到达定时（默认 60 分钟）后自动关闭。

<!-- section: when -->
### 适用场景

出差旅行时，让你的设备远离共享网络。

<!-- section: safe -->
### 是否安全合法？

> **会发射信号。** 它会发射一个 Wi-Fi 热点。只给你自己的设备使用。密码只显示在设备屏幕上。使用任何发射功能之前，请先阅读 [docs/LEGAL.md](../../LEGAL.md)（第 3 节）中的规定。

<!-- section: steps -->
### 操作步骤

1. 先连接上游 Wi-Fi（9. Settings > 1）。
2. 打开 1. Wi-Fi，选中 11. Travel Router，按下滚轮。
3. 选择 Start Hotspot。选择 Show SSID + Password 可在设备上查看连接信息。
4. 结束后选择 Stop Hotspot。选择 [Back] 退出时热点会在后台继续运行。

![旅行路由器：已选中的菜单项](../images/wifi-travel-menu.png)

<!-- section: result -->
### 结果含义

状态行显示已连接的客户端数量和关闭时间。运行期间，设备的配对热点会关闭：请用 USB 线连接 GUI。

<!-- section: next -->
### 下一步

离开时关闭热点。与新的一组人共享前，先使用 New Password。

---

本指南是 Axoltek 的一部分，与其他文档一样以 Apache-2.0 许可发布（见 REUSE.toml）。截图取自处于隐私模式的真实设备，因此地址、网络名称和代码均已遮盖；所有语言共用同一套截图。
