<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **翻译说明。** 本页为方便阅读而采用机器翻译，尚未经过母语人士审校。以英文版 [`README.md`](../../../README.md) 为准。许可证、CLA 和商标条款仅以英文版本适用。如发现错误，欢迎提出修正，方法请参阅 [`TRANSLATING.md`](../TRANSLATING.md)。

<p align="center">
  <a href="../../../README.md">English</a> ·
  <a href="../es/README.md">Español</a> ·
  <a href="../fr/README.md">Français</a> ·
  <a href="../de/README.md">Deutsch</a> ·
  <a href="../it/README.md">Italiano</a> ·
  <a href="../pt/README.md">Português</a> ·
  <a href="../ja/README.md">日本語</a> ·
  <a href="../ko/README.md">한국어</a> ·
  <strong>简体中文</strong> ·
  <a href="../zh-Hant/README.md">繁體中文</a>
</p>

<p align="center">
  <img src="../../assets/brand/hero-banner.webp" alt="Axoltek 美西螈徽标在一面防护盾的中心发光，通过电路线条连接到服务器、笔记本电脑、路由器、手机、平板电脑和智能音箱，盾牌边缘的红色碎片正在碎裂" width="100%">
</p>

# Axoltek

<p align="center">发现问题。由人主导遏制。能撤销的就撤销。</p>

<p align="center">🌐 <a href="https://www.axoltek.net">www.axoltek.net</a></p>

Axoltek 是一个本地优先的安全平台，面向你拥有或获授权评估的网络、计算机和云账户。它检查你的安全态势，监视已知的攻击模式；一旦发现异常，在执行任何高影响操作之前都会先征得两个人的批准。它在你自己的计算机上运行，用通俗的语言解释自己，并把决定了什么、做了什么记录为可检测篡改的记录。

<p align="center">本地优先 · 人在回路 (HITL) · 双人审批 · 10 种语言 · Apache-2.0</p>

> [!IMPORTANT]
> **项目状态：预发布的社区版。** Axoltek 尚未在生产环境或商业场景中使用过，也尚未经过独立的安全审计或渗透测试。请先在实验室或其他非关键环境中试用，并与你现有的安全工具配合使用，而不是取代它们。实际操作在你开启之前一直处于演练模式，是否批准某项操作由你决定。在依赖 Axoltek 之前，请阅读 [`DISCLAIMER.md`](../../../DISCLAIMER.md)（英文），包括其中的[已知限制](../../../DISCLAIMER.md#known-limitations)。

<p align="center">
  <a href="../../assets/brand/teaser.mp4"><img src="../../assets/brand/teaser-preview.webp" alt="Axoltek 预告视频的动画预览。点击即可打开这段 10 秒的视频。" width="720"></a>
  <br>
  <sub>10 秒预告视频（无声音）</sub>
</p>

## 查看示例报告

<p align="center">
  <a href="../../samples/axoltek-sample-posture-report.html"><img src="../../samples/sample-report-preview.webp" alt="Axoltek 示例安全报告的开头部分：关键数字（例如 81/100 的风险评分，以及高、中严重性发现的数量）和按严重性划分发现的环形图" width="720"></a>
</p>

这就是一份完成的 Axoltek 报告。它基于一个虚构的组织生成，因此其中的所有名称、地址和发现都是编造的。报告展示了面向管理层的关键数字和图表、面向互联网的服务的世界地图、攻击者可能如何把这些问题串联起来、修复路线图，以及完整的技术细节。

- [打开示例报告（HTML）](../../samples/axoltek-sample-posture-report.html)（英文）。GitHub 会把 HTML 文件显示为代码，请下载该文件并用浏览器打开。
- [下载示例报告 PDF](../../samples/axoltek-sample-posture-report.pdf)（约 2 MB，英文）。

---

## 为什么选择 Axoltek

美西螈能再生失去的部分。Axoltek 也基于同样的理念：发现问题，只有在人批准后才进行遏制，而且大多数更改都可以撤销；无法撤销时，卡片会明确说明。监视和文书工作交给软件，决定由人来做。

如需深入了解每项功能、命令和安全规则，请阅读[完整指南](../../GUIDE.md)（英文）、[`QUICKSTART.md`](../../../QUICKSTART.md)（英文）以及 [`docs/user/`](../../user/README.md) 中的用户指南。

## 主要功能

<p align="center">
  <img src="../../assets/brand/capabilities-grid.webp" alt="九块插图卡片，每块都有美西螈吉祥物：一台小房子形状的计算机里有一颗发光的 AI 大脑；两只手同时转动两把钥匙；家庭网络中，手机、智能音箱和手表罩在一个穹顶下；雷达扫描在网络地图上发现一个红点；一个威胁被封在玻璃立方体中；美西螈重新长出手臂；一串封存的玻璃方块；一只手伸向作为诱饵的宝箱；以及多种颜色的对话气泡" width="100%">
</p>

| | | |
|---|---|---|
| **1. 适合你硬件的本地 AI。** 应用读取这台计算机的内存和图形硬件，并在你的 AI 策略范围内建议合适的开放模型规模。 | **2. 由人批准。** 高影响操作需要两位不同的实名人员，各自在自己已登记的设备上批准。 | **3. 用手机或平板批准。** 每位审批人通过发送到其本人告警渠道的一次性链接登记自己的手机或平板。实际操作还需要该手机上身份验证器应用中的验证码。手机使用浏览器、身份验证器应用以及 ntfy 等告警应用：无需安装任何 Axoltek 应用。 |
| **4. 实时检测。** 九项告警检查（D1-D9）在导入的日志和收到的告警中查找已知的攻击模式。 | **5. 遏制。** 由代码构建的计划通过 Microsoft Entra ID、Microsoft Defender、AWS IAM、Active Directory、OPNsense 和主机防火墙等连接器执行。默认为演练模式。实际模式目前需要 Windows，因为连接器的密钥保管库在 Windows 上运行。 | **6. 撤销与恢复。** 可以撤销的步骤都有各自的撤销操作，无法撤销的步骤会在卡片上明确说明。每个封锁都有结束时间。回滚是一个需要两个人批准的新计划。 |
| **7. 可检测篡改的记录。** 事件线程、运行和审计日志经过哈希链接，并在这台计算机上封存。当某条记录与其封存不再一致时，作战室会停止更新并发出提示。这能检测到更改，但无法阻止拥有同一计算机账户的人进行更改。 | **8. 诱饵与绊线。** Axoltek 会建议在哪里放置诱饵能尽早发现入侵者。由两个人批准，由一个人放置。 | **9. 通俗语言，10 种语言。** 卡片附有通俗易懂的帮助。应用、帮助文本和报告框架提供 10 种语言。 |

## 作战室如何运作

<p align="center">
  <img src="../../assets/brand/war-room-story.webp" alt="四格画面：美西螈在桌面显示器的网络地图上发现一个红色警报；一个人在权衡以盾牌、锁和撤消箭头表示的三个选项；第二个人坐在沙发上用平板电脑批准；两人一起看着被封在六边形中的威胁，旁边是一串封存的记录方块" width="100%">
</p>

1. **信号。** 告警检查在收到的日志或告警中发现已知的攻击模式。只有当两个独立来源一致时，它才会提议遏制；否则就继续监视或给出建议。
2. **提议。** Axoltek 创建一个事件，并用通俗的语言显示决策卡片：发生了什么、批准后会做什么、采取行动和等待各自的风险，以及能否撤销。计划由代码根据固定映射构建。可选的本地 AI 可以改写卡片的措辞，但从不选择操作。
3. **第二次批准。** 第一个人在自己的设备上批准。在另一位不同的人员于另一台不同的设备（例如其本人已登记的手机或平板）上批准之前，什么都不会执行。
4. **执行与检查。** 每个步骤在执行前后都会检查。如果某个步骤失败，它自己的撤销操作会执行一次（仅当存在撤销操作且可以安全地自动执行时），然后卡片交回给人。所有内容都会写入哈希链记录。

## 擅长的事

- **态势扫描与报告。** 在从网络、身份到云和 AI 服务的 12 个领域进行只读发现，更严格的级别需要人工批准。报告提供 HTML（深色或浅色）、打印为 PDF 和 Markdown 格式。
- **凭据检查。** 使用你提供的账户和书面授权记录，读取 Windows（WinRM）和 Linux（OpenSSH）计算机上已安装的软件、更新和设置，不做任何更改。
- **离线漏洞匹配。** 下载一次漏洞数据（Microsoft、OSV.dev、endoflife.date），然后在你自己的计算机上进行匹配，使发现项可以标为"已确认"而不是"潜在"。
- **引导式修复。** 为每个发现项提供修复指导、已签名的命令目录，以及运行前审阅的导出。不会自动应用任何内容：执行修复始终走经人批准的路径。
- **框架映射与证据包。** 将发现项映射到 ISO/IEC 27001、SOC 2、PCI DSS、NIST CSF 2.0 和 CIS Controls v8 等框架，并用审计证据包汇总证据。这支持你的准备工作；它不是审计。
- **可离线使用的数据。** 威胁目录和已下载的漏洞数据在没有互联网连接时也能继续使用。
- **图形界面优先。** 启动后，日常使用无需编辑文件、设置环境变量或使用控制台。
- **隐私。** 不向项目发送任何遥测数据。云端 AI 默认关闭。

## 安全源于设计

- **AI 从不授权。** AI 可以提出建议或改写措辞，但不能授予范围、批准或执行任何操作。
- **人工关卡。** 侵入性检查需要一位实名人员批准；最严格的级别和实际遏制需要两位不同的人员。
- **失败即关闭。** 缺失、无法读取或被篡改的设置或记录一律视为"否"：实际模式退回演练模式，与封存不一致的记录会让作战室停止更新。
- **唯一一个范围很窄的自动操作。** 仅在你选择启用时：有人使用已登记的诱饵时，Axoltek 可以停用该诱饵，并短时间封锁使用它的外部地址。其他所有操作都等待人来决定。
- **无遥测。** Axoltek 不向项目发送任何内容。除了你扫描的系统和你设置的连接器之外，数据只会通过你开启的渠道离开你的计算机：云端 AI（默认关闭）、你自己的告警渠道（例如 ntfy），以及威胁情报、漏洞数据和 AI 模型的下载。
- **严格的内容安全策略（CSP）。** 应用和报告不加载任何外部脚本、字体或 CDN。
- **紧急停止。** 一个按钮即可停止运行，并在有人解除之前拒绝新的运行。

如何报告漏洞：[`SECURITY.md`](SECURITY.md)（中文摘要）和 [`SECURITY.md`](../../../SECURITY.md)（以英文版为准）。

## 快速开始

仅在你拥有或已获书面许可评估的系统上使用 Axoltek。

你需要 Python 3.11 或更高版本。一次性设置请参阅 [`INSTALL.md`](../../../INSTALL.md)。

**Windows：** 双击 `easy-gui.bat`。

**macOS / Linux：**

```bash
bash easy-gui.sh
```

应用会通过一个只能使用一次的私有登录链接在浏览器中打开。其他一切（范围、审批人、测试时间窗口、审批）都在应用中完成。手机和平板通过你在应用中设置的地址访问 Axoltek。默认情况下，告警服务只在这台计算机上监听；在让手机能够访问它之前，请先阅读[已知限制](../../../DISCLAIMER.md#known-limitations)。

态势扫描和报告可在 Windows、macOS 和 Linux 上运行。实际遏制目前需要 Windows，因为连接器的密钥保管库仅支持 Windows。

- 安装和检查工具：[`INSTALL.md`](../../../INSTALL.md)
- 第一次评估，逐步说明：[`QUICKSTART.md`](../../../QUICKSTART.md)
- 通俗易懂的用户指南：[`docs/user/`](../../user/README.md)
- 完整指南（架构、范围预设、安全模型、控制台用法；英文）：[`docs/GUIDE.md`](../../GUIDE.md)

## 合规

Axoltek 帮助你的组织在迈向自身审计的过程中收集证据、发现差距。它把发现项映射到框架控制项，并为审计人员汇总证据。它不是审计意见、鉴证或认证，使用它也不会让任何人符合某项标准。按体系逐一说明的如实立场（英文）：[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](../../COMPLIANCE-AND-CERTIFICATIONS.md)。

## 许可一览

Axoltek 自有的代码、文档和数据采用 [Apache License 2.0](../../../LICENSE)（`Apache-2.0`）许可。

| 事项 | 适用规则 |
|---|---|
| 使用、修改和分享代码 | 可用于任何目的，包括商业用途，免费，依据 [Apache License 2.0](../../../LICENSE) |
| 分享副本或修改版时 | 附上 [`LICENSE`](../../../LICENSE)，保留版权、专利、商标和署名声明以及 [`NOTICE`](../../../NOTICE) 文件，并标明你修改过的文件 |
| Axoltek 的名称、标志和吉祥物 | 保留：它们是 Axoltek 的商标，Axoltek 保留其全部权利。Apache License 不授予使用它们的任何权利（第 6 条），但用于说明作品来源和复制 `NOTICE` 文件的情形除外。请参阅 [`TRADEMARKS.md`](../../../TRADEMARKS.md) |
| 品牌素材（横幅、插图、预告视频、标志文件） | 保留（保留所有权利）：[`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](../../../LICENSES/LicenseRef-Axoltek-Brand-Assets.txt)。你可以在本仓库未经修改的副本中，或在新闻、评论、教育或研究中，原样展示它们；你也可以按未经修改的 Axoltek 在应用和报告中显示的样子展示和分享其标志。其他用途请联系 `brand@axoltek.net` |
| 第三方组件和数据 | 各自保留其自身的许可：[`THIRD-PARTY-NOTICES.md`](../../../THIRD-PARTY-NOTICES.md) |
| Axoltek 手持设备固件 | 不在本仓库中，也不受 Apache License 2.0 约束：它属于专有产品，未公开发布 |

Axoltek 依据许可第 7 条和第 8 条按“原样”（“AS IS”）提供，不附带任何担保；请参阅 [`DISCLAIMER.md`](../../../DISCLAIMER.md)。关于企业使用、支持或合作的问题，请参阅 [`SUPPORT.md`](../../../SUPPORT.md)（`licensing@axoltek.net`）。

*本摘要不构成法律意见；以英文版 [`LICENSE`](../../../LICENSE) 为准。*

## 参与贡献

欢迎贡献。官方仓库由 Axoltek 维护者管理。

- 只有维护者可以合并拉取请求，并由其自行决定；维护者可以拒绝或关闭任何拉取请求。
- 新功能、新依赖、对安全关卡的更改或其他较大的更改，请先开一个 issue。小修复、文档和翻译可以直接提交拉取请求。
- 贡献依据 Apache License 2.0 和一份简短、轻量的 [Contributor License Agreement](../../../CLA.md)（CLA，2.0 版）接受：你保留作品的版权，并授予 Axoltek 使用它的广泛许可，包括在未来的版本中。在拉取请求模板中勾选复选框即表示接受。每个提交还需要一行 DCO `Signed-off-by:`。
- 自动化或无人值守的拉取请求（镜像同步、机器人重构、无人值守的 AI 代理）会不经审查直接关闭。唯一的例外是本项目自己的 Dependabot 更新。
- 你可以依据 Apache License 2.0 复刻本仓库。如果分发或公开修改后的版本，它必须使用自己的名称，并删除或替换品牌素材。任何复刻、镜像或同步都不是 Axoltek 的官方来源，更改只能通过正常且经过审查的拉取请求回到本仓库。

非常欢迎你帮助解决[已知限制](../../../DISCLAIMER.md#known-limitations)。

请阅读中文摘要 [`CONTRIBUTING.md`](CONTRIBUTING.md)，以及英文的 [`CONTRIBUTING.md`](../../../CONTRIBUTING.md)、[`GOVERNANCE.md`](../../../GOVERNANCE.md) 和 [`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md)。问题与帮助：[`SUPPORT.md`](../../../SUPPORT.md)。

## 安全

请通过 GitHub 私密漏洞报告或 `security@axoltek.net` 私下报告漏洞，切勿在公开 issue 中报告。详情和响应目标：[`SECURITY.md`](../../../SECURITY.md)（中文摘要：[`SECURITY.md`](SECURITY.md)）。

## 翻译

以英文文本为准。其他九种语言为机器翻译，尚未经过母语人士审校；非常欢迎提出修正。只有英文版的 [`LICENSE`](../../../LICENSE)、[`NOTICE`](../../../NOTICE)、[`CLA.md`](../../../CLA.md)、[`TRADEMARKS.md`](../../../TRADEMARKS.md)、[`DISCLAIMER.md`](../../../DISCLAIMER.md) 以及 [`LICENSES/`](../../../LICENSES/) 中的许可证文本具有约束力；翻译的摘要仅为方便阅读，如有出入，以英文文本为准。如何参与：[`TRANSLATING.md`](../TRANSLATING.md)。

## 商标

Axoltek(TM)、其标志和美西螈吉祥物是 Axoltek 的未注册商标。Apache License 2.0 不授予任何商标权。你可以复刻本仓库；如果分发修改后的版本，请标明修改过的文件，使用不会引起混淆的不同名称，删除或替换品牌素材，并保留 [`NOTICE`](../../../NOTICE) 文件。其他产品名称是其各自所有者的商标，仅用于说明 Axoltek 可与哪些产品配合使用，并不表示任何关联或认可。请参阅 [`TRADEMARKS.md`](../../../TRADEMARKS.md)。

---

<p align="center"><sub>© 2026 Axoltek (axoltek.net) 及贡献者 · <a href="https://www.axoltek.net">www.axoltek.net</a> · 依据 <a href="../../../LICENSE">Apache License 2.0</a> 许可。按“原样”（“AS IS”）提供，不附带任何担保；请参阅 <a href="../../../DISCLAIMER.md">DISCLAIMER.md</a>。此处内容均不构成法律意见。</sub></p>
