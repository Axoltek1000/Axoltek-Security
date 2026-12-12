<!-- translation: lang=zh-Hans source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 家庭与小型办公室评估

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。界面上的确切文字请以文末“界面标签”表为准。

这里包含两项工作：

1. **适合家庭或小型办公室规模的安全检查**。简短、属于第 1 级（只读），用日常用语解释，给出几项清楚的修复建议，而不是一长串技术清单。
2. **Smart Home Assist（智能家居助手）**。Axoltek 手持设备可以充当用户自己的电视、投影仪、风扇、灯和热泵的遥控器。本技能说明其工作方式，最重要的是说明与发送信号有关的安全规则。

**前提条件**：已通过 `scope-and-authorization`（用户拥有该住所或办公室，或持有书面许可），并在 `safety-ruleset` 的约束下工作。绝不询问或保存在那里生活或工作的人的任何细节。在您撰写的任何内容中（发现项、示例、测试、文档），都使用“Home 1”“Lounge”“TV 1”这样的通用名称；绝不使用真实姓名、地址、网络名称，也不要描述某个家庭的情况。

## 第 1 部分：家庭或小型办公室检查

### 第 1 步：选择配置档案

结合 `data/org-profiles.json` 使用 `tools/axoltek/profiles.py`（`recommend_profile(seats, ...)`），并与用户确认所选档案：

| 配置档案 | 适用情况 | 报告版本 | 框架 | 扫描 |
|---|---|---|---|---|
| `home` | 一个家庭 | `home-plain-language`、`it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | 约 1-20 个座席 | `executive`、`it-admin-monday` | NIST CSF 2.0、ASD Essential Eight、CIS Controls v8 | Quick |

两个配置档案都关闭了所有外部连接器（没有 SIEM、EDR、工单系统或通知），默认停留在第 1 级。自动打补丁仅限于在批准的时间窗口内对工作站和笔记本电脑进行；不提供隔离和欺骗诱饵功能。

### 第 2 步：运行检查（分派给专项技能）

| 领域 | 分派给 | 家庭 | 小型办公室 |
|---|---|---|---|
| 网络上有哪些设备（包括智能家居小设备） | `asset-discovery` | 是 | 是 |
| Wi-Fi 和路由器设置 | `wifi-assessment`；使用设备时为 `axoltek-device-and-rf-assessment` | 是 | 是 |
| 已知弱点和缺失的更新 | `vulnerability-scanning`、`patch-and-eol-review` | 是 | 是 |
| 智能电视、摄像头、插座及其他物联网设备 | `ot-ics-and-iot-security`（物联网部分） | 是 | 是 |
| 电子邮件域名（SPF、DKIM、DMARC） | `email-and-domain-security` | 如果家庭拥有域名 | 是 |
| 泄露的机密信息和密码 | `secrets-and-exposure-scanning`、`password-and-credential-audit` | 是 | 是 |
| 正在使用的 AI 工具和智能体 | `ai-llm-and-agentic-posture` | 是 | 是 |
| Microsoft 365 / Google 账户 | `entra-m365-review` | 可选 | 是 |
| 互联网上能看到什么 | `external-exposure-and-ddos-resilience` | 可选 | 是 |
| 备份和勒索软件 | `backup-and-ransomware-resilience` | 可选 | 是 |
| 外部 IT 帮手和应用 | `third-party-and-saas-risk` | 否 | 是 |

任何没有检查的内容都报告为 **“Not assessed”（未评估）**，绝不报告为通过。

### 第 3 步：用通俗的话报告

为家庭生成 `home-plain-language` 版本，为小型办公室生成 `executive` 版本，并且都为负责修复的人生成 `it-admin-monday` 版本（`report-cli-and-variants`、`posture-report-generator`）。开头列出最重要的三到五项修复，说明每项需要多长时间，并避免使用行话。如果用户使用了设备，报告还会包含 Smart Home Assist 部分（第 2 部分第 5 步）。

## 第 2 部分：Smart Home Assist（家庭遥控器）

设备固件是专有的，不在本仓库中（未公开发布，也不受 Apache License 2.0 约束）。以下所有内容都属于开放平台一侧，位于 `tools/axoltek/home/` 和设备指南页面 `docs/axoltek-tutorial/<lang>/infrared.md`。电脑一侧绝不发送信号：它只负责检查、准备并通过 USB 上传，**每一次发送都是在设备上实际按下滚轮**。

### 第 1 步：安全规则（务必告诉用户）

这些规则在设备上强制执行，并由电脑上的 `home/txgate.py`（`policy`、`pair_gate`）、`home/region.py` 和 `home/raw_policy.py` 同步执行。绝不提供绕过它们的方法，也绝不描述任何变通办法。

- **绝不：安防与门禁类设备**。报警器、生命安全设备、大门、车库门、门锁和车辆，绝不发射信号，也绝不配对。它们的遥控器被归类为安防类，其原始信号绝不会被存储或分享。
- **取暖设备：除了在该电器自己的页面上，其他任何地方都只能关闭**。通过图形界面、场景、批量测试以及任何其他途径，取暖器、燃气壁炉、电热毯、烹饪电器、电水壶、干衣机和熨斗都只能被**关闭**，并且要使用经过验证的独立 OFF（关）代码。要打开其中任何一个，必须由能看到该电器的人，在设备上该电器自己的页面上实际按下滚轮。热水器、电动车充电器和水泵的每一次发送都需要这种实际按压。
- **热泵 / 空调**属于“climate”（温控）类：完整的状态（模式、设定温度 16-31 C）只能在设备的热泵遥控器界面上通过实际按压来设置。批量测试和场景仍然只能关闭。没有开机定时，也没有日程安排；只有空调机本身的关机定时。
- **按下才发送**。本版本没有日程安排、局域网、MQTT、Home Assistant、网页遥控或中继发送。在图形界面中输入的发送需要输入确认文字。
- **与无线接收器配对**在本版本中已关闭，即使启用，也只适用于温控设备、风扇、灯、插座、百叶帘和门铃，而且需要先显示警告、输入确认文字，并按下电器上的 PROG / 学习按钮。
- **发射地区**。sub-GHz 发送会对照该地区的频段列表进行检查（例如在新西兰，315 MHz 会被拒绝）。更改地区只能通过 USB 数据线进行：输入地区名称，然后在设备上按下滚轮。与所在国家不同的地区会在报告中显示为一个中级项目。
- 只能用于用户自己的设备。第一次发送之前，请与用户一起阅读 [docs/LEGAL.md 第 3 节](../../../../../docs/LEGAL.md)。

### 第 2 步：添加遥控器

在设备通过 USB 连接的情况下，打开图形界面的 **“家庭遥控器（查找我的代码、导入、已安装的遥控器）”** 面板：

- **“查找我的代码”**：选择电器和品牌（或“I don't know the brand”，不知道品牌），然后按 **“在设备上开始”**。设备一次显示一个候选代码；用户按下滚轮发送，并在设备上回答 YES 或 NO。它绝不会自行跳到下一个。选择 YES 会保存整个遥控器。
- **“从文件导入代码”**：选择 **“格式”**、**“家电类型”**、**“文件来源”** 和 **“名称”**，选择代码文件（最大 512 KB），按 **“检查文件”**，然后按 **“安装到设备”**。检查和安装绝不会发送任何信号。温控类 JSON 文件只会保存用于学习；请改用设备上的热泵遥控器。
- **热泵 / 空调**：在设备上，进入 `5. Infrared > 2. Universal Remote > Heat pump / AC > Full remote set-up`：选择品牌，然后对每个型号系列进行一次 OFF 测试。如果都不起作用，请使用“学习遥控器”（学习到的热泵按键仍然只能关闭）。
- **房间和距离**：把遥控器放到某个房间（Lounge、Bedroom、Office 等），并使用 **“红外距离测试（1、3 和 5 米）”** 检查从用户坐的位置能否控制到。

### 第 3 步：许可与代码来源

`home/bundle.py` 决定哪些内容可以分享或随产品发布：

- **IRDB CSV** 有其自己的限制性许可：用户必须勾选“I obtained this file myself and will use it on my own devices only”（此文件由我本人获取，只会用于我自己的设备）。IRDB 数据绝不会随产品发布、导出或分享。
- 来源不明的文件（“user import”，用户导入）只保留在用户的电脑和设备上。用户在设备上学习到的代码算作用户自己的。
- `tools/axoltek/home/data/universal/` 中随附的万能遥控器库，在 `PROVENANCE.csv` 和 `NOTICE.txt` 中列出了每一组代码的来源和许可。

### 第 4 步：维护者工具（绝不下载任何内容）

- `python -m axoltek.home.libdata --check` 运行随附代码库的发布检查。
- `python -m axoltek.home.libbuild --out <dir> ...` 根据维护者在本地克隆的 git 仓库重建代码库；来源被当作不受信任的数据读取，`--exclude-licence GPL-3.0-only` 可生成仅含宽松许可的版本。
- `python -m axoltek.home.pack verify <file.axopack>` 检查已签名的代码库包（`build` 和 `keygen` 仅供维护者使用；私钥保持离线）。在维护者创建发布密钥之前，设备会拒绝所有代码库包，并且代码库包中绝不包含取暖类或安防类电器。
- `python -m axoltek.home.menu_manifest` 检查设备菜单表是否与 `home/menu_manifest.json` 一致。

### 第 5 步：哪些内容会进入报告

`home/report_log.py` 在 `<engagement>/assets/home-assist-log.jsonl` 中保存记录行：地区更改、配对、被拒绝的发送（只计数）、设备存储状态以及未设置的设备时钟。每一行都会先经过 `raw_policy.sanitize_record()`，因此原始信号时序绝不会进入日志或报告。报告模型把它们显示为 Smart Home Assist 部分。设备捕获结论通过 `axoltek-device-and-rf-assessment` 处理。

## 使用 Axoltek 运行

- **图形界面路径**：组织配置档案选择器（`home` 或 `small-office`），然后是常规的扫描和报告流程；Smart Home Assist 请使用“无线”标签页上的 **“家庭遥控器”** 面板（`home.title`）。
- **设备指南：**`docs/axoltek-tutorial/<lang>/infrared.md`（查找我的代码、导入、家庭遥控器、热泵 / 空调、房间）。
- **输出**：评估项目的发现项和报告；`assets/home-assist-log.jsonl`。
- **层级**：检查属于第 1 级。每一次发送都是用户在设备上的操作，绝不会自动进行。
- **法律：**[docs/LEGAL.md 第 3 节](../../../../../docs/LEGAL.md)（无线电与发射）以及第 9 节（设备与固件许可）。

---

**语言**。如果用户用中文书写，请用中文回答。本文件是 `SKILL.md` 的简体中文版：请使用这里的措辞以及下表中界面的确切标签。命令、参数、文件名和技能名称保留英文。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | 家庭遥控器（查找我的代码、导入、已安装的遥控器） |
<!-- labels:end -->
