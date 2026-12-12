<!-- translation: lang=zh-Hans source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 快速入门 — 您的第一次评估

从零开始，直到得到第一份报告。这是一条有引导的路径；[完整指南](../../GUIDE.md) 是完整的参考资料，通俗易懂的用户指南位于 [`docs/user/`](../README.md)。**未经授权，请不要运行任何主动步骤** — 第 3 步就是强制执行这一规则的关卡。

正常使用不需要控制台、文件或命令。双击 `easy-gui.bat`（Windows）或启动 `./easy-gui.sh`（macOS、Linux）：批准、测试目标、测试时间窗口和第 3 级确认都在应用中输入。应用通过一个私有登录链接（`http://127.0.0.1:PORT/?auth=...`）打开，该链接只能使用一次，5 分钟后失效；如需再次登录（浏览器已关闭，或链接已使用或已过期），请再次双击 `easy-gui.bat`（或启动 `./easy-gui.sh`）：应用会在浏览器中以已登录状态打开。下文标有“高级”的编号章节是面向用脚本操作 Axoltek 的人员的控制台流程。

**开始之前：数据将存放在哪里。** 评估项目的数据（扫描结果、证据、报告）会写入评估项目文件夹。如果这个代码仓库位于 OneDrive（包括通过 Windows“已知文件夹移动”功能移动的“文档”或“桌面”）、Dropbox、iCloud Drive 或 Google Drive 中，GUI 会改用一个专用的本地文件夹（Windows 上为 `%LOCALAPPDATA%\Axoltek\engagements\...`，macOS 上为 `~/Library/Application Support/Axoltek/engagements/...`，Linux 上为 `~/.local/share/axoltek/engagements/...`），并在**目标评估项目文件夹**中将其显示为 *Local: ...*。如果运行因 *项目文件夹正在同步到云端* 而被阻止，请按**使用本地文件夹（推荐）**（只需点击一次），或者仅在合同允许使用该云服务时，填写并记录理由后覆盖。请参阅 [`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md)。

**从 GUI 安装扫描工具。** 只有当这台电脑确实能够安装某个工具时（例如通过 winget；或者当该工具在 `tools/tools.json` 中固定了一个经校验和验证的官方发布版本时，优先使用该版本而不是 Scoop），**安全工具**卡片才会显示**安装**按钮；安装进度、结果和日志会显示在该工具下方，安装完成后会重新检测该工具。每个工具都有一个 **i** 按钮，里面有适用于您操作系统、可直接复制粘贴的步骤、官方来源、该工具的许可证，以及一份供应链安全检查清单。Axoltek 从不替您安装包管理器。发布版的二进制文件会放在 `~/.axoltek-tools/bin` 中，Axoltek 自己的脚本会把它加入各自的 PATH；如果您想在终端中运行这些工具，请把它加入您自己的 PATH。每个 winget、pipx/pip、PowerShell Gallery、Go、git 和官方下载条目都固定到经过审查的版本，因此任何安装都不会额外要求您确认“未固定版本”（apt、snap、brew、Chocolatey 和 Scoop 会安装其渠道提供的版本）。在 Windows 上，**Nmap** 使用其经过签名校验的官方安装程序安装：安装窗口需要您点击操作并给予管理员批准（请保持勾选 Npcap），**ZAP**（winget）也会请求管理员批准；GUI 会在这两者之前提醒您。一键下载发布版**仅限 Windows**：在 macOS 和 Linux 上，卡片会说明这一点，**安装**按钮会使用 Homebrew、apt、snap、pipx 或 Go，而 **i** 按钮会提供经校验和验证的下载步骤（请参阅 `INSTALL.md`）。在 Linux 上，Nikto 和 testssl.sh 会优先从其固定的 git 标签安装（并在 `~/.axoltek-tools/bin` 中放置一个启动器）；只有在 git 不可用时，才退而使用 apt。Linux 上的 Lynis 只从发行版软件包安装，因为它的审计以 root 身份运行：如果没有 root 权限，请自行运行 `sudo apt-get install -y lynis`（**i** 按钮还会说明一种可选的手动方式：以 root 身份把较新的发布版安装到 `/opt/lynis`）。

---

## 正常使用：在应用中完成

1. **01 范围与评估项目**：接受可接受使用政策，在“测试什么”中添加要测试的网络或计算机（或在“待处理范围提案”中接受它们），添加绝不能触碰的内容，选择并确认“测试时间窗口”，然后输入批准人的姓名，勾选复选框并点击 **应用授权**。
2. **准备好运行了吗？** 会列出仍缺少的内容。每一项都有一个按钮，可带您到正确的位置；在列表完整之前，开始按钮保持关闭。
3. **02 执行级别**：首次运行请保持第 1 级。第 2 级需逐一勾选您批准的任务；第 3 级需要在应用中完成三项署名确认。
4. 点击 **运行安全评估**。如果评估在风险较高的步骤前询问，请在 **等待批准** 中用您的姓名作出决定。
5. **04 交付物**：打开报告。**比较两次运行** 会显示自上次运行以来的变化。

用于其他计算机的命令（例如为凭据检查准备 Windows 计算机的命令）由应用生成，并已填好您的值，可直接复制。

## 高级：0. 检查您的电脑 <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
报告您的 PowerShell 版本、包管理器、已安装哪些工具，以及报告引擎所需的 Python 包（jinja2、jsonschema、cryptography）能否导入。如果您还没有包管理器，请安装一个（scoop 或 chocolatey），并安装一次这些 Python 包（虚拟环境是可选的，但推荐使用）：

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **出现“running scripts is disabled on this system”（此系统上禁止运行脚本）？** Windows 默认会阻止未签名的本地脚本。您可以只为自己的用户允许运行脚本：
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`；或者不更改策略，只运行单个脚本：`powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`。
> 如果这些文件来自下载的 ZIP 压缩包，还请在此文件夹中运行一次
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File`。

## 高级：1. 安装您需要的工具 <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
根据您的范围需要添加更多类别（`recon`、`cloud`、`identity` 等）。只有免费/开源工具会自动安装。*（Linux/macOS：`tools/install.sh --list`。）*

## 高级：2. 获得授权并搭建评估项目 <!-- advanced -->

确认您已获得签字的授权（请参阅 `scope-and-authorization` 技能），然后运行：

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
这会创建 `engagement/`，其中包含 `scope.json`、`scope.md`、`state.md`、若干文件夹以及一个空白的发现项模板。**现在编辑 `engagement\scope.json`** — 把每一个示例值替换为您真实且已获授权的范围内/范围外地址段、时间窗口、速率上限和披露策略。

> `engagement/` 被有意设置为 git 忽略 — 其中的数据绝不能提交。
> 还请填写 `scope.md` 中的“Data handling, retention & AI processing”（数据处理、保留与 AI 处理）部分。

## 高级：3. 验证范围（安全关卡） <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
在继续之前，修正每一个 **FAIL**（无效的 CIDR、已经过去的时间窗口，或者使用 `values`/`full` 披露模式却没有指定批准人）。警告仅供参考。

**公网目标需要所有权证明**（私有地址段或家庭网络地址段永远不需要）：

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
证明会缓存 30 天。如需 nuclei 的带外检查，请运行您自己的 interactsh 服务器（`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` 会输出操作计划），并在 `scope.json` 中添加 `"oast": {"server": "https://oast.example.org"}`；如果没有这一项，防护机制会添加 `-ni`，因此绝不会使用任何第三方回调服务器。

## 高级：4. 先制定计划，再运行只读侦察 <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
每条命令都会经过范围防护，它会拒绝范围外的目标、破坏性参数、已过期的时间窗口，或存在 `STOP` 文件的情况。结果保存在 `engagement\assets\` 中；每个操作都会记录到 `engagement\activity-log.md`。

> **紧急制动：** 在 `engagement\` 中放置一个名为 `STOP` 的文件（或在 GUI 中按
> **紧急停止**）即可停止一切。这个标志会一直保留，直到有人手动删除它；只要它存在，新的运行就会被拒绝。请先确认没有任何内容仍在运行，
> 然后删除它（或在 GUI 中使用**清除 STOP 标志**）。

### 捷径：引导式启动器（`tools\easy-run.ps1`）

`easy-run.ps1` 封装了第 2–7 步。只有在还没有范围文件时，它才会根据实际环境生成一个*建议的* `scope.json`（它从不覆盖您的文件）。每当它创建或替换 `scope.json`（通过自动生成或 `-ScopeTemplate`）时，都会在运行任何内容之前停下来，以便您检查它并填写 `authorizedBy`；然后不带 `-ScopeTemplate` 再次运行。如果 `scope.json` 已经存在，自动生成的建议会改为写入 `scope.proposed.json`；请自行比较，并手动复制您想要的内容。AI 综合分析**默认关闭**（`-AiProvider none`；`auto` = 仅使用本地 Ollama；云端提供商还需要 `scope.reporting.aiProcessing` 中的同意以及 `-IAcknowledgeThirdPartyTransfer`）。

不带参数双击 `easy-run.bat`（或运行 `./easy-run.sh`）会打开 Axoltek 应用，而不是这个控制台启动器：审批、目标、禁止触碰列表、测试时间窗口和第 3 级确认都在应用中填写，其“**可以运行了吗？**”列表会显示仍然缺少的内容，并提供 **修复** 按钮。要使用这里介绍的控制台启动器，请加上 `--console`（例如 `easy-run.bat --console -Tier 1`）或任意启动器参数，例如 `-Tier 2`（`tools\easy-run.bat` 的行为相同，为旧的快捷方式而保留）。如果控制台运行因问题而停止，窗口会保持打开，方便您阅读提示信息；每次拒绝还会输出一行 `AXOLTEK-BLOCK: <rule-id>`，与应用列表使用的标识相同。

启动器的退出代码（以及 GUI 状态）的含义：

| 退出代码 | GUI 状态 | 含义 / 下一步 |
|---|---|---|
| `0` | `COMPLETED` | 运行已完成。请阅读摘要：被拒绝的任务和未测试的领域都会列出，而不会被隐藏。 |
| `2` | `FAILED` | 在任何内容运行之前就被策略拒绝，例如评估项目已超过其 `retention.json` 中规定的销毁日期。请用 `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>` 结束该项目；只有人工才可以更改 `destroyBy`，并且只有在合同允许时才可以。 |
| `3` | `STOPPED` | `STOP` 标志中止了运行；AI 综合分析和报告生成已被跳过。只有在确认没有任何内容仍在运行之后，才能清除该标志。 |
| `4` | `NEEDS_REVIEW` (*SCOPE REVIEW NEEDED*) | `scope.json` 已被创建或替换（通过自动生成或预设）。请检查目标、排除项和时间窗口，设置 `authorizedBy`，然后再次运行。 |
| `5` | `FAILED` | 评估项目文件夹位于一个同步到云端的文件夹中（DOM-15）。请使用本地评估项目文件夹（GUI：**使用本地文件夹（推荐）**；命令行：在 `docs/DATA-HANDLING.md` 所述的用户专属文件夹下使用 `-EngagementDir`），或者如果合同允许使用该云服务，传入 `-AllowCloudSync "<reason, 10+ characters>"`。仅仅是代码仓库被同步并不会阻止运行。 |
| 其他非零值 | `FAILED` | 某个关卡或步骤失败；消息会说明是哪一个（例如批准人只是占位名称，或缺少第 3 级标志）。 |

在一次运行中，被范围防护拒绝的任务会列为 `DENIED`（防护退出代码 `2`）；而工具本身以代码 2 退出时，会列为 `FAILED (tool exit 2)`（防护退出代码 `10`），因此用法错误绝不会被报告为策略拒绝。

第 2 级和第 3 级**只批准指定名称的任务**。请先制定计划，然后把批准人确认的任务 ID 作为一个以逗号分隔的字符串传入（`ALL` 会被拒绝；未知的 ID 会停止运行；交互模式会列出已知 ID 并询问您）：

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

如果没有提供任务 ID，就不会批准任何新任务，只会运行 `approvals.json` 中已获批准且尚未过期的任务（第 2 级：24 小时，第 3 级：4 小时）。

第 3 级没有默认值。请明确传入每一项批准 — 管理员和 CISO 必须是不同的人 — 并指定第 3 级任务的名称：

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
在此之前，必须由人工编辑 `engagement\scope.json`，把 `tier3Governance.enabled`、`socNotified` 和 `isolatedOrHardenedTargetConfirmed` 设为 `true` — 启动器只会检查它们，否则会以安全方式失败（拒绝运行）。它写出的可打印记录是一份*由操作员声明的*批准记录，不是经过验证的签名，也不是合规证书；而且只有在运行器接受了第 3 级批准之后才会写出（被拒绝的批准不会留下记录）。

### 可选：下载漏洞数据（最好在运行之前；之后即可离线使用）

为了确切地告诉您某台电脑是否缺少某项修复，Axoltek 会使用来自 Microsoft（MSRC）、OSV.dev（Linux 发行版）和 endoflife.date 的供应商数据。这些数据不随 Axoltek 一起提供；由您选择何时下载。在 GUI 中，按漏洞数据的下载按钮（状态行会显示每个来源的数据有多旧）。在命令行中：

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
这些文件保存在这台电脑上的 `data\intel-cache\msrc\`、`osv\` 和 `eol\` 中，从不会被提交或导出。下载的只是批量文件，因此不会发送您的电脑或软件列表。之后，比对将**离线**进行。如需在不连接任何电脑的情况下用更新的数据重新核对之前的扫描，请使用 GUI 中的重新核对功能，或运行 `tools\runner\run-engagement.ps1 ... -RematchOnly`。

### 可选：查看您的电脑内部（凭证检查，第 2 级及以上）

外部扫描只能根据版本标识进行推测。借助您提供的账户，Axoltek 可以登录并**读取**已安装的软件、更新和安全设置。它不会更改任何内容，并且每条命令都会列在证据日志中。在 GUI 中，请按照凭证检查的各个步骤操作（许可、账户、服务器身份、可选的 sudo、检查）。您需要：

1. **书面许可**，并作为评估项目的授权记录保存（谁给予了授权、已签署文件的参考编号和 SHA-256、有效日期、涵盖哪些电脑）。模板：
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md)。
   没有有效的记录，就不会连接任何电脑。
2. **Windows 电脑：** 开启 WinRM，最好通过 **HTTPS**，或者**按名称使用 Kerberos**，并准备一个**专用扫描账户**，只在这些电脑上拥有本地管理员权限（**不是域管理员**）。Axoltek 从不更改 TrustedHosts 或 WinRM 设置。
3. **Linux 服务器：** 这台电脑上的 **OpenSSH 客户端**（Windows：*设置 > 系统 > 可选功能 > OpenSSH 客户端*），以及一个**密钥**（您的 SSH 代理、一个密钥文件，或者由 GUI 为您创建的扫描密钥）。不使用密码。每台服务器的身份指纹只需批准一次；如果之后它发生变化，该服务器会被阻止，直到您有意替换它。
   **sudo 默认关闭**；如果您开启它，只会使用五条固定的只读命令。

密码和密钥从不会被保存。详情：完整指南中的 [凭证检查、漏洞数据与框架证据](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence)（Credentialed checks, vulnerability data and framework evidence）一节。

## 5. 深入检查（技能）

请 Claude 加载相关技能，来完成更深入、需要判断的工作 — 例如*“使用安全手册检查我们的 Active Directory”* — 涵盖身份、云、应用安全、WiFi、检测等方面。任何侵入性操作（漏洞利用、凭证测试、WiFi 射频）都会暂停，等待您的批准（第 2 级）。

## 6. 记录发现项

把 `engagement\findings\_TEMPLATE.md` 为每个发现项复制成一个新文件（例如 `F-0001-...md`）并填写。使用 `risk-scoring` 技能为每个发现项评分。

## 高级：7. 生成报告 <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
这会生成 `engagement\report\posture-report.md`，其中已填好各严重程度的数量和按优先级排序的风险登记表。添加 `-Variant board,itadmin`（或 `regulator`、`insurer`、`all`），即可根据相同的数据生成面向不同读者的版本（`report\variant-*.html`）。请使用 `posture-report-generator` 和 `maturity-benchmark` 技能完成叙述性章节（执行摘要、攻击路径、成熟度基准、路线图）。

**已确认还是潜在？** 每个漏洞发现项都带有一个标记。*Confirmed (credentialed)*（已确认〈凭证检查〉）表示 Axoltek 读取了已安装的软件，且供应商数据显示缺少某项修复。*Potential (version banner)*（潜在〈版本标识〉）只是从外部做出的推测。当凭证检查证明修复已经安装时，这条潜在发现项会被移到 **“已通过凭证检查排除”** 附录中，而不是直接消失。

**框架与审计证据包。** 在 GUI 中或在 `scope.json` 的 `reporting.frameworks` 中选择框架（例如 ISO 27001、SOC 2、PCI DSS、新西兰隐私法）。报告随后会为每个框架显示一个差距视图，您还可以为审计人员生成一个 zip 文件：

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
这是用于说明对应关系的证据，**不是**认证、审计意见或适用性声明（Statement of Applicability）。

组织概况（`data/org-profiles.json`：home、small-office、smb、msp、enterprise、regulated）会建议扫描深度和报告版本；请在 GUI 中选择一个，或运行 `python -m axoltek.profiles recommend --help`。（请从代码仓库根目录运行这些 Python 模块，并先设置 `$env:PYTHONPATH='tools'`（PowerShell）或 `PYTHONPATH=tools`（bash）。）**ai-adversary-defense** 插件会添加一项 AI 攻击者准备情况检查、一份管理员资料包（`docs\templates\ADMIN-PACK.md`），以及针对您自己的 AI 工具的加固措施。

## 高级：8. 基准评估与收尾 <!-- advanced -->

使用 `maturity-benchmark` 按 NZISM / NZ PSR / CIS v8 / Essential Eight / NIST CSF 为各个领域评分，并如实说明哪些内容经过了测试、哪些没有。请按报告的密级保管它；如果披露级别高于 `masked`，它就属于敏感信息 — 请限制访问，并且绝不要提交它。

### 可选：手机上的警报

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
除非您选择启用局域网地址，否则警报服务只在这台电脑上运行。遏制操作始终需要**两个不同的人**各自在自己的手机链接上批准，并且在 `alerting.json` 设置 `execution.live: true` 之前，它只是一次演练。唯一的自动操作是**需选择启用的**诱饵响应：当某个已登记的诱饵被使用时，该诱饵会被禁用，外部来源 IP 会被封锁 1 小时。真实的账户、主机和内部地址从不会被自动处理。详情请参阅完整指南中的 [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals)（警报服务与手机批准）。

### 可选：应急会商室（发现异常时一起决定）

在应用中打开 **防御控制台** 选项卡：

1. **警报检查**：保持九项检查开启，导入日志后按 **立即检查**。出现发现项时，会在
   **作战室** 卡片中打开一个事件。
2. **作战室**：选择事件，阅读卡片（正在发生什么、日常比喻、批准后会做什么、风险），并输入您的全名。要请
   第二位审批人加入，请在 **将作战室链接发送到手机** 中选择此人；链接只会发到此人自己的提醒渠道，且只能在此人
   已登记的手机上使用。
3. 每个人在自己的设备上按 **同意** 或 **拒绝**。在两位不同的人于两台不同的设备上批准之前，
   不会执行任何操作。
4. **Axoltek 自身安全检查**：按 **重新检查**，并处理所有标记为有问题或需要查看的项目。
5. **AI 助手**（可选）：如果已安装本地模型，请勾选 **在作战室中使用 AI 助手**。它负责解释和回答问题，从不批准
   或执行任何操作。

通俗易懂的指南见 [`docs/user/en/user-guide.md`](user-guide.md)（“作战室”）。

### 可选：Axoltek 手持设备

局域网绊线（LAN Tripwire）、新设备监视（New-Device Watch）、网络诊断、WireGuard、旅行路由器、离线语音、Sub-GHz 频谱、红外遥控和 USB 模式，都在设备教程中以 10 种语言逐步讲解：[`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md)。任何会改变设备状态的操作都只能通过 USB 数据线进行。该设备及其固件属于专有产品，不包含在本代码仓库中；该固件未公开发布，不受 Apache License 2.0 约束。

每张 GUI 卡片都有一个 **?** 按钮，提供通俗易懂的帮助；GUI 的标签、帮助和消息已翻译成全部 10 种受支持的语言。有些文字仍会以英文显示：工具名称及其输出、AI 聊天提示、指南截图，以及在本地模型不翻译的语言中的报告正文。

---

### 整个流程一览

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

请参阅 [`examples/sample-engagement/`](../../../examples/sample-engagement/)，查看一个已完成的（虚构）示例，了解最终状态是什么样子。它是只读的：GUI 只会打开它的报告，而且只有在明确指定 `-DemoMode` 时，工具才会接受其中的示例记录。绝不要让真实的运行指向 `examples/`。

## 9. 结束项目

报告交付后，请按照 [`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md) 中的结束流程操作：打包评估项目文件夹并计算其哈希值，完成交接，销毁工作副本（先销毁凭证材料），并保留一份简短的销毁记录。
