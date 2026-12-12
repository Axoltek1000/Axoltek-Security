<!-- translation: lang=zh-Hans source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 安装

需要“安装”的有两部分：**安全手册技能**（安装到 Claude Code 中）和**评估工具**（安装到操作员的电脑上）。两者可以单独使用，但一起使用才能获得完整的体验。

## 正常使用：安装程序和应用

使用安装程序安装 Axoltek，或在 Axoltek 文件夹中双击 `easy-gui.bat`（Windows）或启动 `./easy-gui.sh`（macOS、Linux）。在应用中，**安全工具** 卡片可通过 **安装** 安装扫描工具，并在每个工具的 **i** 按钮下显示步骤；凭据检查向导的第 5 步会下载漏洞数据。下文标有“高级”的章节用于通过控制台进行安装和检查。

应急会商室、九项预警检查和 Axoltek 的自我安全检查不需要额外安装：它们是应用的一部分（**防御控制台**
选项卡）。可选的 **AI 助手** 需要本地模型服务器（Ollama）和一个模型；应用中的 **AI 助手** 卡片会
显示适合这台电脑和您的 AI 策略的模型大小，并在您确认后安装。没有模型时，一切仍可使用内置的通俗文字正常运行。手机或
平板通过同一本地网络、经由提醒服务加入应急会商室（见完整指南中的 [提醒服务和手机审批](../../GUIDE.md#alert-service-and-phone-approvals)）；手机上不需要安装应用。

## 高级：前提条件 <!-- advanced -->

- **Claude Code**（命令行、桌面版或 IDE 版），用于使用这些技能。
- **Windows PowerShell 5.1+**（推荐 7+）— 这些脚本主要使用的命令行环境。Linux/macOS 用户可以使用对应的 `.sh` 脚本（需要 `jq`）。如果 Windows 提示“running scripts is disabled on this system”（此系统上禁止运行脚本），请运行一次 `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`（或者用 `powershell -ExecutionPolicy Bypass -File <script>` 启动单个脚本）；如果代码仓库来自下载的 ZIP 压缩包，还要对这些脚本运行 `Unblock-File`。
- **Python 3.11+**（已在 3.11、3.12 和 3.13 上测试），用于 Web GUI（`easy-gui`）和报告引擎。GUI 启动器可以在 Python 3.8+ 上启动，但报告引擎未在低于 3.11 的版本上测试过。在 Windows 上，请从 python.org 安装，或运行 `winget install Python.Python.3.12`；仅有 Microsoft Store 的 `python` 别名占位程序是不够的。
- 一个**包管理器**，用于自动安装工具：winget（Win11）、scoop 或 chocolatey；有些工具还需要 pip/git。
- 报告引擎以及 GUI 的信任/情报面板所需的 **Python 包**（jinja2、jsonschema、cryptography；已用哈希锁定）。请安装一次，最好安装在虚拟环境中：

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  启动器（`easy-gui`、`check-prereqs`）在虚拟环境已激活时会使用该环境中的 Python，因此 GUI 会在您安装了这些包的解释器上运行。
- 运行 `tools\check-prereqs.ps1`，查看哪些已经具备、哪些还缺少（它还会报告上述 Python 包能否导入）。

### 可选：凭证检查（读取电脑内部信息）

只有当您希望 Axoltek 登录电脑，读取已安装的软件、更新和设置时才需要（第 2 级及以上，并且需要书面授权记录）。被检查的电脑上不需要额外安装任何东西。

- **Windows 电脑（WinRM）：** 在被检查的电脑上必须开启 WinRM，最好配置 **HTTPS 监听器**（端口 5986），或者在域内可以**按名称通过 Kerberos** 访问。创建一个**专用扫描账户**，只在范围内的电脑上拥有本地管理员权限（例如在该 OU 上使用受限组策略），**不要使用域管理员**；限制它可以登录的位置，并在不扫描时将其停用。Axoltek 从不更改 TrustedHosts、WinRM 设置、防火墙或服务，也从不使用 CredSSP、Basic 或未加密的连接。在运行 Axoltek 的电脑上，使用 Windows PowerShell 5.1 或 PowerShell 7 进行连接。
- **Linux / Unix 服务器（SSH）：** 运行 Axoltek 的电脑上需要 **OpenSSH 客户端 8.0 或更高版本**（Windows 10/11：*设置 > 系统 > 可选功能 > OpenSSH 客户端*；Linux：`openssh-client` 软件包；macOS 已内置）。Axoltek 只使用这个系统客户端，不需要额外的 Python 包。登录**只使用密钥**（您的 SSH 代理、一个密钥文件，或者 GUI 可以在 `~/.ssh/axoltek_scan_ed25519` 为您创建的扫描密钥）；请把对应的公钥交给服务器管理员。**sudo 是可选的，默认关闭**；如果使用，管理员只需允许 GUI 列出的五条只读命令。

分步说明请参阅 GUI 以及 [`docs/user/`](../README.md)；技术约定请参阅 [`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md)。

### 可选：漏洞数据

供应商漏洞数据（Microsoft MSRC、用于 Linux 发行版的 OSV.dev、endoflife.date）**不随** Axoltek **一起提供**。请在需要时下载：使用 GUI 中的漏洞数据按钮，或者运行：

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

这些数据保存在 `data/intel-cache/msrc/`、`data/intel-cache/osv/` 和 `data/intel-cache/eol/` 中（已被 git 忽略，从不包含在导出文件或安装程序中），并且只通过 HTTPS 从 `api.msrc.microsoft.com`、`osv-vulnerabilities.storage.googleapis.com` 和 `endoflife.date` 下载。如果您的网络使用允许列表，请放行这些主机。下载完成后，比对可以离线进行。

### 平台支持

| 功能 | Windows | Linux | macOS |
|---|---|---|---|
| GUI 和报告引擎 | 是 | 是 | 是 |
| 评估运行器（`easy-run`） | 是（推荐 PowerShell 7） | 是（需要 `pwsh`） | 是（需要 `pwsh`） |
| 通过 USB 串口连接设备 | 是（内置） | 需要可选的 `pyserial` 软件包（`pip install pyserial`）；没有它时，桥接程序会改用设备的 Wi-Fi 配对热点，并显示一条警告 | 与 Linux 相同 |
| 已存储机密的静态保护 | Windows DPAPI（按用户） | 基于密码短语 | 基于密码短语 |
| 原生安装程序 | `.exe`（Inno Setup） | `.deb` | `.pkg` |

会改变行为的环境变量列在 [docs/CONFIGURATION.md](../../CONFIGURATION.md) 中；正常使用时不需要设置任何环境变量。

## 1. 安装安全手册（技能）

把本代码仓库添加为 Claude Code 插件市场，然后先安装路由插件，再安装您需要的其他插件：

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

请先安装 `security-router` — 它会把每项任务分派给合适的技能，并强制执行授权关卡。其余插件按需添加（只做身份评估？只需要 router + orchestrator + identity-assessment + reporting）。

## 高级：2. 安装评估工具 <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

只有免费/开源工具会自动安装。商业/免费软件工具（Nessus、Burp Pro、PingCastle、Purple Knight）会列出并附带说明 — 请在获得合适许可证的前提下自行获取。*（Linux/macOS：`tools/install.sh`。）*

安装程序如何选择安装方式（GUI 的**安装**按钮遵循相同的规则）：

- Windows 上的顺序：winget（固定 `--version`）、官方 GitHub 发布版（`release` 条目：下载到一个私有的临时文件夹，在打开压缩包**之前**通过同一个已锁定的文件句柄校验固定的 SHA-256，只把指定的二进制文件解压到 `~/.axoltek-tools/bin`，不执行任何内容）、发布者的官方安装程序（`installer` 条目）、Scoop、Chocolatey（只能在管理员会话中使用）、pipx、pip、PowerShell Gallery、Go（固定 `@vX.Y.Z`）、git。
- **Windows 上的 Nmap** 使用来自 nmap.org 的官方 `nmap-7.993-setup.exe`（winget 只有 2019 年的 Nmap 7.80）。安装程序会校验 nmap.org 摘要文件中公布的 SHA-256，**以及** Authenticode 签名（*Nmap Software LLC*），然后打开 Nmap 自己的安装窗口。这个窗口需要您点击操作，并需要**管理员批准（UAC）**；请保持勾选 **Npcap**。取消权限提示或安装程序会被报告为 *cancelled*（已取消）。
- **Windows 上的 ZAP** 通过 winget 安装（ZAP 2.17.0），它会请求管理员批准，并且还会安装它所需的 Java 17 运行时；GUI 会在开始之前说明这一点。如果没有管理员权限，请改用 Scoop 的 Extras 存储桶（`scoop bucket add extras; scoop install extras/zaproxy`；需要 Java 17 或更高版本）。Axoltek 从不替您添加 Scoop 存储桶：在您自己添加 `extras` 之前，安装计划会显示 *Needs Scoop extras bucket*（需要 Scoop extras 存储桶）以及该命令。
- 有些 Python 工具还不支持最新的 Python：`tools.json` 为它们指定了 pipx 使用的 Python 版本（`pipx install --python 3.13 prowler==5.53.0`），因此请在安装这些工具之前先安装该 Python 版本（python.org）。
- `~/.axoltek-tools/bin` 会被添加到 GUI、`easy-run.ps1`、`run-engagement.ps1` 和 `check-prereqs.ps1` 的 PATH 末尾。如果要在您自己的终端中使用这些工具，请自行添加，例如在 PowerShell 中：`$env:PATH += ";$HOME\.axoltek-tools\bin"`（或者在 Windows 设置中把它添加到您的用户 PATH）。
- Linux/macOS：只有在已经是 root 时才使用 apt / snap（从不弹出 sudo 提示；否则会显示确切的 `sudo apt install ...` 命令），然后是 Homebrew、pipx、pip、Go、git。
- 某个工具可以在 `tools.json` 中用 `"prefer"` 把某些包管理器移到某一操作系统顺序的最前面（只有该操作系统顺序中的名称才有效；其他名称会被忽略）。**Linux 上的 Nikto 和 testssl.sh** 使用 `"prefer": ["git"]`：**安装**按钮会把固定的上游标签（Nikto 2.6.1、testssl.sh 3.2.5）克隆到 `~/.axoltek-tools/<tool>`，检查克隆结果是否正好是固定的提交（`git_commit`；否则会删除克隆，因此被移动的标签或同名分支无法安装其他代码），并在 `~/.axoltek-tools/bin` 中写入一个小型启动器（`nikto`、`testssl.sh`）。两者都会进行身份校验，因此 GUI 和扫描运行器都会优先在该文件夹中查找。只有在 git 不可用时，才会使用发行版软件包（例如 Debian 的 Nikto 2.1.5）。安装期间不会运行克隆中的任何内容。git 版本需要相应的运行组件：Nikto 需要带有 `XML::Writer` 的 Perl（Debian / Ubuntu：`libxml-writer-perl`），testssl.sh 需要 bash、OpenSSL 和 `hexdump`（`bsdextrautils`）；缺少其中某个组件时，安装程序会发出警告，工具面板随后会显示该工具“尚无法启动”，而不会报告成另一个程序。当克隆属于普通用户时，启动器拒绝以 root 身份运行。Nikto 启动器固定了 Nikto 的程序文件夹，因此 Nikto 从不会从启动它时所在的文件夹加载插件。macOS 仍然使用 Homebrew。
- **Linux 上的 Lynis 只从发行版软件包安装**（`apt`），从不通过 git 安装：Lynis 的审计以 root 身份运行，而由您的用户拥有的克隆或启动器可能会被任何以您身份运行的进程替换。GUI 从不以 root 身份运行，因此它会显示 *Needs apt*（需要 apt）以及确切的命令 `sudo apt-get install -y lynis`（`install.sh --tool lynis --allow-sudo` 会替您运行它）。对于较新的上游发布版（Lynis 3.1.7），**i** 指南提供了可选的手动步骤：以 root 身份把 `git clone --depth 1 --branch 3.1.7` 克隆到一个新的 `/opt/lynis` 中（一个只有 root 才能更改的文件夹；如果克隆失败或该文件夹已经存在，请停止），检查只有 root 拥有并能更改它（`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print` 必须不输出任何内容），检查 `git -C /opt/lynis rev-parse HEAD` 输出的是 `2e99f92265760b73fd6b139868eb8d4116624030`，然后以 root 身份在该文件夹中运行 `./lynis audit system`。不会为 Lynis 写入启动器。GUI 会检测发行版软件包（也包括 `/usr/sbin` 中的，Debian 不会把它放进普通用户的 `PATH`）。
- **一键下载官方 GitHub 发布文件仅限 Windows**（Nuclei、Subfinder、httpx、naabu、TruffleHog、Amass，以及 Linux 上的 Gitleaks）。在 macOS 和 Linux 上，**安装**按钮会在电脑上有 Homebrew、apt、snap、pipx 或 Go 时使用它们，安全工具卡片也会在顶部说明这一点。对于这些工具，**i** 按钮还会显示适用于您处理器（amd64 或 arm64）的确切官方文件，以及一份简短的操作说明：用 `curl` 下载压缩包和发布者的校验和文件，用 `sha256sum -c`（Linux）或 `shasum -a 256 -c`（macOS）同时对照固定的 SHA-256 和发布者的校验和文件进行校验（两者都必须输出 `OK`），只解压二进制文件，然后把它复制到 `~/.local/bin`。请确保 `~/.local/bin` 在您的 `PATH` 中。
- 缺少的包管理器**从不会替您安装**：该工具会被报告为 *Needs Go / Scoop*（需要 Go / Scoop），GUI 的 **i** 按钮会显示手动步骤。
- 一次安装一个工具：`tools\install.ps1 -Tool nuclei`（或 `tools/install.sh --tool nuclei`）会输出 `AXOLTEK_RESULT {...}`，退出代码 0 表示已安装，1 表示失败，2 表示未安装任何内容，3 表示被某条供应链规则拒绝。

每个工具在各个操作系统上的手动步骤都保存在 `tools/tool-install-guides.json` 中，安装方式则保存在 `tools/tools.json` 中。请只从官方发布者或显示的确切软件包 ID 安装，校验校验和或签名，在运行脚本之前先阅读它们，绝不要把下载内容直接通过管道传给命令行解释器，并且除非供应商要求，否则避免使用管理员权限。

来自开放仓库（pip、pipx、PowerShell Gallery）的软件包只有在 `tools.json` 固定了其版本时才会安装。随附的每个 winget、pip/pipx、PowerShell Gallery、Go、git、发布版和安装程序条目都已固定版本（所有版本都已于 2026-11-27 对照官方发布版核对过），因此任何安装都不会额外要求确认。apt、snap、brew、Chocolatey 和 Scoop 会安装其渠道提供的版本。在 Linux 上，Nikto 和 testssl.sh 会优先从其固定的 git 标签安装，因为 apt 软件包版本较旧；只有在 git 不可用时，才退而使用 apt，(i) 说明中也会提到这一点。Linux 上的 Lynis 只使用发行版软件包（它的审计以 root 身份运行）；它固定的 git 标签是 (i) 中的一个手动选项。Gophish 没有官方校验和文件，因此从不会通过一键安装。您自行添加且未固定版本的条目会被拒绝，除非您传入 `-AllowUnpinned`（`install.ps1`）或 `--allow-unpinned`（`install.sh`，在 `--category` 模式下也适用）；GUI 则会请您确认。这个开关会接受仓库中最新的发布版。

固定的版本是经过审查的基线。如需升级到较新的发布版，请查看发布者的发行说明，从发布者的校验和文件（或 GitHub API 的资产摘要）中获取新的 SHA-256，然后有意识地更新 `tools/tools.json`；`tools/axoltek/tests/test_tool_pins_and_platforms.py` 中的测试会检查每个条目是否仍然固定了版本。

这些工具是第三方软件，适用各自的许可证（见 `tools/tools.json` 中的 `license` 字段；另请参阅 `THIRD-PARTY-NOTICES.md` 第 4 节）。Axoltek 不分发这些工具；您需要从其发布者处安装它们，并且必须遵守它们的许可证。

最好使用一台**专用的评估工作站** — 在受管理的公司设备上安装安全工具可能需要获得批准，并且可能触发 EDR。

**不要把评估项目数据放在同步文件夹中。** 最好使用本地的、不同步的、加密的克隆（例如 `C:\work\security-playbook`）。如果克隆位于 OneDrive（包括通过 Windows“已知文件夹移动”功能移动的“文档”或“桌面”）、Dropbox、iCloud Drive 或 Google Drive 中，GUI 会改为把评估项目保存在一个按用户划分的私有文件夹中（Windows 上为 `%LOCALAPPDATA%\Axoltek\engagements`），并阻止任何评估项目文件夹处于同步状态的运行，同时提供一键修复按钮**使用本地文件夹（推荐）**。请参阅 [docs/DATA-HANDLING.md](../../DATA-HANDLING.md)。

## 高级：3. 验证 <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

然后按照 [QUICKSTART.md](quickstart.md) 运行您的第一次评估。通俗易懂的用户指南位于 [`docs/user/`](../README.md)。

### 验证下载的安装程序

> **适用于今后的二进制发布版。** 第一个社区发布版只提供源代码：目前还没有可供下载的预构建安装程序或 `SHA256SUMS-*` 文件。如果需要，请使用 `tools/packaging/` 自行构建安装程序。

每个二进制发布版都附带一个校验和文件（`SHA256SUMS-windows.txt`、`SHA256SUMS-deb.txt`、`SHA256SUMS-pkg.txt`）。在运行下载的文件之前，请先校验它：

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

如果安装程序的校验和或签名未通过验证，请不要运行它。

## 说明

- 本代码仓库是公开的。任何包含真实评估项目数据的克隆或分支都请保持私有（请参阅 [SECURITY.md](../../../SECURITY.md)）。
- `engagement/` 下的实时评估项目数据已被 git 忽略，绝不能提交。保留、结束和销毁规则请参阅 [docs/DATA-HANDLING.md](../../DATA-HANDLING.md)。
- 维护者如需验证代码仓库本身（JSON 和技能结构），这些检查只是简单的 `python -c "import json"` / frontmatter grep — 请参阅 [完整指南](../../GUIDE.md#-repository-structure) 中的插件布局说明。
