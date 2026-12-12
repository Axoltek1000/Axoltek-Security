<!-- translation: lang=zh-Hans source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 凭证主机采集

> 机器翻译，待母语人士审校。以英文 `SKILL.md` 为准。命令、参数、文件名和技能名称保留英文。

从外部扫描只能根据横幅猜测版本。登录主机则可以读取真正安装了什么、存在哪些补丁以及它是如何配置的。这样可以把“潜在”发现项变成已确认的发现项、排除误报，并且让加固检查成为可能。这也是 Axoltek 所做的最敏感的事情，因此每一步都受到管控、只读并且有记录。

**前提条件**：已通过范围检查，主机已列在 `engagement/scope.json` 中，运行处于**第 2 级**，有书面授权记录覆盖每一台主机，并且您在 `safety-ruleset` 的约束下操作。目标上的任何内容都绝不会被更改：每条命令都是只读的，并列在证据日志中。

## 对话中的黄金规则

- **绝不在聊天中索要密码、私钥或密码短语**，也绝不把它们放到命令行、文件或发现项中。用户只在图形界面向导中输入 Windows 登录信息。这些信息只用于一次运行，绝不保存。
- **Linux 只使用密钥**。SSH 代理（推荐）或密钥文件。按照设计，Linux 没有密码选项。
- **告诉用户将读取哪些内容**。向导会列出每一项探测和每一条命令。不在列表中的内容都不会运行。
- **用通俗的语言解释拒绝**。如果关口拒绝了（没有授权记录、时间窗口已过期、主机未被覆盖、登录方式错误、服务器身份不受信任、STOP 标志），就说明没有连接任何主机。请帮助解决原因；不要寻找绕过的方法。

## 规划采集

1. **先取得书面许可**。填写授权记录：谁给予了许可、是所有者还是受托人（附委托依据）、已签署文件的编号、日期和 SHA-256 指纹、开始和结束日期、覆盖的 Windows 和 Linux 主机网段、扫描账户名（绝不包括其密码）以及登录方式。由他人运营的系统（IT 服务商、云服务公司、员工自己的设备）还需要该方的同意。
2. **使用专用的最小权限账户**。每个平台一个只读扫描账户，而不是个人账户或域管理员账户。
3. **Windows（WinRM）**。选择加密的 HTTPS（推荐）、Kerberos 或 Negotiate。Axoltek 绝不使用 Basic、未加密的 WinRM、CredSSP，也绝不更改 TrustedHosts。每台主机会运行三项只读探测：补丁级别、已安装软件（卸载注册表项、修补程序 ID）以及安全设置（防病毒、磁盘加密、防火墙、远程桌面、PowerShell 日志、本地管理员）。密码通过标准输入传给本地 PowerShell 进程，绝不出现在其命令行上。
4. **Linux/Unix（SSH）**。Axoltek 使用系统 OpenSSH 客户端，并且只使用一个密钥：您选择的代理密钥，或者一个密钥文件。向导可以创建一个扫描密钥，并为服务器管理员提供 `authorized_keys` 行（限制为只能从这台电脑使用）。只运行允许列表中的只读命令。
5. **批准每台服务器的身份**。在任何 Linux 登录之前，先检查服务器，并把每个身份指纹与管理员在服务器上看到的指纹进行比较。只连接受信任的服务器。对于身份发生变化的服务器，会立即停止连接，除非明确替换身份，否则不能再次信任它。
6. **管理员检查是可选的**。有些 Linux 设置（实际生效的 SSH 设置、防火墙规则、审计规则）需要 sudo。只有当范围允许 sudo，**并且**本次运行开启了它时才会运行，而且只通过 `sudo -n` 运行列出的只读命令。保持关闭是安全的：这些设置会显示为“not evaluated”（未评估）。

## 解读结果

- **每台主机**：每台电脑都会显示它是如何被访问的（WinRM、SSH、SSH+sudo）以及结果：`ok`、`auth_failed`、`hostkey_mismatch`、`timeout`、`error` 或 `not_attempted`，并附有通俗的“What to do”（怎么办）提示。
- **这些数据用于：**`vulnerability-content-and-correlation` 把软件清单与厂商数据进行匹配；`patch-and-eol-review` 使用补丁级别和停止支持信息；加固规则评估采集到的设置。采集器本身不写任何发现项。
- **缺失的信息不等于通过**。无法读取的设置属于“not evaluated”（未评估），绝不是“compliant”（合规）。请如实报告覆盖情况，包括登录失败的主机。

## 记录发现项

发现项由匹配器生成，采用 `risk-scoring` 的格式：`f-vuln-cred-*`（缺失的修复）、`f-eol-*`（停止支持）、`f-patch-remote-*`（Windows 补丁时长和待安装的更新）以及 `f-harden-*`（每条未通过的加固规则一项），每一项都带有 `confidence: confirmed (credentialed)` 或 `likely (credentialed version)`。框架参考包括 CIS Control 4“安全配置”和 Control 7“持续漏洞管理”、Essential Eight 补丁管理、NZISM，以及为报告选择的框架。通过 `risk-scoring` 评分；通过 `engagement-orchestrator` 安排顺序。

## 安全护栏

- 仅限第 2 级。在每台主机和每条命令之前，都会再次检查层级、授权记录、是否属于范围、测试时间窗口、保留期限、排除项、STOP 标志以及（对于 SSH）受信任的服务器身份。任何一项不通过，都会在连接主机之前停止。
- 始终只读。不在任何目标上安装、更改服务、重启或写入任何内容。
- 机密不进入记录：如果某个记录的输出中出现了机密，该证据文件会被替换为 `[redacted: secret detected]`。
- 范围外和“绝不接触”的系统保持不被触碰。在 `activity-log.md` 中记录这次运行。

## 使用 Axoltek 运行

**图形界面路径**。打开图形界面（Windows 上运行 `easy-gui.bat`，Linux/macOS 上运行 `./easy-gui.sh`）。

1. 在 **02 · 执行层级与治理**（标签键 `gui.card_tier`，帮助 ID `tier`）中选择第 2 级。
2. 打开 **查看您的电脑内部（凭证检查）**（`wiz.cw_title`，帮助 ID `cred.wizard`），按照它的五个步骤操作：
   - **第 1 步，共 5 步：许可**（`wiz.cw_s1_title`，帮助 ID `cred.permission`）：勾选允许的电脑类型，然后填写 **书面许可（授权记录）**（`wiz.cw_auth_legend`，帮助 ID `cred.authrecord`），并按 **保存许可记录**（`wiz.cw_auth_save`）。
   - **第 2 步，共 5 步：登录信息**（`wiz.cw_s2_title`）：**Windows 电脑**（`wiz.cw_2a_title`，帮助 ID `cred.windows_depth`；域登录帮助 ID `cloud.domain`）和 **Linux / Unix 服务器**（`wiz.cw_2b_title`，帮助 ID `cred.linux`）。请先使用 **在一台电脑上测试**（`wiz.cw_test_btn`）。为安全起见，测试后 Windows 密码框会被清空。
   - **第 3 步，共 5 步：确认您的服务器身份**（`wiz.cw_s3_title`，帮助 ID `cred.hostkeys`）：**检查服务器**（`wiz.cw_ks_btn`），比较指纹，然后 **保存受信任的服务器**（`wiz.cw_pins_save`）。
   - **第 4 步，共 5 步：管理员检查（可选）**（`wiz.cw_s4_title`，帮助 ID `cred.sudo`）。
   - **第 5 步，共 5 步：检查并运行**（`wiz.cw_s5_title`，帮助 ID `cred.review`）：检查漏洞数据（帮助 ID `vulndata`），然后按 **运行安全评估**（`gui.btn_run`，帮助 ID `run.controls`）。
3. 阅读 **凭证检查结果**（`wiz.cw_res_title`，帮助 ID `cred.results`）。

**CLI**。推荐使用图形界面。命令行运行方式是 `./tools/easy-run.ps1 -Tier 2`。只有在实际执行的第 2 级或第 3 级运行中，并且设置了 `docs/CONFIGURATION.md` 中所述的单次运行登录变量时，它才会启动采集器。由用户在自己的终端中设置这些变量；绝不要替用户设置、读取或回显它们。Linux 需要 `AXOLTEK_SSH_USER`，再加上 `AXOLTEK_SSH_KEY`（密钥文件路径）或 `AXOLTEK_SSH_AGENT=1` 配合 `AXOLTEK_SSH_AGENT_PUB`；不存在 Linux 密码变量。单个步骤在 `tools` 文件夹中运行：

| 任务 | 命令 |
|---|---|
| 仅 Linux 采集 | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| 仅 Windows 采集（登录信息由图形界面运行路径设置） | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| 对采集到的设置评估加固规则（离线） | `python -m axoltek.patch.hardening_rules ../engagement` |
| 只检查加固规则文件 | `python -m axoltek.patch.hardening_rules --validate-only` |

**输出存放位置（评估项目文件夹）。**

- `assets/software-inventory.json` 和 `assets/host-config.json`（WinRM 和 SSH 的结果按 IP 地址合并），以及 `assets/remote-patch-results.json`（Windows）。
- `credentialed/ssh-host-keys.json`（受信任的服务器身份），快照保存在 `evidence/credentialed/pins/` 中。
- `evidence/credentialed/<run_id>/commands.jsonl`：每台主机运行过的每一条命令。
- `evidence/check-results.jsonl`：已通过检查的正面证据。
- `scope.json`：授权记录以及允许的平台。

**层级**。任何登录都属于第 2 级。离线的加固评估属于第 1 级。

**如何核实**。在 **凭证检查结果** 中，每台范围内的主机都应显示 `ok` 或一个原因。打开 `evidence/credentialed/<run_id>/commands.jsonl`，确认只运行了列出的只读命令。检查评估项目中没有任何文件包含密码。

## 界面标签

下表列出 Axoltek 界面以简体中文显示的确切标签（尚未翻译的标签按英文显示）。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels zh-Hans (do not edit by hand) -->
| Key | English | 简体中文 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 执行层级与治理 |
| `help.tier.title` | 02 · Execution Tier | 02 · 执行层级 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 查看您的电脑内部（凭证检查） |
| `help.cred.wizard.title` | Look inside your computers | 查看您的电脑内部 |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | 第 1 步，共 5 步：许可 |
| `help.cred.permission.title` | Permission | 许可 |
| `wiz.cw_auth_legend` | Written permission (authorization record) | 书面许可（授权记录） |
| `help.cred.authrecord.title` | Written permission record | 书面许可记录 |
| `wiz.cw_auth_save` | Save the permission record | 保存许可记录 |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | 第 2 步，共 5 步：登录信息 |
| `wiz.cw_2a_title` | Windows computers | Windows 电脑 |
| `help.cred.windows_depth.title` | Windows sign-in | Windows 登录 |
| `help.cloud.domain.title` | Windows domain login | Windows 域登录 |
| `wiz.cw_2b_title` | Linux / Unix servers | Linux / Unix 服务器 |
| `help.cred.linux.title` | Linux sign-in | Linux 登录 |
| `wiz.cw_test_btn` | Test on one computer | 在一台电脑上测试 |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | 第 3 步，共 5 步：确认您的服务器身份 |
| `help.cred.hostkeys.title` | Server identity | 服务器身份 |
| `wiz.cw_ks_btn` | Check servers | 检查服务器 |
| `wiz.cw_pins_save` | Save trusted servers | 保存受信任的服务器 |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | 第 4 步，共 5 步：管理员检查（可选） |
| `help.cred.sudo.title` | Administrator checks (sudo) | 管理员检查（sudo） |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | 第 5 步，共 5 步：检查并运行 |
| `help.cred.review.title` | Review before you run | 运行前检查 |
| `help.vulndata.title` | Vulnerability data | 漏洞数据 |
| `gui.btn_run` | Run Security Assessment | 运行安全评估 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 运行、紧急停止与重新开始 |
| `wiz.cw_res_title` | Credentialed results | 凭证检查结果 |
| `help.cred.results.title` | Credentialed results | 凭证检查结果 |
<!-- labels:end -->
