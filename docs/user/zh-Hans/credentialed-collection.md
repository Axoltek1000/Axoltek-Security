<!-- translation: lang=zh-Hans source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 查看您的电脑内部（凭证检查）

[返回指南目录](index.md)

*截图正在陆续添加。在此之前，本页中的图片可能无法显示。*

<!-- section: what-it-is -->
## 它的作用

普通扫描从外部查看您的电脑。它只能根据程序向访客显示的版本号，猜测缺少哪些更新。这些猜测在报告中标记为 **潜在（版本标识）**。

进行凭证检查时，Axoltek 会使用您提供的账户登录电脑，并读取：

- 已安装了哪些更新和程序；
- 安全设置，例如防病毒软件、磁盘加密、防火墙和远程桌面。

这样，报告就能确定地说明缺少哪些修复（**已确认（凭证检查）**），以及之前哪些猜测是错误的（**已排除**）。Axoltek 从不更改它所登录的电脑上的任何内容。它运行的每条命令都会列在证据日志中。

<!-- section: before-you-start -->
## 开始之前

您需要：

- 电脑所有者的 **书面许可**。对于您的许可记录未涵盖的任何电脑，Axoltek 都会拒绝登录。
- **第 2 级**。在 **02 · 执行层级与治理** 卡片中选择第 2 级。在第 1 级时，卡片会显示“需要第 2 级。”
- **Windows 电脑**：必须开启 Windows 远程管理（WinRM），最好使用加密的 HTTPS 连接。您的 IT 管理员可以通过组策略完成这项设置。您还需要一个专用的扫描账户，只在这些电脑上拥有本地管理员权限，而不是域管理员账户。
- **Linux 或 Unix 服务器**：运行 Axoltek 的电脑上需要有 OpenSSH 客户端，并且每台服务器上要有一个接受密钥登录的扫描账户。Linux 不使用密码。

[安装指南](install.md)为您的 IT 管理员列出了技术细节。

打开 **查看您的电脑内部（凭证检查）** 卡片。五个选项卡会带您完成各个步骤：**许可**、**登录信息**、**服务器身份**、**管理员检查** 和 **检查并运行**。

![带有五个选项卡的凭证检查卡片](../../../tools/axoltek/tutorial/img/zh-Hans/cred-overview.png)

**没有加入域的 Windows 电脑**（家庭或小型办公室）也可以检查，方法是使用加密的 HTTPS 连接和每台电脑上的本地账户。第 2 步说明具体做法。

<!-- section: step1-permission -->
## 第 1 步：选择允许登录哪些电脑

1. 勾选 **Windows 电脑**、**Linux / Unix 服务器**，或两者都勾选。只勾选所有者以书面形式允许的内容。
2. 勾选在更改后会立即保存。当已保存的许可记录涵盖您勾选的每一类电脑时，卡片顶部的标签会变为绿色；勾选与记录不一致时，会显示黄色提示。

![第 1 步：选择 Windows 电脑和 Linux 服务器](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step1-permission.png)

<!-- section: step1-record -->
## 第 1 步（续）：记录书面许可

勾选框下方是 **书面许可（授权记录）**。Axoltek 用它来决定可以登录哪些电脑，以及可以登录多长时间。

1. 按 **打开许可模板（请让您的律师审阅）**。填写模板，请对方签字，并保存好签字版本。
2. 填写给予许可的人的姓名、职务和所属组织。
3. 在 **对方授予许可的身份** 下，选择 **这些电脑的所有者**，或 **所有者指定的负责人（委托）**。如果是委托，还要填写委托的参考编号，例如合同编号。
4. 填写 **已签署文件的编号** 和 **签署日期**。
5. 用 **选择已签署的文件以计算其指纹** 选择已签署的文件。文件会留在您的电脑上：页面只计算它的 SHA-256 指纹，这样以后文件的任何改动都能被发现。
6. 设置许可的开始和结束日期。Axoltek 不会在这些日期之外登录。
7. 列出涵盖的 Windows 电脑和 Linux 服务器，每行一个地址或范围，例如 `192.0.2.10` 或 `192.0.2.0/24`。填写扫描账户的名称，绝不要填写密码。对于 Windows 电脑，还要选择 **登录方式**：**加密的 HTTPS（推荐）**，或者如果电脑属于 Windows 域，选择 **Kerberos（Windows 域）** 或 **Negotiate（Windows 域）**。
8. 如果有些电脑由其他人管理，例如 IT 服务商或云服务公司，请按 **添加由他人运营的系统**，并同时记录他们的同意。
9. 在 **记录人（您的姓名）** 下填写您的姓名，然后按 **保存许可记录**。

如果缺少某些内容，页面会列出需要先修正的项目。

![书面许可表单](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step1-record.png)

<!-- section: step2-windows -->
## 第 2 步：Windows 电脑的登录信息

首先选择 **这些电脑已加入 Windows 域** 或 **这些电脑没有加入域（家庭 / 小型办公室）**。您的选择会立即保存。下面的步骤适用于域；没有加入域的电脑请参阅下一节。

1. 填写 **Windows 域名**（带点的完整名称，例如 corp.example.com）、**服务账户** 和 **服务账户密码**。
2. 打开 **将读取的内容**，准确查看 Axoltek 会读取什么：Windows 版本和更新、已安装程序列表以及安全设置。
3. 可选但推荐：填写一台电脑的地址，然后按 **在一台电脑上测试**。这只会在那一台电脑上运行一次只读检查。

密码只用于本次运行。它永远不会被保存、永远不会写入日志，也永远不会发送给 AI 服务。出于安全考虑，测试之后密码框会被清空，所以运行评估之前请重新输入密码。

![第 2 步：Windows 登录信息](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## 没有加入域的 Windows 电脑 <!-- gui-generated -->

如果 Windows 电脑属于工作组而不是域，请选择 **这些电脑没有加入域（家庭 / 小型办公室）**。要确认，请在该电脑上打开 **设置 > 系统 > 系统信息**，然后选择 **域或工作组**。打开的窗口会显示 **工作组:**（通常为 `WORKGROUP`），表示这台电脑没有加入域；或者显示 **域:**。此时 Axoltek 这样登录：

- 使用每台电脑上都有的单独标准账户（Remote Management Users 组中的本地账户），从不使用您自己的账户；
- 只通过加密的 HTTPS（端口 `5986`）。请在许可记录（第 1 步）中把 **登录方式** 选为 **加密的 HTTPS（推荐）**；
- 检查每个证书。Axoltek 从不关闭证书检查，从不更改受信任主机列表（`TrustedHosts`），也从不更改任何电脑上的设置。

Axoltek 窗口中也会显示指南的这一部分：在第 2 步打开 **如何让这台电脑信任另一台电脑的证书**，然后按 **显示设置和清理命令**。在该按钮下方，**生成命令** 会为您填好一台计算机的地址和名称，您可以直接复制每个代码块，无需修改。

**1. 在每台要检查的电脑上**，在以 **以管理员身份运行** 打开的 PowerShell 中运行一次这些命令。把 `192.0.2.14` 替换为该电脑的地址，把 `192.0.2.50` 替换为运行 Axoltek 的电脑的地址，把 `PC-NAME` 替换为该电脑的名称，然后一次性粘贴整个代码块（Ctrl+V）并按 Enter。证书必须写明您将在 Axoltek 中输入的地址。这些命令首先保存远程管理当前的设置（保存在 ProgramData 文件夹中的 `axoltek-winrm-before.xml` 文件里），以便清理时恢复原样。由于开启远程管理可能会更改 Windows 远程 UAC 设置，这些命令也会把该设置恢复原样。如果这台电脑已经在使用远程管理（例如其他管理工具），请在运行前先询问设置它的人：此设置会替换已有的 HTTPS 侦听器，并删除未加密的侦听器。

```powershell
# Write down how remote management is set up now, so the clean-up can put it back
$svc = Get-Service WinRM
$state = [ordered]@{
  StartType = [string]$svc.StartType
  Running   = ($svc.Status -eq "Running")
  Listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { $_.Keys -join ";" })
  HttpRules = @(Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
                Where-Object Enabled -eq "True" | ForEach-Object Name)
}

# Standard scanning account (not an administrator), member of Remote Management Users (S-1-5-32-580)
$pw = Read-Host -AsSecureString "Password for the scanning account"
New-LocalUser -Name "axoltek-scan" -Password $pw -Description "Axoltek read-only scan account"
Add-LocalGroupMember -SID "S-1-5-32-580" -Member "axoltek-scan"
Remove-Variable pw

# Turn on Windows Remote Management, then put remote UAC back exactly as it was
$uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacBefore = (Get-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
Enable-PSRemoting -SkipNetworkProfileCheck -Force
if ($null -eq $uacBefore) { Remove-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue }
else { Set-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -Value $uacBefore }

# Certificate that names this computer's address and name; it can only identify this server
# (not a certificate authority, server authentication only), its private key cannot be exported
$cert = New-SelfSignedCertificate -CertStoreLocation Cert:\LocalMachine\My -Subject "CN=PC-NAME" `
  -TextExtension @("2.5.29.17={text}IPAddress=192.0.2.14&DNS=PC-NAME",
                   "2.5.29.19={critical}{text}ca=false",
                   "2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
  -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# No unencrypted listener (skip this if something else on this computer uses it), and switch off
# the built-in unencrypted remote management firewall rules that were not on before
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains "Transport=HTTP" } |
  Remove-Item -Recurse -Force
Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
  Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule

# Port 5986 from the computer that runs Axoltek only
New-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 `
  -RemoteAddress 192.0.2.50 -Action Allow

# Save the earlier state and this certificate's thumbprint for the clean-up
$state.Thumbprint = $cert.Thumbprint
[pscustomobject]$state | Export-Clixml "$env:ProgramData\axoltek-winrm-before.xml"

# Public certificate only (no private key) for the computer that runs Axoltek; write down the thumbprint
Export-Certificate -Cert $cert -FilePath "$env:PUBLIC\PC-NAME-winrm.cer"
$cert.Thumbprint
```

`-SkipNetworkProfileCheck` 让 Windows 即使把网络视为公用网络，也能开启远程管理。在公用网络上，Windows 会向同一本地网络中的其他电脑开放其内置的远程管理防火墙规则（未加密，端口 `5985`）。这些命令会删除未加密的侦听器，并立即重新关闭这些内置规则（除非它们原本就是开启的），因此只有面向运行 Axoltek 的电脑的端口 `5986` 保持开放。

该证书是有意限制的：它被标记为“不是证书颁发机构”，只能用于识别服务器，其私钥无法导出，并在 30 天后过期。以后如果要创建新证书（例如用于新地址），请先运行下面的清理，再重新运行设置。

**2. 在运行 Axoltek 的电脑上**，把被检查电脑“公用”文件夹中的 `.cer` 文件（例如用 USB 闪存盘）复制到您的 **下载** 文件夹；下面的命令会在那里查找它，如果您放在别处，请修改路径。双击打开，在 **详细信息** 选项卡上确认其指纹与最后一条命令显示的相同，并记下指纹以便清理时使用。然后在普通的 PowerShell 窗口中，仅为您自己的用户账户导入它。Windows 会要求您确认：

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

这样您的用户账户就会信任这一个证书（`Cert:\CurrentUser\Root`，即“受信任的根证书颁发机构”存储）。Windows 会用这个存储检查 HTTPS 连接；只放在“受信任人”中的证书是不够的。风险：该存储中的证书通常可以为其他证书担保。如果不加限制，任何持有其私钥的人都可以制作您的账户会信任的证书，冒充任何电脑或网站，而不只是那一台电脑。设置命令会限制这个证书，使其不能为其他证书担保，而且其私钥不能离开那台电脑。不要导入用其他方式创建的证书，并在评估结束后删除它。

**3. 在 Axoltek 第 2 步中：** 输入账户名 `axoltek-scan`（多台电脑有相同的账户名和密码时）或 `PC-NAME\axoltek-scan`（只有一台电脑时），再输入密码，然后点击 **在一台电脑上测试**。

**管理员账户。** Windows 默认会阻止本地账户的远程管理员权限（远程 UAC），因此本地管理员账户会以“拒绝访问”被拒绝。也不要使用内置的 Administrator 账户：Windows 不会对它应用这项阻止，因此它会以完整的管理员权限登录。请改用标准扫描账户：它可以读取大部分内容，少数设置（例如磁盘加密）可能显示为“未评估”。是否关闭远程 UAC（`LocalAccountTokenFilterPolicy`）由所有者决定：这会削弱电脑的保护，Axoltek 从不更改它。

**评估结束后**，撤销设置。在被检查的电脑上，这些命令只删除设置时创建的内容：它们通过设置时保存的指纹找到 HTTPS 侦听器和证书，因此不会动其他证书和侦听器。然后把远程管理恢复到原来的状态。如果原来是关闭的，就重新关闭：关闭 PowerShell 远程处理，关闭内置的远程管理防火墙规则，并停止 Windows Remote Management 服务、把它恢复为原来的启动类型。如果原来就在使用，则保持开启，并在原来有未加密侦听器时把它恢复。在运行 Axoltek 的电脑上，把 `THUMBPRINT` 替换为您记下的指纹。

```powershell
# On the checked computer (PowerShell as administrator)
$saved = "$env:ProgramData\axoltek-winrm-before.xml"
$state = Import-Clixml $saved
# Only the HTTPS listener and the certificate that the setup made (found by the saved thumbprint)
Get-WSManInstance -ResourceURI winrm/config/listener -Enumerate |
  Where-Object { $_.CertificateThumbprint -eq $state.Thumbprint } |
  ForEach-Object { Remove-WSManInstance -ResourceURI winrm/config/listener -SelectorSet @{ Address = $_.Address; Transport = $_.Transport } }
Remove-Item "Cert:\LocalMachine\My\$($state.Thumbprint)"
Remove-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS"
Remove-Item "$env:PUBLIC\PC-NAME-winrm.cer"
Remove-LocalUser -Name "axoltek-scan"

# Put remote management back as it was before the setup
if ($state.Listeners -match "Transport=HTTP(;|$)") {
  # It was in use with an unencrypted listener: put that listener back
  New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force
}
if (-not ($state.Running -and $state.Listeners)) {
  # It was off: switch it off again
  Disable-PSRemoting -Force
  Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
    Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule
  Stop-Service WinRM
  Set-Service WinRM -StartupType $state.StartType
}
Remove-Item $saved

# On the computer that runs Axoltek (normal PowerShell): replace THUMBPRINT with the thumbprint you wrote down
Remove-Item Cert:\CurrentUser\Root\THUMBPRINT
Remove-Item "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer"
```

<!-- section: step2-linux -->
## 第 2 步：Linux 服务器的登录信息

1. 填写 **服务器上的用户名**。
2. 在 **Axoltek 应如何登录？** 下，选择一种方式：
   - **使用我的 SSH 代理（推荐）**。您的密钥保留在 SSH 代理中。选择代理应使用哪个密钥。
   - **使用密钥文件**。从您的 .ssh 文件夹中选择一个密钥。页面只显示密钥名称和指纹；私钥永远不会被页面读取，也不会被发送到任何地方。
   - **为我创建一个扫描密钥**。请参阅下一节。
3. 如果您刚刚添加了密钥，请按 **刷新密钥和代理状态**。
4. 用 **在一台电脑上测试** 测试一台服务器。这需要先信任该服务器的身份（第 3 步）。

![第 2 步：Linux 登录选项](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step2-linux.png)

<!-- section: step2-create-key -->
## 创建扫描密钥

如果您没有密钥，请选择 **为我创建一个扫描密钥**，然后按 **创建扫描密钥**。Axoltek 会在您的 .ssh 文件夹中创建一个新密钥。它从不覆盖已有的密钥。

随后页面会显示：

- **公钥（可以放心分享）**；
- 一行现成的 **用于服务器 authorized_keys 文件的一行（仅限这台电脑使用）**。这一行只允许该密钥从您的电脑登录，并会阻止扫描用不到的转发和终端功能。

按 **复制**，把这一行发给您的服务器管理员。他们会把它作为一行添加到每台服务器上扫描账户主文件夹中的 `.ssh/authorized_keys` 文件里。他们确认之后，回到这里按 **在一台电脑上测试**。

这个扫描密钥没有密码短语，所以任何能读取您用户文件夹的人都可以使用它。请锁好您的电脑，并在评估结束后删除该密钥。

![创建扫描密钥，以及发给服务器管理员的那一行](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step2-create-key.png)

<!-- section: step3-identity -->
## 第 3 步：确认服务器的身份

这一步确保 Axoltek 连接的是您真正的服务器，而不是冒充者。

1. 按 **检查服务器**。地址框留空即可使用发现阶段找到的服务器。
2. 表格会显示每台服务器、它的 **身份指纹** 和 **状态**：
   - **新**：第一次看到；
   - **已受信任**：您之前已批准过；
   - **已变更**：身份与您之前批准的不同（见下文）。
3. 如果可以，请让您的管理员在服务器上运行以下命令并比对指纹：

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. 为每台您认得的服务器勾选 **信任**，或按 **信任所有新服务器** 并确认。
5. 按 **保存受信任的服务器**。

您不信任的服务器会被跳过，报告中也会注明这一点。

![第 3 步：服务器身份表](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## 如果服务器的身份已变更

状态为 **已变更** 的服务器会被阻止。Axoltek 不会登录它。身份变更可能意味着服务器被重建过，也可能意味着有人在冒充您的服务器。

请先询问您的管理员。只有在他们确认服务器确实被重建或更换了密钥之后，才按 **替换受信任的身份** 并确认。这次替换会记录在证据日志中。

![身份已变更的服务器，以及“替换受信任的身份”按钮](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step3-changed.png)

<!-- section: step4-admin -->
## 第 4 步：管理员检查（可选）

有些设置，例如防火墙规则和实际生效的 SSH 设置，只有在拥有管理员权限时才能读取。这一步 **默认关闭**，保持关闭也是安全的：这些设置在报告中会显示为“未评估”。

如果您开启 **允许这些管理员只读命令（sudo）**，Axoltek 只会请求 sudo 运行页面上列出的五条只读命令，不会运行其他任何命令。您的管理员必须先允许这些命令：按给管理员的那一行旁边的 **复制**，然后把它发给管理员。它只允许这几条命令，不多也不少。

![第 4 步：可选的管理员检查及其命令列表](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step4-sudo.png)

<!-- section: step5-review -->
## 第 5 步：检查并运行

检查页面会显示 Axoltek 将登录哪些电脑、以什么方式登录，以及许可的有效期。它还会显示 **这台电脑上的漏洞数据**：公开的安全修复列表有多新。如果它们缺失或过旧，请按 **下载最新的漏洞数据**。请参阅[漏洞数据](vulnerability-content.md)。

一切看起来都没问题时，按 **运行评估** 并确认。登录信息只用于本次运行，永远不会被保存。

![第 5 步：检查页面，以及漏洞数据状态](../../../tools/axoltek/tutorial/img/zh-Hans/cred-step5-review.png)

<!-- section: results -->
## 运行之后：凭证检查结果

**凭证检查结果** 面板列出每台电脑、Axoltek 的登录方式、结果，以及登录失败时的 **处理方法**。例如：

- “……无法连接……”：检查该电脑是否已开机，以及它的防火墙是否允许相应的连接（Windows 为 WinRM，Linux 为 SSH）。
- “……不接受扫描账户的名称或密码”（Windows）或“服务器不接受该密钥”（Linux）：检查账户名称和密码，或请您的管理员添加公钥。
- “此服务器的身份尚未获得批准……”：在第 3 步中信任该服务器，然后再次运行。

**使用最新漏洞数据重新检查** 会在不连接任何电脑的情况下，把已保存的结果与更新的漏洞数据进行比较。[故障排除](troubleshooting.md)列出了所有消息。

![凭证检查结果面板](../../../tools/axoltek/tutorial/img/zh-Hans/cred-results.png)

对于没有加入域的 Windows 电脑，您还可能看到：

- “……不信任……证书……”：按照第 2 步的说明信任那台电脑的证书，然后再测试一次。
- “……没有写明所用的地址……”：输入证书中写明的地址，或请所有者提供一个包含该地址的新证书。
- “电脑拒绝了登录（拒绝访问）……”：检查账户名和密码，并确认该账户属于 Remote Management Users 组；不要使用本地管理员账户。

<!-- section: privacy -->
## 哪些内容会保留，哪些不会

- **保留** 在评估项目文件夹中的内容：已安装软件和更新的列表、读取到的设置、受信任的服务器身份，以及 Axoltek 运行的每条命令的日志。
- **永远不会保留**：密码和私钥。它们永远不会写入磁盘、日志或报告，也永远不会发送给 AI 服务。

在某些国家，软件列表可能属于个人数据（例如某位员工的电脑）。请将评估项目文件夹视为机密。

<!-- section: turn-off -->
## 关闭此功能

在第 1 步中取消勾选电脑类型（更改会立即保存）。下一次运行将只从外部检查每台电脑。评估结束后，请让您的管理员从服务器上删除扫描账户或密钥。
