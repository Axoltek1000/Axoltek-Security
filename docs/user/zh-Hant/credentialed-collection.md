<!-- translation: lang=zh-Hant source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 檢視電腦內部（認證式檢查）

[返回指南目錄](index.md)

*螢幕截圖正在陸續加入。在此之前，本頁中的圖片可能無法顯示。*

<!-- section: what-it-is -->
## 這項功能的作用

一般的掃描是從外部查看您的電腦。它只能根據程式向訪客顯示的版本號碼，猜測缺少哪些更新。這些猜測在報告中會標示為 **潛在**。

進行認證式檢查時，Axoltek 會使用您提供的帳戶登入電腦，並讀取：

- 已安裝哪些更新和程式；
- 安全性設定，例如防毒軟體、磁碟加密、防火牆和遠端桌面。

這樣報告就能明確指出缺少哪些修正（**已確認**），以及先前哪些猜測是錯的（**已排除**）。Axoltek 絕不會變更它所登入的電腦上的任何東西。它執行的每一道指令都會列在證據記錄中。

<!-- section: before-you-start -->
## 開始之前

您需要：

- 電腦擁有者的**書面許可**。對於您的許可紀錄沒有涵蓋的任何電腦，Axoltek 都會拒絕登入。
- **Tier 2。** 在 **02 · 執行層級與治理** 卡片中選擇 Tier 2。在 Tier 1 時，卡片會顯示「適用於 Tier 2」。
- **Windows 電腦：** 必須開啟 Windows 遠端管理（WinRM），最好使用加密的 HTTPS 連線。您的 IT 管理員可以透過群組原則完成這項設定。您還需要一個專用的掃描帳戶，只在這些電腦上擁有本機系統管理員權限，而不是網域系統管理員帳戶。
- **Linux 或 Unix 伺服器：** 執行 Axoltek 的電腦上需要有 OpenSSH 用戶端，而且每台伺服器上要有一個接受金鑰登入的掃描帳戶。Linux 不使用密碼。

[安裝指南](../../../INSTALL.md)為您的 IT 管理員列出了技術細節。

開啟 **檢視電腦內部（認證式檢查）** 卡片。五個分頁會帶您完成各個步驟：**1 許可**、**2 登入資訊**、**3 伺服器身分**、**4 系統管理員檢查** 和 **5 檢閱並執行**。

![有五個分頁的認證式檢查卡片](../../../tools/axoltek/tutorial/img/zh-Hant/cred-overview.png)

**沒有加入網域的 Windows 電腦**（家庭或小型辦公室）也可以檢查，方法是使用加密的 HTTPS 連線和每台電腦上的本機帳戶。步驟 2 說明具體做法。

<!-- section: step1-permission -->
## 步驟 1：選擇可以登入哪些電腦

1. 勾選 **Windows 電腦**、**Linux / Unix 伺服器**，或兩者都勾選。只勾選擁有者以書面允許的項目。
2. 勾選在變更後會立即儲存。當已儲存的許可紀錄涵蓋您勾選的每一類電腦時，卡片頂端的標籤會變成綠色；勾選與紀錄不一致時，會顯示黃色提示。

![步驟 1：選擇 Windows 電腦和 Linux 伺服器](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step1-permission.png)

<!-- section: step1-record -->
## 步驟 1（續）：記錄書面許可

勾選方塊下方是 **書面許可（授權紀錄）**。Axoltek 會依據它決定可以登入哪些電腦，以及可以登入多久。

1. 按 **開啟許可範本（請您的律師審閱）**。填寫範本，請對方簽名，並妥善保存簽名後的版本。
2. 輸入給予許可者的姓名、職稱和所屬組織。
3. 在 **對方給予許可的身分是** 下，選擇 **這些電腦的擁有者**，或 **由擁有者指派負責的人（委派）**。如果是委派，也要輸入委派的參考編號，例如合約編號。
4. 輸入 **已簽署文件的參考編號** 和 **簽署日期**。
5. 用 **選擇已簽署的文件以計算其指紋** 選擇已簽署的文件。檔案會留在您的電腦上：頁面只會計算它的 SHA-256 指紋，讓日後對文件的任何變更都能被偵測出來。
6. 設定許可的開始和結束日期。Axoltek 不會在這段日期以外登入。
7. 列出涵蓋的 Windows 電腦和 Linux 伺服器，每行一個位址或範圍，例如 `192.0.2.10` 或 `192.0.2.0/24`。輸入掃描帳戶的名稱，絕對不要輸入密碼。對於 Windows 電腦，還要選擇 **登入方式**：**加密的 HTTPS（建議）**；如果電腦屬於 Windows 網域，也可以選擇 **Kerberos（Windows 網域）** 或 **Negotiate（Windows 網域）**。
8. 如果有些電腦由其他人負責管理，例如 IT 服務商或雲端公司，請按 **新增由他人管理的系統**，並一併記錄他們的同意。
9. 在 **記錄者（您的姓名）** 下輸入您的姓名，然後按 **儲存許可紀錄**。

如果缺少某些內容，頁面會列出需要先修正的項目。

![書面許可表單](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step1-record.png)

<!-- section: step2-windows -->
## 步驟 2：Windows 電腦的登入資訊

首先選擇 **這些電腦已加入 Windows 網域** 或 **這些電腦沒有加入網域（家庭 / 小型辦公室）**。您的選擇會立即儲存。下面的步驟適用於網域；沒有加入網域的電腦請參閱下一節。

1. 輸入 **Windows 網域名稱**（含點的完整名稱，例如 corp.example.com）、**服務帳戶** 和 **服務帳戶密碼**。
2. 開啟 **將讀取的內容**，確切查看 Axoltek 會讀取什麼：Windows 版本和更新、已安裝程式清單，以及安全性設定。
3. 選用但建議執行：輸入一台電腦的位址，然後按 **在一台電腦上測試**。這只會在那一台電腦上執行一次唯讀檢查。

密碼只用於這次執行。它絕不會被儲存、絕不會寫入記錄，也絕不會傳送給 AI 服務。基於安全考量，測試之後密碼方塊會被清空，因此執行評估之前請再輸入一次密碼。

![步驟 2：Windows 登入資訊](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## 沒有加入網域的 Windows 電腦 <!-- gui-generated -->

如果 Windows 電腦屬於工作群組而不是網域，請選擇 **這些電腦沒有加入網域（家庭 / 小型辦公室）**。要確認，請在該電腦上開啟 **設定 > 系統 > 關於**，然後選擇 **網域或工作群組**。開啟的視窗會顯示 **工作群組:**（通常為 `WORKGROUP`），表示這台電腦沒有加入網域；或者顯示 **網域:**。此時 Axoltek 這樣登入：

- 使用每台電腦上都有的單獨標準帳戶（Remote Management Users 群組中的本機帳戶），從不使用您自己的帳戶；
- 只透過加密的 HTTPS（連接埠 `5986`）。請在許可紀錄（步驟 1）中把 **登入方式** 選為 **加密的 HTTPS（建議）**；
- 檢查每個憑證。Axoltek 從不關閉憑證檢查，從不變更受信任主機清單（`TrustedHosts`），也從不變更任何電腦上的設定。

Axoltek 視窗中也會顯示指南的這一部分：在步驟 2 開啟 **如何讓這台電腦信任另一台電腦的憑證**，然後按 **顯示設定與清理命令**。在該按鈕下方，**產生指令** 會為您填好一台電腦的位址和名稱，您可以直接複製每個區塊，無需修改。

**1. 在每台要檢查的電腦上**，在以 **以系統管理員身分執行** 開啟的 PowerShell 中執行一次這些命令。把 `192.0.2.14` 替換為該電腦的位址，把 `192.0.2.50` 替換為執行 Axoltek 的電腦的位址，把 `PC-NAME` 替換為該電腦的名稱，然後一次貼上整個程式碼區塊（Ctrl+V）並按 Enter。憑證必須寫明您將在 Axoltek 中輸入的位址。這些命令會先儲存遠端管理目前的設定（儲存在 ProgramData 資料夾中的 `axoltek-winrm-before.xml` 檔案），以便清理時還原。由於開啟遠端管理可能會變更 Windows 遠端 UAC 設定，這些命令也會把該設定還原。如果這台電腦已經在使用遠端管理（例如其他管理工具），請在執行前先詢問設定它的人：此設定會取代既有的 HTTPS 接聽程式，並移除未加密的接聽程式。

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

`-SkipNetworkProfileCheck` 讓 Windows 即使把網路視為公用網路，也能開啟遠端管理。在公用網路上，Windows 會向同一區域網路中的其他電腦開放其內建的遠端管理防火牆規則（未加密，連接埠 `5985`）。這些命令會移除未加密的接聽程式，並立即重新關閉這些內建規則（除非它們原本就是開啟的），因此只有供執行 Axoltek 的電腦使用的連接埠 `5986` 保持開放。

這個憑證是刻意限制的：它被標記為「不是憑證授權單位」，只能用來識別伺服器，其私密金鑰無法匯出，並在 30 天後到期。之後如果要建立新憑證（例如用於新位址），請先執行下面的清理，再重新執行設定。

**2. 在執行 Axoltek 的電腦上**，把被檢查電腦「公用」資料夾中的 `.cer` 檔案（例如用 USB 隨身碟）複製到您的 **下載** 資料夾；下面的命令會在那裡尋找它，如果您放在別處，請修改路徑。按兩下開啟，在 **詳細資料** 索引標籤上確認其指紋與最後一個命令顯示的相同，並記下指紋以便清理時使用。然後在一般的 PowerShell 視窗中，僅為您自己的使用者帳戶匯入它。Windows 會要求您確認：

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

這樣您的使用者帳戶就會信任這一個憑證（`Cert:\CurrentUser\Root`，即「受信任的根憑證授權單位」存放區）。Windows 會用這個存放區檢查 HTTPS 連線；只放在「受信任的人」中的憑證是不夠的。風險：該存放區中的憑證通常可以為其他憑證擔保。如果不加限制，任何持有其私密金鑰的人都可以製作您的帳戶會信任的憑證，冒充任何電腦或網站，而不只是那一台電腦。設定命令會限制這個憑證，使其不能為其他憑證擔保，而且其私密金鑰不能離開那台電腦。不要匯入用其他方式建立的憑證，並在評估結束後移除它。

**3. 在 Axoltek 步驟 2 中：** 輸入帳戶名稱 `axoltek-scan`（多台電腦有相同的帳戶名稱與密碼時）或 `PC-NAME\axoltek-scan`（只有一台電腦時），再輸入密碼，然後按 **在一台電腦上測試**。

**系統管理員帳戶。** Windows 預設會封鎖本機帳戶的遠端系統管理員權限（遠端 UAC），因此本機系統管理員帳戶會以「存取被拒」被拒絕。也不要使用內建的 Administrator 帳戶：Windows 不會對它套用這項封鎖，因此它會以完整的系統管理員權限登入。請改用標準掃描帳戶：它可以讀取大部分內容，少數設定（例如磁碟加密）可能顯示為「未評估」。是否關閉遠端 UAC（`LocalAccountTokenFilterPolicy`）由擁有者決定：這會削弱電腦的保護，Axoltek 從不變更它。

**評估結束後**，復原設定。在被檢查的電腦上，這些命令只移除設定時建立的內容：它們透過設定時儲存的指紋找到 HTTPS 接聽程式和憑證，因此不會動到其他憑證和接聽程式。然後把遠端管理恢復到原來的狀態。如果原來是關閉的，就重新關閉：關閉 PowerShell 遠端處理，關閉內建的遠端管理防火牆規則，並停止 Windows Remote Management 服務、把它還原為原來的啟動類型。如果原來就在使用，則保持開啟，並在原來有未加密接聽程式時把它還原。在執行 Axoltek 的電腦上，把 `THUMBPRINT` 替換為您記下的指紋。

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
## 步驟 2：Linux 伺服器的登入資訊

1. 輸入 **伺服器上的使用者名稱**。
2. 在 **Axoltek 應該如何登入？** 下，選擇一種方式：
   - **使用我的 SSH 代理程式（建議）。** 您的金鑰會留在 SSH 代理程式中。選擇代理程式應使用哪一把金鑰。
   - **使用金鑰檔。** 從您的 .ssh 資料夾中選擇一把金鑰。頁面只會顯示金鑰名稱和指紋；私密金鑰絕不會被頁面讀取，也不會被傳送到任何地方。
   - **為我建立掃描金鑰。** 請參閱下一節。
3. 如果您剛新增了金鑰，請按 **重新整理金鑰與代理程式狀態**。
4. 用 **在一台電腦上測試** 測試一台伺服器。這需要先信任該伺服器的身分（步驟 3）。

![步驟 2：Linux 登入選項](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step2-linux.png)

<!-- section: step2-create-key -->
## 建立掃描金鑰

如果您沒有金鑰，請選擇 **為我建立掃描金鑰**，然後按 **建立掃描金鑰**。Axoltek 會在您的 .ssh 資料夾中建立一把新金鑰。它絕不會覆寫既有的金鑰。

接著頁面會顯示：

- **公開金鑰（可以安全分享）**；
- 一行現成的 **要加入伺服器 authorized_keys 檔案的設定行**。這一行只允許該金鑰從您的電腦登入，並封鎖掃描用不到的轉送和終端機功能。

按 **複製**，把這一行傳給您的伺服器管理員。他們會把它當作一行，加入每台伺服器上掃描帳戶家目錄中的 `.ssh/authorized_keys` 檔案。他們確認後，回到這裡按 **在一台電腦上測試**。

這把掃描金鑰沒有設定密碼片語，因此任何能讀取您使用者資料夾的人都可以使用它。請將電腦上鎖，並在評估結束後刪除這把金鑰。

![建立掃描金鑰，以及要給伺服器管理員的那一行](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step2-create-key.png)

<!-- section: step3-identity -->
## 步驟 3：確認伺服器的身分

這個步驟確保 Axoltek 是在與您真正的伺服器通訊，而不是與冒充者通訊。

1. 按 **檢查伺服器**。位址方塊留空，即可使用探索階段找到的伺服器。
2. 表格會顯示每台伺服器、它的 **身分指紋** 和 **狀態**：
   - **新的**：第一次看到；
   - **已受信任**：您先前已核准過；
   - **已變更**：身分與您先前核准的不同（請見下文）。
3. 如果可以，請您的管理員在伺服器上執行以下指令，並比對指紋：

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. 為每台您認得的伺服器勾選 **信任**，或按 **信任所有新伺服器** 並確認。
5. 按 **儲存受信任的伺服器**。

您不信任的伺服器會被略過，報告中也會註明這一點。

![步驟 3：伺服器身分表](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## 如果伺服器的身分「已變更」

狀態為 **已變更** 的伺服器會被封鎖。Axoltek 不會登入它。身分變更可能代表伺服器曾經重建，也可能代表有人正在冒充您的伺服器。

請先詢問您的管理員。只有在他們確認伺服器確實已重建或更換了金鑰之後，才按 **取代受信任的身分** 並確認。這次取代會記錄在證據記錄中。

![身分「已變更」的伺服器，以及「取代受信任的身分」按鈕](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step3-changed.png)

<!-- section: step4-admin -->
## 步驟 4：系統管理員檢查（選用）

有些設定，例如防火牆規則和實際生效的 SSH 設定，只有具備系統管理員權限才能讀取。這個步驟**預設為關閉**，保持關閉也是安全的：這些設定在報告中會顯示為「未評估」。

如果您開啟 **允許這些系統管理員唯讀指令（sudo）**，Axoltek 只會請 sudo 執行頁面上列出的五道唯讀指令，不會執行其他任何指令。您的管理員必須先允許這些指令：按要給管理員的那一行旁邊的 **複製**，然後傳給管理員。它只允許這幾道指令，不多也不少。

![步驟 4：選用的系統管理員檢查及其指令清單](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step4-sudo.png)

<!-- section: step5-review -->
## 步驟 5：檢閱並執行

檢閱畫面會顯示 Axoltek 將登入哪些電腦、以什麼方式登入，以及許可的有效期限。它也會顯示 **這台電腦上的弱點資料**：公開的安全性修正清單有多新。如果資料不存在或已經過舊，請按 **下載最新的弱點資料**。請參閱[弱點資料](vulnerability-content.md)。

一切看起來都正確時，按 **執行評估** 並確認。登入資訊只用於這次執行，絕不會被儲存。

![步驟 5：檢閱畫面，以及弱點資料狀態](../../../tools/axoltek/tutorial/img/zh-Hant/cred-step5-review.png)

<!-- section: results -->
## 執行之後：認證式檢查結果

**認證式檢查結果** 面板會列出每台電腦、Axoltek 的登入方式、結果，以及登入失敗時的 **處理方式**。例如：

- 「無法……連線到……」：確認該電腦已開機，而且它的防火牆允許相應的連線（Windows 為 WinRM，Linux 為 SSH）。
- 「這台電腦不接受掃描帳戶的名稱或密碼」（Windows）或「伺服器不接受此金鑰」（Linux）：檢查帳戶名稱和密碼，或請您的管理員加入公開金鑰。
- 「此伺服器的身分尚未核准……」：在步驟 3 中信任該伺服器，然後再執行一次。

**以最新弱點資料重新檢查** 會在不連線到任何電腦的情況下，把已儲存的結果與較新的弱點資料進行比對。[疑難排解](troubleshooting.md)列出了所有訊息。

![認證式檢查結果面板](../../../tools/axoltek/tutorial/img/zh-Hant/cred-results.png)

對於沒有加入網域的 Windows 電腦，您還可能看到：

- 「……不信任……憑證……」：依照步驟 2 的說明信任那台電腦的憑證，然後再測試一次。
- 「……沒有寫明所用的位址……」：輸入憑證中寫明的位址，或請擁有者提供一個包含該位址的新憑證。
- 「電腦拒絕了登入（存取被拒）……」：檢查帳戶名稱與密碼，並確認該帳戶屬於 Remote Management Users 群組；不要使用本機系統管理員帳戶。

<!-- section: privacy -->
## 哪些內容會保留，哪些不會

- **會保留**在委託資料夾中的內容：已安裝軟體和更新的清單、讀取到的設定、受信任的伺服器身分，以及 Axoltek 執行過的每一道指令的記錄。
- **絕不保留：** 密碼和私密金鑰。它們絕不會寫入磁碟、記錄或報告，也絕不會傳送給 AI 服務。

在某些國家，軟體清單可能屬於個人資料（例如某位員工的電腦）。請將委託資料夾視為機密。

<!-- section: turn-off -->
## 關閉這項功能

在步驟 1 中取消勾選電腦類型（變更會立即儲存）。下一次執行只會從外部檢查每台電腦。評估結束後，請您的管理員從伺服器上移除掃描帳戶或金鑰。
