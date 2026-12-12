<!-- translation: lang=ko source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 컴퓨터 내부 살펴보기(자격 증명 기반 점검)

[가이드 목차로 돌아가기](index.md)

*스크린샷은 현재 추가하는 중입니다. 그때까지는 이 페이지의 그림이 표시되지 않을 수 있습니다.*

<!-- section: what-it-is -->
## 이 기능이 하는 일

일반 스캔은 컴퓨터를 바깥에서 살펴봅니다. 프로그램이 방문자에게 보여 주는 버전 번호를 보고,
어떤 업데이트가 빠져 있는지 짐작할 수밖에 없습니다. 이렇게 짐작한 결과는 보고서에
**잠재적**으로 표시됩니다.

자격 증명 기반 점검에서는 Axoltek이 귀하가 제공한 계정으로 컴퓨터에 로그인하여 다음을 읽습니다.

- 설치된 업데이트와 프로그램
- 백신, 디스크 암호화, 방화벽, 원격 데스크톱 같은 보안 설정

그러면 보고서에서 어떤 수정 사항이 빠져 있는지 확실하게 말할 수 있고(**확인됨**), 앞서 짐작한
내용 중 어떤 것이 틀렸는지도 알 수 있습니다(**해당 없음으로 판명**). Axoltek은 로그인한 컴퓨터에서
아무것도 바꾸지 않습니다. 실행한 모든 명령은 증거 로그에 기록됩니다.

<!-- section: before-you-start -->
## 시작하기 전에

다음이 필요합니다.

- 컴퓨터 소유자의 **서면 허가**. 허가 기록에 포함되지 않은 컴퓨터에는 Axoltek이 로그인을
  거부합니다.
- **Tier 2.** **02 · 실행 Tier & 거버넌스** 카드에서 Tier 2를 선택하십시오. Tier 1에서는 카드에
  “Tier 2에서 사용할 수 있습니다”라고 표시됩니다.
- **Windows 컴퓨터의 경우:** Windows 원격 관리(WinRM)가 켜져 있어야 하며, 가능하면 암호화된
  HTTPS 연결을 사용하십시오. IT 관리자가 그룹 정책으로 설정할 수 있습니다. 또한 해당 컴퓨터에서만
  로컬 관리자 권한을 가진 스캔 전용 계정이 필요합니다. 도메인 관리자 계정은 사용하지 마십시오.
- **Linux 또는 Unix 서버의 경우:** Axoltek을 실행하는 컴퓨터에 OpenSSH 클라이언트가 있어야 하고,
  각 서버에는 키로 로그인할 수 있는 스캔용 계정이 있어야 합니다. Linux에서는 비밀번호를 사용하지
  않습니다.

IT 관리자를 위한 기술적인 세부 사항은 [설치 가이드](install.md)에 있습니다.

**컴퓨터 내부 살펴보기(자격 증명 기반 점검)** 카드를 여십시오. 다섯 개의 탭이 단계를 안내합니다:
**1 허가**, **2 로그인 정보**, **3 서버 신원**, **4 관리자 점검**, **5 검토 및 실행**.

![다섯 개의 탭이 있는 자격 증명 기반 점검 카드](../../../tools/axoltek/tutorial/img/ko/cred-overview.png)

**도메인에 가입되지 않은 Windows 컴퓨터**(가정 또는 소규모 사무실)도 암호화된 HTTPS 연결과 각 컴퓨터의 로컬 계정으로 확인할 수 있습니다. 방법은 2단계에서 설명합니다.

<!-- section: step1-permission -->
## 1단계: 로그인할 수 있는 컴퓨터 선택

1. **Windows 컴퓨터**, **Linux / Unix 서버** 중 하나 또는 둘 다에 체크하십시오. 소유자가
   서면으로 허락한 것만 체크하십시오.
2. 체크는 변경하는 즉시 저장됩니다. 저장된 허가 기록이 체크한 모든 종류의 컴퓨터를 포함하면 카드 위쪽의 표시가 녹색으로 바뀌고, 체크와 기록이 맞지 않으면 노란색 안내가 표시됩니다.

![1단계: Windows 컴퓨터와 Linux 서버 선택](../../../tools/axoltek/tutorial/img/ko/cred-step1-permission.png)

<!-- section: step1-record -->
## 1단계(계속): 서면 허가 기록하기

체크 상자 아래에 **서면 허가(승인 기록)** 영역이 있습니다. Axoltek은 이 기록을 보고 어떤 컴퓨터에
언제까지 로그인해도 되는지 판단합니다.

1. **허가 템플릿 열기(변호사의 검토를 받으십시오)** 버튼을 누르십시오. 템플릿을 작성하고 서명을 받은 뒤,
   서명된 사본을 보관하십시오.
2. 허가를 해 준 사람의 이름, 직책, 소속 조직을 입력하십시오.
3. **허가한 사람의 자격** 아래에서 **이 컴퓨터의 소유자** 또는 **소유자가 책임을 맡긴 사람(위임)**
   중 하나를 선택하십시오. 위임인 경우 계약 번호 같은 위임 근거의 참조 번호도 입력하십시오.
4. **서명된 문서 참조 번호**와 **서명 날짜**를 입력하십시오.
5. **지문을 계산할 서명된 문서를 선택하십시오**에서 서명된 문서를 선택하십시오. 파일은 귀하의
   컴퓨터에 그대로 남습니다. 페이지는 SHA-256 지문만 계산하므로, 나중에 문서가 바뀌면 이를 알아낼 수
   있습니다.
6. 허가의 시작일과 종료일을 지정하십시오. 이 기간 밖에서는 Axoltek이 로그인하지 않습니다.
7. 대상이 되는 Windows 컴퓨터와 Linux 서버를 한 줄에 주소 또는 범위 하나씩 나열하십시오. 예:
   `192.0.2.10` 또는 `192.0.2.0/24`. 스캔용 계정의 이름을 입력하되, 비밀번호는 절대 입력하지
   마십시오. Windows 컴퓨터의 경우 **로그인 방식**도 선택하십시오. 보통은 **암호화된 HTTPS(권장)** 방식을
   고르고, 컴퓨터가 Windows 도메인에 속해 있으면 **Kerberos(Windows 도메인)** 또는
   **Negotiate(Windows 도메인)** 방식을 고를 수도 있습니다.
8. IT 업체나 클라우드 회사처럼 다른 사람이 관리하는 컴퓨터가 있으면, **다른 사람이 운영하는 시스템
   추가**를 누르고 그쪽의 동의도 기록하십시오.
9. **기록자(본인 이름)** 칸에 이름을 입력하고 **허가 기록 저장**을 누르십시오.

빠진 항목이 있으면 페이지에 먼저 고쳐야 할 내용이 표시됩니다.

![서면 허가 양식](../../../tools/axoltek/tutorial/img/ko/cred-step1-record.png)

<!-- section: step2-windows -->
## 2단계: Windows 컴퓨터의 로그인 정보

먼저 **이 컴퓨터들은 Windows 도메인에 가입되어 있습니다** 또는 **이 컴퓨터들은 도메인에 가입되어 있지 않습니다(가정 / 소규모 사무실)**를 선택하십시오. 선택은 바로 저장됩니다. 아래 단계는 도메인용입니다. 도메인에 가입되지 않은 컴퓨터는 다음 섹션을 참조하십시오.

1. **Windows 도메인 이름**(점이 포함된 전체 이름, 예: corp.example.com), **서비스 계정**, **서비스 계정 비밀번호**를 입력하십시오.
2. **읽는 항목**을 열면 Axoltek이 정확히 무엇을 읽는지 볼 수 있습니다: Windows 버전과 업데이트,
   설치된 프로그램 목록, 보안 설정입니다.
3. 선택 사항이지만 권장합니다: 컴퓨터 한 대의 주소를 입력하고 **컴퓨터 한 대에서 테스트**를
   누르십시오. 그 컴퓨터에서만 읽기 전용 점검을 한 번 실행합니다.

비밀번호는 이번 실행에만 사용됩니다. 저장되지 않고, 로그에 기록되지 않으며, AI 서비스로 전송되지
않습니다. 안전을 위해 테스트 후에는 비밀번호 칸이 비워지므로, 평가를 실행하기 전에 다시
입력하십시오.

![2단계: Windows 로그인 정보](../../../tools/axoltek/tutorial/img/ko/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## 도메인에 가입되지 않은 Windows 컴퓨터 <!-- gui-generated -->

도메인 대신 작업 그룹에 속한 Windows 컴퓨터에는 **이 컴퓨터들은 도메인에 가입되어 있지 않습니다(가정 / 소규모 사무실)**를 선택하십시오. 확인하려면 해당 컴퓨터에서 **설정 > 시스템 > 정보**를 열고 **도메인 또는 작업 그룹**을 선택하십시오. 열리는 창에 **작업 그룹:**(대개 `WORKGROUP`)이 표시되면 도메인에 가입되어 있지 않은 것이고, **도메인:**이 표시되면 도메인에 가입된 것입니다. 그러면 Axoltek은 다음과 같이 로그인합니다.

- 각 컴퓨터에 있는 별도의 표준 계정(Remote Management Users 그룹의 로컬 계정)을 사용하며, 본인 계정은 절대 사용하지 않습니다.
- 암호화된 HTTPS(포트 `5986`)만 사용합니다. 허가 기록(1단계)에서 **로그인 방법**으로 **암호화된 HTTPS(권장)**를 선택하십시오.
- 모든 인증서를 확인합니다. Axoltek은 인증서 확인을 끄지 않고, 신뢰할 수 있는 호스트 목록(`TrustedHosts`)을 바꾸지 않으며, 어떤 컴퓨터의 설정도 바꾸지 않습니다.

Axoltek 창에서도 안내서의 이 부분을 볼 수 있습니다. 2단계에서 **이 컴퓨터가 다른 컴퓨터의 인증서를 신뢰하게 하는 방법**을 열고 **설정 및 정리 명령 표시**를 누르십시오. 그 버튼 아래의 **명령 만들기**를 사용하면 컴퓨터 한 대의 주소와 이름이 채워지므로 각 블록을 바꾸지 않고 복사할 수 있습니다.

**1. 확인할 각 컴퓨터에서** **관리자 권한으로 실행**으로 연 PowerShell에서 이 명령을 한 번 실행합니다. `192.0.2.14`를 해당 컴퓨터의 주소로, `192.0.2.50`을 Axoltek을 실행하는 컴퓨터의 주소로, `PC-NAME`을 해당 컴퓨터의 이름으로 바꾼 다음, 블록 전체를 한 번에 붙여 넣고(Ctrl+V) Enter 키를 누르십시오. 인증서에는 Axoltek에 입력할 주소가 적혀 있어야 합니다. 명령은 먼저 현재 원격 관리 설정 상태를 저장하여(ProgramData 폴더의 `axoltek-winrm-before.xml` 파일) 정리할 때 되돌릴 수 있게 합니다. 원격 관리를 켜면 Windows 원격 UAC 설정이 바뀔 수 있으므로, 명령은 그 설정도 원래대로 되돌립니다. 이 컴퓨터에서 이미 원격 관리를 사용하고 있다면(예: 다른 관리 도구) 실행하기 전에 설정한 사람에게 확인하십시오. 이 설정은 기존 HTTPS 수신기를 바꾸고 암호화되지 않은 수신기를 제거합니다.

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

`-SkipNetworkProfileCheck`를 사용하면 Windows가 네트워크를 공용으로 간주할 때도 원격 관리를 켤 수 있습니다. 공용 네트워크에서는 Windows가 기본 제공 원격 관리 방화벽 규칙(암호화되지 않음, 포트 `5985`)을 같은 로컬 네트워크의 다른 컴퓨터에 엽니다. 명령은 암호화되지 않은 수신기를 제거하고 이 기본 제공 규칙을 곧바로 다시 끕니다(원래 켜져 있던 경우 제외). 따라서 열린 채로 남는 것은 Axoltek을 실행하는 컴퓨터용 포트 `5986`뿐입니다.

인증서는 일부러 제한되어 있습니다. "인증 기관 아님"으로 표시되고, 서버를 식별하는 데만 쓸 수 있으며, 개인 키를 내보낼 수 없고, 30일 후에 만료됩니다. 나중에 새 인증서를 만들려면(예: 새 주소용) 먼저 아래의 정리를 실행한 다음 설정을 다시 실행하십시오.

**2. Axoltek을 실행하는 컴퓨터에서** 확인한 컴퓨터의 공용 폴더에 있는 `.cer` 파일을 (예: USB 메모리로) 본인의 **다운로드** 폴더에 복사하십시오. 아래 명령은 그 위치에서 파일을 찾으므로, 다른 곳에 두었다면 경로를 바꾸십시오. 파일을 두 번 클릭하고, **자세히** 탭에서 지문이 마지막 명령이 표시한 것과 같은지 확인한 뒤, 정리할 때 쓸 수 있도록 지문을 적어 두십시오. 그런 다음 일반 PowerShell 창에서 본인 사용자 계정에만 가져오십시오. Windows가 확인을 요청합니다.

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

이렇게 하면 본인 사용자 계정이 그 인증서 하나(`Cert:\CurrentUser\Root`, "신뢰할 수 있는 루트 인증 기관" 저장소)를 신뢰합니다. Windows는 HTTPS 연결을 이 저장소로 확인하며, "신뢰된 사용자"에만 있는 인증서로는 충분하지 않습니다. 위험: 이 저장소의 인증서는 보통 다른 인증서를 보증할 수 있습니다. 제한되지 않은 경우 개인 키를 가진 사람은 그 컴퓨터뿐 아니라 어떤 컴퓨터나 웹사이트에 대해서도 본인 계정이 신뢰하는 인증서를 만들 수 있습니다. 설정 명령은 이 인증서가 다른 인증서를 보증할 수 없고 개인 키가 그 컴퓨터 밖으로 나갈 수 없도록 제한합니다. 다른 방법으로 만든 인증서는 가져오지 말고, 평가가 끝나면 제거하십시오.

**3. Axoltek 2단계에서:** 계정 이름 `axoltek-scan`(여러 컴퓨터에 같은 계정 이름과 비밀번호가 있을 때) 또는 `PC-NAME\axoltek-scan`(컴퓨터 한 대)을 입력하고, 비밀번호를 입력한 뒤 **컴퓨터 한 대에서 테스트**를 누르십시오.

**관리자 계정.** Windows는 기본적으로 로컬 계정의 원격 관리자 권한을 차단하므로(원격 UAC), 로컬 관리자 계정은 "액세스 거부"로 거부됩니다. 기본 제공 Administrator 계정도 사용하지 마십시오. Windows는 이 계정에는 이 차단을 적용하지 않으므로 전체 관리자 권한으로 로그인하게 됩니다. 대신 표준 스캔용 계정을 사용하십시오. 대부분을 읽을 수 있으며, 디스크 암호화 같은 일부 설정은 "평가되지 않음"으로 표시될 수 있습니다. 원격 UAC를 끄는 것(`LocalAccountTokenFilterPolicy`)은 소유자의 결정입니다. 컴퓨터 보호가 약해지며, Axoltek은 이를 절대 변경하지 않습니다.

**평가가 끝나면** 설정을 되돌리십시오. 확인한 컴퓨터에서 명령은 설정이 만든 것만 제거합니다. 설정할 때 저장한 지문으로 HTTPS 수신기와 인증서를 찾으므로 다른 인증서와 수신기는 건드리지 않습니다. 그런 다음 원격 관리를 이전 상태로 되돌립니다. 이전에 꺼져 있었다면 다시 끕니다. PowerShell 원격 기능을 끄고, 기본 제공 원격 관리 방화벽 규칙을 끄고, Windows Remote Management 서비스를 중지하고 이전 시작 유형으로 되돌립니다. 이전에 사용 중이었다면 켜 둔 채로 두고, 암호화되지 않은 수신기가 있었다면 다시 만듭니다. Axoltek을 실행하는 컴퓨터에서는 `THUMBPRINT`를 적어 둔 지문으로 바꾸십시오.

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
## 2단계: Linux 서버의 로그인 정보

1. **서버의 사용자 이름**을 입력하십시오.
2. **Axoltek이 어떤 방식으로 로그인해야 합니까?** 아래에서 한 가지 방식을 선택하십시오.
   - **내 SSH 에이전트 사용(권장).** 키는 SSH 에이전트 안에 그대로 있습니다. 에이전트가 사용할 키를
     선택하십시오.
   - **키 파일 사용.** .ssh 폴더에서 키를 선택하십시오. 키 이름과 지문만 표시되며, 개인 키는
     페이지가 읽지도 않고 어디로도 보내지 않습니다.
   - **스캔용 키를 새로 만들기.** 다음 절을 참고하십시오.
3. 방금 키를 추가했다면 **키 및 에이전트 상태 새로 고침**을 누르십시오.
4. **컴퓨터 한 대에서 테스트**로 서버 한 대를 테스트하십시오. 이 테스트를 하려면 먼저 서버의 신원을
   신뢰해야 합니다(3단계).

![2단계: Linux 로그인 방식 선택](../../../tools/axoltek/tutorial/img/ko/cred-step2-linux.png)

<!-- section: step2-create-key -->
## 스캔용 키 만들기

키가 없다면 **스캔용 키를 새로 만들기**를 선택하고 **스캔용 키 만들기**를 누르십시오. Axoltek이
.ssh 폴더에 새 키를 만듭니다. 기존 키를 덮어쓰는 일은 절대 없습니다.

그러면 페이지에 다음이 표시됩니다.

- **공개 키(공유해도 안전함)**
- 바로 쓸 수 있는 **서버의 authorized_keys 파일에 넣을 줄(이 컴퓨터로 제한됨)**. 이 줄은 귀하의
  컴퓨터에서만 키로 로그인할 수 있게 하고, 스캔에 필요 없는 포워딩과 터미널 기능을 막습니다.

**복사**를 누르고 그 줄을 서버 관리자에게 보내십시오. 관리자는 각 서버에서 스캔용 계정의 홈 폴더에
있는 `.ssh/authorized_keys` 파일에 그 내용을 한 줄로 추가합니다. 관리자가 완료했다고 알려 주면
다시 돌아와 **컴퓨터 한 대에서 테스트**를 누르십시오.

이 스캔용 키에는 암호 문구가 없으므로, 귀하의 사용자 폴더를 읽을 수 있는 사람은 누구나 이 키를
사용할 수 있습니다. 컴퓨터를 잠가 두고, 평가가 끝나면 키를 삭제하십시오.

![스캔용 키 만들기와 서버 관리자에게 보낼 줄](../../../tools/axoltek/tutorial/img/ko/cred-step2-create-key.png)

<!-- section: step3-identity -->
## 3단계: 서버의 신원 확인

이 단계는 Axoltek이 사칭하는 상대가 아니라 진짜 서버와 통신하고 있는지 확인합니다.

1. **서버 확인**을 누르십시오. 주소 칸을 비워 두면 탐색 단계에서 찾은 서버를 사용합니다.
2. 표에 각 서버와 그 **신원 지문**, 그리고 **상태**가 표시됩니다.
   - **새로 발견**: 처음 본 서버입니다.
   - **이미 신뢰함**: 전에 귀하가 승인한 서버입니다.
   - **변경됨**: 신원이 귀하가 승인한 것과 다릅니다(아래 참고).
3. 가능하면 관리자에게 서버에서 다음 명령을 실행해 달라고 하여 지문을 비교하십시오.

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. 알아보는 서버마다 **신뢰**에 체크하거나, **새 서버 모두 신뢰**를 누르고 확인하십시오.
5. **신뢰하는 서버 저장**을 누르십시오.

신뢰하지 않은 서버는 건너뛰며, 보고서에도 그렇게 표시됩니다.

![3단계: 서버 신원 표](../../../tools/axoltek/tutorial/img/ko/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## 서버의 신원이 변경됨으로 표시될 때

**변경됨** 상태인 서버는 차단됩니다. Axoltek은 그 서버에 로그인하지 않습니다. 신원이 바뀌었다는
것은 서버를 다시 설치했다는 뜻일 수도 있고, 누군가 귀하의 서버인 척하고 있다는 뜻일 수도
있습니다.

먼저 관리자에게 물어보십시오. 관리자가 서버를 다시 설치했거나 키를 새로 만들었다고 확인해 준
경우에만 **신뢰하는 신원 교체**를 누르고 확인하십시오. 교체한 내용은 증거 로그에 기록됩니다.

![신원이 변경됨으로 표시된 서버와 신뢰하는 신원 교체 버튼](../../../tools/axoltek/tutorial/img/ko/cred-step3-changed.png)

<!-- section: step4-admin -->
## 4단계: 관리자 점검(선택 사항)

방화벽 규칙이나 실제로 적용되는 SSH 설정 같은 일부 설정은 관리자 권한이 있어야만 읽을 수
있습니다. 이 단계는 **기본적으로 꺼져 있으며**, 꺼 둔 채로 두어도 안전합니다. 그러면 해당 설정은
보고서에 “평가되지 않음”으로 표시됩니다.

**다음 관리자 읽기 전용 명령 허용(sudo)** 옵션을 켜면, Axoltek은 페이지에 나열된 읽기 전용 명령 다섯
개만 실행하도록 sudo에 요청하며 그 밖의 명령은 실행하지 않습니다. 먼저 관리자가 이 명령들을
허용해야 합니다. 관리자용 줄 옆의 **복사**를 눌러 관리자에게 보내십시오. 그 줄은 정확히 이
명령들만 허용하고 그 이상은 허용하지 않습니다.

![4단계: 선택 사항인 관리자 점검과 명령 목록](../../../tools/axoltek/tutorial/img/ko/cred-step4-sudo.png)

<!-- section: step5-review -->
## 5단계: 검토 및 실행

검토 화면에는 Axoltek이 어떤 컴퓨터에 어떤 방식으로 로그인할지, 그리고 허가가 언제까지 유효한지가
표시됩니다. 또한 **이 컴퓨터의 취약점 데이터**도 표시되는데, 보안 수정 사항의 공개 목록이 얼마나
최신인지를 보여 줍니다. 데이터가 없거나 오래되었다면 **최신 취약점 데이터 다운로드**를 누르십시오.
[취약점 데이터](vulnerability-content.md)를 참고하십시오.

모든 내용이 맞으면 **평가 실행**을 누르고 확인하십시오. 로그인 정보는 이번 실행에만 사용되며 절대
저장되지 않습니다.

![5단계: 취약점 데이터 상태가 표시된 검토 화면](../../../tools/axoltek/tutorial/img/ko/cred-step5-review.png)

<!-- section: results -->
## 실행 후: 자격 증명 기반 점검 결과

**자격 증명 기반 점검 결과** 패널에는 컴퓨터마다 Axoltek이 어떻게 로그인했는지, 결과가
어떠했는지가 표시되고, 로그인이 되지 않은 경우에는 **조치 방법**도 표시됩니다. 예를 들면 다음과
같습니다.

- “…연결할 수 없었습니다…”: 컴퓨터가 켜져 있는지, 그리고 그 컴퓨터의 방화벽이 연결(Windows는
  WinRM, Linux는 SSH)을 허용하는지 확인하십시오.
- “…스캔용 계정의 이름 또는 비밀번호를 받아들이지 않았습니다”(Windows) 또는 “서버가 키를 받아들이지
  않았습니다”(Linux): 계정 이름과 비밀번호를 확인하거나, 관리자에게 공개 키를 추가해 달라고
  요청하십시오.
- “이 서버의 신원이 아직 승인되지 않았으므로…”: 3단계에서 서버를 신뢰한 다음 다시 실행하십시오.

**최신 취약점 데이터로 다시 확인**은 어떤 컴퓨터에도 접속하지 않고, 저장된 결과를 더 새로운 취약점
데이터와 비교합니다. 모든 메시지는 [문제 해결](troubleshooting.md)에 나와 있습니다.

![자격 증명 기반 점검 결과 패널](../../../tools/axoltek/tutorial/img/ko/cred-results.png)

도메인에 가입되지 않은 Windows 컴퓨터에서는 다음 메시지도 볼 수 있습니다.

- "...인증서를 신뢰하지 않으므로...": 2단계에 설명된 대로 해당 컴퓨터의 인증서를 신뢰한 뒤 다시 테스트하십시오.
- "...사용한 주소가 적혀 있지 않으므로...": 인증서에 적힌 주소를 입력하거나, 그 주소가 포함된 새 인증서를 소유자에게 요청하십시오.
- "컴퓨터가 로그인을 거부했습니다(액세스 거부)...": 계정 이름과 비밀번호, 그리고 계정이 Remote Management Users 그룹에 있는지 확인하십시오. 로컬 관리자 계정은 사용하지 마십시오.

<!-- section: privacy -->
## 보관되는 것과 보관되지 않는 것

- 평가 폴더에 **보관되는 것**: 설치된 소프트웨어와 업데이트 목록, 읽어 들인 설정, 신뢰하는 서버
  신원, 그리고 Axoltek이 실행한 모든 명령의 로그.
- **절대 보관되지 않는 것:** 비밀번호와 개인 키. 이것들은 디스크, 로그, 보고서에 기록되지 않으며
  AI 서비스로 전송되지도 않습니다.

일부 국가에서는 소프트웨어 목록이 개인정보에 해당할 수 있습니다(예: 직원의 컴퓨터). 평가 폴더는
기밀로 취급하십시오.

<!-- section: turn-off -->
## 기능 끄기

1단계에서 컴퓨터 종류의 체크를 해제하십시오(변경 사항은 바로 저장됩니다). 다음
실행부터는 모든 컴퓨터를 바깥에서만 점검합니다. 평가가 끝나면 관리자에게 서버에서 스캔용 계정이나
키를 삭제해 달라고 요청하십시오.
