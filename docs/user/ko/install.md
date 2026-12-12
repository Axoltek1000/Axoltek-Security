<!-- translation: lang=ko source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 설치

"설치"하는 것은 두 가지입니다. **플레이북 스킬**(Claude Code 에 설치)과
**평가 도구**(운영자의 컴퓨터에 설치)입니다. 둘 중 하나만 사용할 수도 있지만,
함께 사용해야 모든 기능을 활용할 수 있습니다.

## 일반 사용: 설치 프로그램과 앱

Axoltek은 설치 프로그램으로 설치하거나, Axoltek 폴더에서 `easy-gui.bat`(Windows)을 두 번 클릭하거나 `./easy-gui.sh`(macOS, Linux)를 시작합니다. 앱에서는 **보안 도구** 카드의 **설치**로 스캔 도구를 설치하고, 각 도구의 **i** 버튼에서 단계를 볼 수 있으며, 자격 증명 검사 마법사의 5단계에서 취약점 데이터를 다운로드합니다. 아래에서 '고급'으로 표시된 절은 콘솔에서 설치하고 확인하기 위한 것입니다.

대응 회의실, 9개 경고 점검, Axoltek 자체 안전 점검에는 추가로 필요한 것이 없습니다. 앱의 일부입니다
(**방어 콘솔** 탭). 선택 기능인 **AI 도우미**에는 로컬 모델 서버(Ollama)와 모델이 필요합니다. 앱의
**AI 도우미** 카드는 이 컴퓨터와 AI 정책에 맞는 모델 크기를 보여 주고, 확인을 받은 뒤 설치합니다. 모델이
없어도 내장된 쉬운 말 문장으로 모든 기능이 작동합니다. 휴대폰이나 태블릿은 같은 로컬 네트워크에서 알림 서비스를
통해 대응 회의실에 참여합니다(전체 가이드의 [알림 서비스와 휴대폰 승인](../../GUIDE.md#alert-service-and-phone-approvals) 참조). 휴대폰에는 앱을 설치하지 않습니다.

## 고급: 사전 요구 사항 <!-- advanced -->

- 스킬을 사용하려면 **Claude Code**(CLI, 데스크톱 또는 IDE)가 필요합니다.
- **Windows PowerShell 5.1+**(7+ 권장) — 스크립트가 주로 사용하는 셸입니다.
  Linux/macOS 사용자는 `.sh` 버전을 사용할 수 있습니다(`jq` 필요). Windows에서
  "running scripts is disabled on this system"(이 시스템에서는 스크립트를 실행할 수 없습니다)이라고 표시되면
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` 를 한 번 실행하고(또는
  `powershell -ExecutionPolicy Bypass -File <script>` 로 스크립트를 시작하고), 저장소를 다운로드한 ZIP에서 꺼냈다면
  스크립트에 `Unblock-File` 을 실행하십시오.
- 웹 GUI(`easy-gui`)와 보고서 엔진에는 **Python 3.11+**(3.11, 3.12, 3.13에서 테스트됨)가 필요합니다.
  GUI 실행기는 Python 3.8+ 에서도 시작되지만, 보고서 엔진은 3.11 미만에서 테스트되지 않았습니다.
  Windows에서는 python.org 에서 설치하거나 `winget install Python.Python.3.12` 로 설치하십시오. Microsoft Store 의 `python`
  별칭 스텁만으로는 충분하지 않습니다.
- 도구를 자동으로 설치하려면 **패키지 관리자** 가 필요합니다: winget(Win11), scoop 또는
  chocolatey. 일부 도구에는 pip/git 도 필요합니다.
- 보고서 엔진과 GUI의 신뢰/인텔리전스 패널에 필요한 **Python 패키지**(jinja2,
  jsonschema, cryptography; 해시로 고정됨). 가능하면 가상 환경에서 한 번 설치하십시오.

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  실행기(`easy-gui`, `check-prereqs`)는 가상 환경이 활성화되어 있으면 그 환경의 Python 을 사용하므로,
  GUI는 패키지를 설치한 인터프리터에서 실행됩니다.
- `tools\check-prereqs.ps1` 을 실행하면 무엇이 있고 무엇이 빠져 있는지 확인할 수 있습니다(위의 Python 패키지를
  불러올 수 있는지도 알려 줍니다).

### 선택 사항: 자격 증명 기반 점검(컴퓨터 내부 읽기)

Axoltek이 컴퓨터에 로그인해 설치된 소프트웨어, 업데이트, 설정을 읽게 하려는 경우에만 필요합니다
(Tier 2 이상, 서면 승인 기록 필요). 점검 대상 컴퓨터에는 아무것도 추가로 설치되지
않습니다.

- **Windows 컴퓨터(WinRM):** 점검 대상 컴퓨터에서 WinRM 이 켜져 있어야 하며,
  가능하면 **HTTPS 리스너**(포트 5986)를 사용하거나 도메인 안에서 **Kerberos 를 사용해 이름으로** 연결할 수 있어야
  합니다. 범위에 포함된 컴퓨터에서만 로컬 관리자 권한을 가진 **스캔 전용 계정** 을 만드십시오(예: 해당 OU 에
  Restricted Groups 정책 적용). **Domain Admin 은 사용하지 마십시오**.
  이 계정이 로그인할 수 있는 곳을 제한하고, 스캔하지 않을 때는 비활성화하십시오. Axoltek은
  TrustedHosts, WinRM 설정, 방화벽, 서비스를 절대 변경하지 않으며, CredSSP, Basic 또는
  암호화되지 않은 연결을 절대 사용하지 않습니다. Axoltek을 실행하는 컴퓨터에서는 Windows PowerShell 5.1 또는 PowerShell 7
  을 사용해 연결합니다.
- **Linux / Unix 서버(SSH):** Axoltek을 실행하는 컴퓨터에 **OpenSSH 클라이언트 버전 8.0 이상** 이 있어야 합니다
  (Windows 10/11: *설정 > 시스템 > 선택적 기능 > OpenSSH 클라이언트*;
  Linux: `openssh-client` 패키지; macOS 에는 기본으로 포함되어 있습니다). Axoltek은 이 시스템 클라이언트만
  사용하며, 추가 Python 패키지는 필요하지 않습니다. 로그인은 **키로만** 합니다(SSH 에이전트, 키 파일, 또는 GUI가
  `~/.ssh/axoltek_scan_ed25519` 에 만들 수 있는 스캔 키). 짝이 되는 공개 키를 서버
  관리자에게 전달하십시오. **sudo는 선택 사항이며 기본적으로 꺼져 있습니다**. 사용하는 경우 관리자는 GUI에 나열된
  읽기 전용 명령 다섯 개만 허용합니다.

단계별 안내는 GUI와 [`docs/user/`](../README.md)에 있으며, 기술
사양은 [`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md)에 있습니다.

### 선택 사항: 취약점 데이터

공급업체 취약점 데이터(Microsoft MSRC, Linux 배포판용 OSV.dev, endoflife.date)는
Axoltek에 **포함되어 있지 않습니다**. 필요할 때 GUI의 취약점 데이터 버튼을 누르거나
다음 명령으로 다운로드하십시오.

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

데이터는 `data/intel-cache/msrc/`, `data/intel-cache/osv/`, `data/intel-cache/eol/` 에 저장되며
(git에서 제외되고, 내보내기나 설치 프로그램에 절대 포함되지 않음),
`api.msrc.microsoft.com`, `osv-vulnerabilities.storage.googleapis.com`,
`endoflife.date` 에서만 HTTPS 로 다운로드됩니다. 네트워크에서 허용 목록을 사용한다면 이 호스트들을 허용하십시오.
다운로드한 뒤에는 대조 작업이 오프라인으로 실행됩니다.

### 플랫폼 지원

| 기능 | Windows | Linux | macOS |
|---|---|---|---|
| GUI 및 보고서 엔진 | 예 | 예 | 예 |
| 평가 실행기(`easy-run`) | 예(PowerShell 7 권장) | 예(`pwsh` 필요) | 예(`pwsh` 필요) |
| USB 직렬 연결을 통한 장치 | 예(기본 포함) | 선택 사항인 `pyserial` 패키지 필요(`pip install pyserial`). 없으면 브리지가 장치의 Wi-Fi 페어링 AP 로 대체하고 경고를 표시합니다 | Linux와 같음 |
| 저장된 비밀 정보의 저장 시 보호 | Windows DPAPI(사용자별) | 암호 문구 기반 | 암호 문구 기반 |
| 기본 설치 프로그램 | `.exe` (Inno Setup) | `.deb` | `.pkg` |

동작을 바꾸는 환경 변수는
[docs/CONFIGURATION.md](../../CONFIGURATION.md)에 나와 있습니다. 일반적인 사용에는 필요하지 않습니다.

## 1. 플레이북(스킬) 설치하기

이 저장소를 Claude Code 플러그인 마켓플레이스로 추가한 다음, 먼저 라우터를 설치하고
필요한 플러그인을 설치하십시오.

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

`security-router` 를 먼저 설치하십시오 — 모든 작업을 알맞은 스킬로 연결하고
승인 관문을 적용합니다. 나머지는 필요에 따라 추가하십시오(ID 평가만 하는 경우라면
router + orchestrator + identity-assessment + reporting 이면 충분합니다).

## 고급: 2. 평가 도구 설치하기 <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

자동으로 설치되는 것은 무료/오픈 소스 도구뿐입니다. 상용/프리웨어 도구(Nessus, Burp
Pro, PingCastle, Purple Knight)는 안내와 함께 목록에 표시됩니다 — 올바른 라이선스로 직접
구하십시오. *(Linux/macOS: `tools/install.sh`)*

설치 프로그램이 선택하는 방식은 다음과 같습니다(GUI의 **설치** 버튼도 같은 규칙을 따릅니다).

- Windows 순서: winget(고정된 `--version`), 공식 GitHub 릴리스(`release` 항목:
  개인 임시 폴더에 다운로드하고, 고정된 SHA-256 을 아카이브를 열기 **전에** 같은 잠긴 파일 핸들로
  확인하며, 지정된 바이너리만
  `~/.axoltek-tools/bin` 에 추출하고, 아무것도 실행하지 않습니다), 게시자의 공식 설치 프로그램
  (`installer` 항목), Scoop, Chocolatey(관리자 세션에서만), pipx, pip,
  PowerShell Gallery, Go(고정된 `@vX.Y.Z`), git.
- **Windows의 Nmap** 은 nmap.org 의 공식 `nmap-7.993-setup.exe` 를 사용합니다(winget 에는
  2019년의 Nmap 7.80 만 있습니다). 설치 프로그램은 nmap.org 의 다이제스트 파일에 게시된 SHA-256
  **과** Authenticode 서명(*Nmap Software LLC*)을 확인한 다음 Nmap 자체의 설치
  창을 엽니다. 이 창에서는 직접 클릭하고 **관리자 승인(UAC)** 을 해야 합니다. **Npcap** 항목은
  선택된 상태로 두십시오. 권한 확인 창이나 설치 프로그램을 취소하면 *취소됨* 으로 보고됩니다.
- **Windows의 ZAP** 은 winget(ZAP 2.17.0)으로 설치되며, 관리자 승인을 요청하고
  필요한 Java 17 런타임도 함께 설치합니다. GUI는 시작하기 전에 이를 알려 줍니다.
  관리자 권한이 없다면 대신 Scoop 의 Extras 버킷을 사용하십시오
  (`scoop bucket add extras; scoop install extras/zaproxy`; Java 17 이상 필요). Axoltek은
  Scoop 버킷을 대신 추가하지 않습니다. 직접 `extras` 를 추가하기 전까지 계획에는
  *Needs Scoop extras bucket*(Scoop extras 버킷 필요)이 표시되고 해당 명령이 함께 나옵니다.
- 일부 Python 도구는 아직 최신 Python 을 지원하지 않습니다. `tools.json` 에는 pipx 가 해당 도구에
  사용하는 Python 버전이 지정되어 있으므로(`pipx install --python 3.13 prowler==5.53.0`), 설치하기 전에
  그 Python 버전을 설치해 두십시오(python.org).
- `~/.axoltek-tools/bin` 은 GUI, `easy-run.ps1`,
  `run-engagement.ps1`, `check-prereqs.ps1` 의 PATH 끝에 추가됩니다. 사용자의 터미널에서 이 도구들을 사용하려면
  직접 추가하십시오. 예를 들어 PowerShell 에서는
  `$env:PATH += ";$HOME\.axoltek-tools\bin"` 를 실행합니다(또는 Windows
  설정에서 사용자 PATH 에 추가하십시오).
- Linux/macOS: apt / snap 은 이미 root 인 경우에만 사용합니다(sudo 암호를 묻지 않으며, 그렇지 않으면
  정확한 `sudo apt install ...` 명령을 보여 줍니다). 그 밖에 Homebrew, pipx, pip, Go, git 을 사용합니다.
- 도구는 `tools.json` 의 `"prefer"` 로 특정 운영 체제에서 일부 관리자를 순서의 맨 앞으로 옮길 수 있습니다
  (해당 운영 체제의 순서에 있는 이름만 적용되며, 그 밖의 값은
  무시됩니다). **Linux의 Nikto와 testssl.sh** 는 `"prefer": ["git"]` 을 사용합니다. **설치**
  버튼은 고정된 업스트림 태그(Nikto 2.6.1, testssl.sh 3.2.5)를
  `~/.axoltek-tools/<tool>` 에 복제하고, 복제본이 정확히 고정된 커밋인지 확인하며(`git_commit`;
  그렇지 않으면 복제본을 삭제하므로, 옮겨진 태그나 같은 이름의 브랜치로 다른 코드가 설치될 수
  없습니다), `~/.axoltek-tools/bin` 에 작은 실행 파일(`nikto`, `testssl.sh`)을 만듭니다.
  두 도구 모두 신원 확인을 거치므로, GUI와 스캔 실행기 모두 이 폴더를 먼저
  찾습니다. 배포판 패키지(예: Debian 의 Nikto 2.1.5)는 git 을 사용할 수 없을 때만
  사용됩니다. 설치 중에는 복제본의 어떤 것도 실행되지 않습니다. git 버전에는 실행에 필요한
  구성 요소가 있어야 합니다. Nikto 에는 `XML::Writer` 가 포함된 Perl(Debian / Ubuntu: `libxml-writer-perl`), testssl.sh 에는
  bash, OpenSSL, `hexdump` (`bsdextrautils`)가 필요합니다. 하나라도 빠져 있으면 설치 프로그램이 경고하고,
  도구 패널은 다른 프로그램을 보고하는 대신 해당 도구가 "아직 시작되지 않음"이라고
  표시합니다. 복제본이 일반 사용자 소유인 동안에는 실행 파일이 root 로 실행되기를 거부합니다.
  Nikto 실행 파일은 Nikto 의 프로그램 폴더를 고정하므로, Nikto 는 시작된 폴더에서 플러그인을 불러오지
  않습니다. macOS 는 Homebrew 를 계속 사용합니다.
- **Linux의 Lynis 는 배포판 패키지(`apt`)로만 설치되며**, git 으로는 절대 설치되지 않습니다.
  Lynis 감사는 root 로 실행되는데, 사용자 소유의 복제본이나 실행 파일은 사용자 권한으로 실행되는 어떤
  프로세스든 바꿔치기할 수 있기 때문입니다. GUI는 root 로 실행되지 않으므로 *Needs apt*(apt 필요)와 정확한
  명령 `sudo apt-get install -y lynis` 를 보여 줍니다(`install.sh --tool lynis --allow-sudo` 가 대신
  실행해 줍니다). 최신 업스트림 릴리스(Lynis 3.1.7)를 원한다면 **i** 가이드에 선택 사항인 수동
  단계가 있습니다. root 로 `git clone --depth 1 --branch 3.1.7` 을 새 `/opt/lynis` 에 실행하고(root 만
  변경할 수 있는 폴더이며, 복제에 실패하거나 폴더가 이미 있으면 중단하십시오), root 만 소유하고
  변경할 수 있는지 확인하고(`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print`
  가 아무것도 출력하지 않아야 합니다), `git -C /opt/lynis rev-parse HEAD` 가
  `2e99f92265760b73fd6b139868eb8d4116624030` 을 출력하는지 확인한 다음, 그 폴더에서 root 로 `./lynis audit system` 을
  실행합니다. Lynis 용 실행 파일은 만들지 않습니다. GUI는 배포판 패키지를 감지합니다(Debian 이
  일반 사용자의 `PATH` 에서 빼 두는 `/usr/sbin` 도 포함).
- **공식 GitHub 릴리스 파일을 한 번 클릭으로 다운로드하는 기능은 Windows 전용입니다**(Nuclei, Subfinder,
  httpx, naabu, TruffleHog, Amass, 그리고 Linux의 Gitleaks). macOS와 Linux에서 **설치** 는 컴퓨터에 있는 Homebrew, apt, snap,
  pipx 또는 Go 를 사용하며, 보안 도구 카드 맨 위에 그렇게 표시됩니다.
  이 도구들의 **i** 버튼은 사용 중인 프로세서(amd64 또는 arm64)에 맞는 정확한 공식 파일과
  간단한 안내도 보여 줍니다. `curl` 로 아카이브와 게시자의
  체크섬 파일을 다운로드하고, `sha256sum -c`(Linux) 또는 `shasum -a 256 -c`
  (macOS)로 고정된 SHA-256 과 게시자의 체크섬 파일 둘 다에 대해 확인한 다음(둘 다
  `OK` 를 출력해야 합니다), 바이너리만 추출해
  `~/.local/bin` 에 복사합니다. `~/.local/bin` 이 `PATH` 에 포함되어 있는지 확인하십시오.
- 빠진 패키지 관리자는 **대신 설치되지 않습니다**. 해당 도구는
  *Needs Go / Scoop*(Go / Scoop 필요)으로 보고되며, GUI의 **i** 버튼이 수동 단계를 보여 줍니다.
- 도구를 하나씩 설치하려면: `tools\install.ps1 -Tool nuclei`(또는 `tools/install.sh --tool nuclei`)는
  `AXOLTEK_RESULT {...}` 를 출력하고, 설치되면 0, 실패하면 1, 아무것도 설치되지 않으면 2,
  공급망 규칙에 따라 거부되면 3으로 종료합니다.

모든 도구와 운영 체제의 수동 단계는 `tools/tool-install-guides.json` 에 있으며,
설치 방법은 `tools/tools.json` 에 있습니다. 공식
게시자나 표시된 정확한 패키지 ID 에서만 설치하고, 체크섬이나 서명을 확인하고, 스크립트는 실행하기
전에 읽어 보고, 다운로드한 내용을 셸로 바로 파이프하지 말고, 공급업체가 요구하지 않는 한
관리자 권한은 피하십시오.

공개 레지스트리(pip, pipx, PowerShell Gallery)의 패키지는 `tools.json` 에
버전이 고정된 경우에만 설치됩니다. 함께 제공되는 winget, pip/pipx, PowerShell Gallery, Go, git, 릴리스,
설치 프로그램 항목은 모두 고정되어 있으므로(모든 버전은 2026-11-27 에 공식 릴리스와 대조해 확인했습니다),
어떤 설치도 추가 확인을 요청하지 않습니다. apt, snap, brew, Chocolatey,
Scoop 은 각 채널이 제공하는 버전을 설치합니다. Linux에서 Nikto와 testssl.sh 는
apt 패키지가 더 오래되었으므로 먼저 고정된 git 태그에서 설치됩니다. apt 는 git 을 사용할 수 없을 때의
대안일 뿐이며, (i) 안내에도 그렇게 나와 있습니다. Linux의 Lynis 는
배포판 패키지만 사용하며(감사가 root 로 실행되기 때문), 고정된 git 태그는 (i) 의 수동 선택 사항입니다.
Gophish 에는 공식 체크섬 파일이 없으므로 한 번 클릭으로 설치되지 않습니다. 직접
추가한 항목에 버전 고정이 없으면 `-AllowUnpinned`(`install.ps1`) 또는
`--allow-unpinned`(`install.sh`, `--category` 모드에서도 적용)를 지정하지 않는 한 거부되며, GUI는 대신
확인을 요청합니다. 이 스위치는 레지스트리의 최신 릴리스를 받아들입니다.

버전 고정은 검토된 기준선입니다. 더 새로운 릴리스로 옮기려면 게시자의
릴리스 노트를 확인하고, 게시자의 체크섬 파일(또는 GitHub API 의
자산 다이제스트)에서 새 SHA-256 을 가져와 `tools/tools.json` 을 신중하게 업데이트하십시오.
`tools/axoltek/tests/test_tool_pins_and_platforms.py` 의 테스트가 모든 항목이 계속 고정되어 있는지 확인합니다.

이 도구들은 각자의 라이선스를 따르는 제3자 소프트웨어입니다(`tools/tools.json` 의 `license`
필드; `THIRD-PARTY-NOTICES.md` 4절 참조). Axoltek은 이 도구들을 배포하지
않습니다. 사용자가 게시자에게서 직접 설치하며, 각 라이선스를 따라야 합니다.

**전용 평가 워크스테이션** 을 사용하는 것이 좋습니다 — 관리되는 회사 장치에 보안 도구를
설치하려면 승인이 필요할 수 있으며 EDR 경고를 일으킬 수 있습니다.

**평가 데이터를 동기화 폴더 밖에 두십시오.** 동기화되지 않고 암호화된 로컬
복제본(예: `C:\work\security-playbook`)을 사용하는 것이 좋습니다. 복제본이 OneDrive
(Windows의 "알려진 폴더 이동"으로 문서/바탕 화면을 옮긴 경우 포함), Dropbox, iCloud Drive 또는
Google Drive 안에 있으면 GUI는 대신 사용자별 개인 폴더
(Windows에서는 `%LOCALAPPDATA%\Axoltek\engagements`)에 평가를 보관하고, 평가
폴더가 동기화되는 실행은 모두 차단하며, 한 번 클릭으로 해결하는 **로컬 폴더 사용** 버튼을 제공합니다.
[docs/DATA-HANDLING.md](../../DATA-HANDLING.md)를 참조하십시오.

## 고급: 3. 확인하기 <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

그런 다음 [QUICKSTART.md](quickstart.md)를 따라 첫 번째 평가를 실행하십시오. 쉬운 말로 쓴 사용자
가이드는 [`docs/user/`](../README.md)에 있습니다.

### 다운로드한 설치 프로그램 확인하기

> **앞으로 나올 바이너리 릴리스에 적용됩니다.** 첫 번째 커뮤니티 릴리스는 소스 코드로만 제공되므로,
> 아직 다운로드할 수 있는 미리 빌드된 설치 프로그램이나 `SHA256SUMS-*` 파일이 없습니다. 설치 프로그램이 필요하면
> `tools/packaging/` 로 직접 빌드하십시오.

각 바이너리 릴리스에는 체크섬 파일(`SHA256SUMS-windows.txt`, `SHA256SUMS-deb.txt`,
`SHA256SUMS-pkg.txt`)이 함께 제공됩니다. 다운로드한 파일을 실행하기 전에 확인하십시오.

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

체크섬이나 서명이 확인되지 않으면 설치 프로그램을 실행하지 마십시오.

## 참고 사항

- 이 저장소는 공개되어 있습니다. 실제 평가 데이터가 들어 있는 복제본이나 포크는 비공개로 유지하십시오
  ([SECURITY.md](../../../SECURITY.md) 참조).
- `engagement/` 아래의 실제 평가 데이터는 git에서 제외되며 절대 커밋해서는 안 됩니다.
  보존, 마무리, 폐기 규칙은
  [docs/DATA-HANDLING.md](../../DATA-HANDLING.md)에 있습니다.
- 유지 관리자로서 저장소 자체(JSON + 스킬 구조)를 검증하려면, 점검은
  간단한 `python -c "import json"` / frontmatter grep 입니다 — 플러그인 구성은
  [전체 가이드](../../GUIDE.md#-repository-structure)를 참조하십시오.
