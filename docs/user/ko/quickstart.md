<!-- translation: lang=ko source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 빠른 시작 — 첫 번째 평가

아무것도 없는 상태에서 첫 보고서까지 안내합니다. 이 문서는 단계별 안내이며, 전체 참조 문서는 [전체 가이드](../../GUIDE.md)이고, 쉬운 말로 쓴 사용자 가이드는 [`docs/user/`](../README.md)에 있습니다. **승인 없이 능동적인 단계를 실행하지 마십시오** — 3단계가 이 규칙을 지키게 하는 관문입니다.

일반적인 사용에는 콘솔, 파일, 명령이 필요하지 않습니다. `easy-gui.bat`(Windows)을 두 번 클릭하거나 `./easy-gui.sh`(macOS, Linux)를 시작하세요. 승인, 테스트 대상, 테스트 기간, Tier 3 확인은 모두 앱에서 입력합니다. 앱은 비공개 로그인 링크(`http://127.0.0.1:PORT/?auth=...`)로 열리며, 이 링크는 한 번만 쓸 수 있고 5분 후 만료됩니다. 다시 로그인하려면(브라우저를 닫았거나 링크를 이미 사용했거나 만료된 경우) `easy-gui.bat`을 다시 두 번 클릭하세요(또는 `./easy-gui.sh`를 시작). 앱이 로그인된 상태로 브라우저에 열립니다. 아래에서 '고급'으로 표시된 번호가 붙은 절은 Axoltek을 스크립트로 다루는 사람을 위한 콘솔 절차입니다.

**시작하기 전에: 데이터가 저장되는 위치.** 평가 데이터(스캔, 증거, 보고서)는 평가 폴더에 기록됩니다. 이 저장소가 OneDrive(Windows의 "알려진 폴더 이동"으로 문서/바탕 화면을 옮긴 경우 포함), Dropbox, iCloud Drive 또는 Google Drive 안에 있으면 GUI는 대신 개인 로컬 폴더를 사용하고(Windows에서는 `%LOCALAPPDATA%\Axoltek\engagements\...`, macOS에서는 `~/Library/Application Support/Axoltek/engagements/...`, Linux에서는 `~/.local/share/axoltek/engagements/...`), 이를 **대상 평가 폴더**에 *Local: ...* 로 표시합니다. 실행이 *평가 폴더가 클라우드와 동기화됩니다* 로 차단되면 **로컬 폴더 사용** 을 누르거나(한 번 클릭), 계약에서 해당 클라우드를 허용하는 경우에만 사유를 기록하고 재정의하십시오. [`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md)를 참조하십시오.

**GUI에서 스캔 도구 설치하기.** **보안 도구** 카드에는 이 컴퓨터가 실제로 도구를 설치할 수 있을 때만 **설치** 가 표시됩니다(예: winget을 통한 설치, 또는 `tools/tools.json` 에 버전이 고정된 공식 릴리스가 있는 도구라면 체크섬을 검증한 공식 릴리스이며, 이 방법이 Scoop보다 우선합니다). 진행 상황, 결과, 로그는 도구 아래에 표시되며, 설치가 끝나면 도구를 다시 감지합니다. 모든 도구에는 **i** 버튼이 있어 사용 중인 운영 체제에 맞는 복사-붙여넣기 단계, 공식 출처, 도구의 라이선스, 공급망 안전 체크리스트를 보여 줍니다. Axoltek은 패키지 관리자를 대신 설치하지 않습니다. 릴리스 바이너리는 `~/.axoltek-tools/bin` 에 저장되며, Axoltek의 자체 스크립트는 이 폴더를 PATH 환경 변수에 추가합니다. 터미널에서 이 도구들을 실행하려면 직접 PATH 환경 변수에 추가하십시오. winget, pipx/pip, PowerShell Gallery, Go, git, 공식 다운로드 항목은 모두 검토된 버전으로 고정되어 있으므로, 어떤 설치도 "고정되지 않음"에 대한 추가 확인을 요청하지 않습니다(apt, snap, brew, Chocolatey, Scoop은 각 채널이 제공하는 버전을 설치합니다). Windows에서 **Nmap** 은 서명이 확인된 공식 설치 프로그램으로 설치됩니다. 설치 창에서 직접 클릭하고 관리자 승인을 해야 하며(Npcap 항목은 선택된 상태로 두십시오), **ZAP**(winget)도 관리자 승인을 요청합니다. GUI는 두 경우 모두 미리 경고합니다. 한 번 클릭으로 릴리스를 다운로드하는 기능은 **Windows 전용** 입니다. macOS와 Linux에서는 카드에 그렇게 표시되고, **설치** 는 Homebrew, apt, snap, pipx 또는 Go를 사용하며, **i** 버튼은 체크섬을 검증하는 다운로드 단계를 보여 줍니다(`INSTALL.md` 참조). Linux에서 Nikto와 testssl.sh는 먼저 고정된 git 태그에서 설치됩니다(`~/.axoltek-tools/bin` 에 실행 파일이 만들어집니다). apt는 git을 사용할 수 없을 때의 대안일 뿐입니다. Linux의 Lynis는 감사를 root로 실행하므로 배포판 패키지로만 설치됩니다. root 권한이 없다면 `sudo apt-get install -y lynis` 를 직접 실행하십시오(**i** 버튼에는 최신 릴리스를 root로 `/opt/lynis` 에 수동 설치하는 선택 사항도 표시됩니다).

---

## 일반 사용: 앱에서

1. **01 범위 & 평가**: 허용 사용 정책에 동의하고, '테스트할 대상'에 테스트할 네트워크나 컴퓨터를 추가하거나('대기 중인 범위 제안'에서 수락하거나), 절대 건드리면 안 되는 것을 추가하고, '테스트 기간'을 선택해 확인한 다음, 승인자의 이름을 입력하고 확인란을 선택한 후 **승인 적용**을 누릅니다.
2. **실행할 준비가 되었나요?** 에 아직 빠진 것이 표시됩니다. 각 항목에는 알맞은 위치로 이동하는 버튼이 있으며, 목록이 완성될 때까지 시작 버튼은 꺼져 있습니다.
3. **02 실행 등급**: 첫 실행에서는 Tier 1을 유지합니다. Tier 2에서는 승인하는 작업을 하나씩 선택하고, Tier 3에는 앱에서 이름을 적은 확인 세 가지가 필요합니다.
4. **보안 평가 실행**을 누릅니다. 평가가 위험이 더 큰 단계 전에 확인을 요청하면 **승인 대기 중**에서 이름을 입력해 결정합니다.
5. **04 산출물**: 보고서를 엽니다. **두 실행 비교**에서 이전 실행 이후 바뀐 점을 볼 수 있습니다.

다른 컴퓨터용 명령(예: 자격 증명 검사를 위해 Windows 컴퓨터를 준비하는 명령)은 앱이 값을 채워서 만들어 주므로 바로 복사할 수 있습니다.

## 고급: 0. 컴퓨터 확인하기 <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
PowerShell 버전, 패키지 관리자, 설치된 도구, 그리고 보고서 엔진에 필요한 Python 패키지(jinja2, jsonschema, cryptography)를 불러올 수 있는지 알려 줍니다.
패키지 관리자가 없다면 하나(scoop 또는 chocolatey)를 설치하고, Python 패키지를 한 번 설치하십시오(가상 환경은 선택 사항이지만 권장합니다).

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **"running scripts is disabled on this system"(이 시스템에서는 스크립트를 실행할 수 없습니다)이 표시됩니까?** Windows는 기본적으로 서명되지 않은 로컬
> 스크립트를 차단합니다. 내 사용자 계정에만 허용하려면
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` 를 실행하고, 정책을 바꾸지 않고 스크립트 하나만 실행하려면
> `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1` 를 실행하십시오.
> 다운로드한 ZIP에서 파일을 꺼냈다면 이 폴더에서
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` 도 한 번 실행하십시오.

## 고급: 1. 필요한 도구 설치하기 <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
범위에 필요한 만큼 범주를 추가하십시오(`recon`, `cloud`, `identity`, …). 자동으로 설치되는 것은
무료/오픈 소스 도구뿐입니다. *(Linux/macOS: `tools/install.sh --list`)*

## 고급: 2. 승인을 받고 평가 틀 만들기 <!-- advanced -->

서명된 승인이 있는지 확인한 다음(`scope-and-authorization` 스킬 참조) 다음을 실행하십시오.

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
이 명령은 `scope.json`, `scope.md`, `state.md`, 여러 폴더, 빈 발견 사항 템플릿이 들어 있는 `engagement/` 를 만듭니다. **이제 `engagement\scope.json` 을 편집하십시오** — 모든 예시 값을 실제로 승인된 범위 내/범위 외 대역, 실행 기간, 속도 상한, 공개 정책으로 바꾸십시오.

> `engagement/` 는 의도적으로 git에서 제외됩니다 — 이 데이터는 절대 커밋해서는 안 됩니다.
> `scope.md` 의 "Data handling, retention & AI processing"(데이터 처리, 보존 및 AI 처리) 항목도 채우십시오.

## 고급: 3. 범위 검증하기(안전 관문) <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
다음 단계로 가기 전에 모든 **FAIL** 을 고치십시오(잘못된 CIDR, 이미 지난 실행 기간, 승인자 이름이 없는
`values`/`full` 공개 모드 등). 경고는 참고용입니다.

**공개 대상에는 소유권 증명이 필요합니다**(사설/가정용 대역에는 필요하지 않습니다).

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
증명은 30일 동안 저장됩니다. nuclei의 대역 외(out-of-band) 점검을 사용하려면 직접 interactsh
서버를 운영하고(`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` 가 계획을 보여 줍니다)
`scope.json` 에 `"oast": {"server": "https://oast.example.org"}` 를 추가하십시오.
이 설정이 없으면 가드가 `-ni` 를 추가하므로 제3자 콜백 서버는 절대 사용되지 않습니다.

## 고급: 4. 계획한 다음 읽기 전용 정찰 실행하기 <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
모든 명령은 범위 가드를 거치며, 가드는 범위 밖 대상, 파괴적인 플래그, 만료된 실행 기간, 또는 `STOP` 파일이 있으면
실행을 거부합니다. 결과는 `engagement\assets\` 에 저장되고, 모든 작업은 `engagement\activity-log.md` 에 기록됩니다.

> **비상 브레이크:** `engagement\` 에 `STOP` 이라는 이름의 파일을 두거나(또는 GUI에서
> **긴급 중지** 를 누르면) 모든 작업이 멈춥니다. 이 플래그는 사람이 지울 때까지 남아 있으며,
> 플래그가 있는 동안에는 새 실행이 거부됩니다. 실행 중인 작업이 없는지 확인한 다음
> 플래그를 삭제하십시오(또는 GUI에서 **STOP 플래그 지우기** 를 사용하십시오).

### 지름길: 안내형 실행기(`tools\easy-run.ps1`)

`easy-run.ps1` 은 2~7단계를 한 번에 처리합니다. 실행기는 범위 파일이 아직 없을 때만 *제안* `scope.json` 을 만듭니다(사용자의 파일을 덮어쓰지 않습니다). `scope.json` 을 만들거나 바꿀 때마다(자동 생성 또는
`-ScopeTemplate`) 실행기는 아무것도 실행하기 전에 멈추므로, 내용을 검토하고 `authorizedBy` 를 채울 수 있습니다. 그런 다음 `-ScopeTemplate` 없이 다시 실행하십시오. `scope.json` 이 이미
있으면 제안 내용은 대신 `scope.proposed.json` 에 기록됩니다. 두 파일을 비교한 뒤 원하는 내용을 직접
옮기십시오. AI 종합 기능은 **기본적으로 꺼져 있습니다**
(`-AiProvider none`; `auto` = 로컬 Ollama만 사용; 클라우드 공급자를 사용하려면
`scope.reporting.aiProcessing` 동의와 `-IAcknowledgeThirdPartyTransfer` 도 필요합니다).

인수 없이 `easy-run.bat`를 두 번 클릭하거나 `./easy-run.sh`를 실행하면 이 콘솔 실행기가 아니라 Axoltek 앱이 열립니다. 승인, 대상, 제외 목록, 테스트 기간, Tier 3 확인은 모두 앱에서 입력하며, **실행할 준비가 되었나요?** 목록이 아직 빠진 항목을 **수정** 버튼과 함께 보여 줍니다. 여기서 설명하는 콘솔 실행기를 사용하려면 `--console`(예: `easy-run.bat --console -Tier 1`) 또는 `-Tier 2` 같은 실행기 매개변수를 전달하세요(`tools\easy-run.bat`도 같은 방식으로 동작하며 예전 바로 가기를 위해 남겨 두었습니다). 콘솔 실행이 문제로 멈추면 메시지를 읽을 수 있도록 창이 열린 채로 남으며, 거부될 때마다 앱 목록과 같은 ID인 `AXOLTEK-BLOCK: <rule-id>` 줄도 출력됩니다.

실행기의 종료 코드(및 GUI 상태)의 의미는 다음과 같습니다.

| 종료 코드 | GUI 상태 | 의미 / 다음 단계 |
|---|---|---|
| `0` | `COMPLETED` | 실행이 끝났습니다. 요약을 읽으십시오. 거부된 작업과 테스트하지 않은 영역은 숨기지 않고 목록으로 보여 줍니다. |
| `2` | `FAILED` | 아무것도 실행되기 전에 정책에 따라 거부되었습니다. 예를 들어 평가가 `retention.json` 의 폐기 기한을 지난 경우입니다. `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>` 로 마무리하십시오. `destroyBy` 는 사람만 옮길 수 있으며, 계약에서 허용하는 경우에만 가능합니다. |
| `3` | `STOPPED` | `STOP` 플래그가 실행을 멈췄습니다. AI 종합과 보고서 작성은 건너뛰었습니다. 실행 중인 작업이 없는지 확인한 뒤에만 플래그를 지우십시오. |
| `4` | `NEEDS_REVIEW` (*SCOPE REVIEW NEEDED*) | `scope.json` 이 만들어지거나 바뀌었습니다(자동 생성 또는 프리셋). 대상, 제외 항목, 실행 기간을 검토하고 `authorizedBy` 를 설정한 다음 다시 실행하십시오. |
| `5` | `FAILED` | 평가 폴더가 클라우드와 동기화되는 폴더 안에 있습니다(DOM-15). 로컬 평가 폴더를 사용하거나(GUI: **로컬 폴더 사용**; 명령줄: `docs/DATA-HANDLING.md` 에 나온 사용자별 폴더 아래의 `-EngagementDir`), 계약에서 해당 클라우드를 허용한다면 `-AllowCloudSync "<reason, 10+ characters>"` 를 지정하십시오. 저장소가 동기화된다는 것만으로는 차단되지 않습니다. |
| 0이 아닌 그 밖의 값 | `FAILED` | 관문이나 단계가 실패했습니다. 메시지에 어느 것인지 나옵니다(예: 자리 표시자 승인자 이름 또는 누락된 Tier-3 플래그). |

실행 중에 범위 가드가 거부한 작업은 `DENIED` 로 표시됩니다(가드 종료 코드 `2`). 도구 자체가 2로
종료한 경우에는 `FAILED (tool exit 2)` 로 표시되므로(가드 종료 코드 `10`), 사용법 오류가
정책 거부로 보고되는 일은 없습니다.

Tier 2와 3에서는 **이름이 지정된 작업만** 승인합니다. 먼저 계획을 세운 다음, 승인자가 확인한 작업 ID를
쉼표로 구분한 하나의 문자열로 전달하십시오(`ALL` 은 거부되고, 알 수 없는 ID가 있으면
실행이 멈추며, 대화형 모드에서는 알려진 ID 목록을 보여 주고 물어봅니다).

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

작업 ID를 지정하지 않으면 새로 승인되는 것은 없으며, `approvals.json` 에서 이미 승인되었고 아직
만료되지 않은 작업만 실행됩니다(Tier 2: 24시간, Tier 3: 4시간).

Tier 3에는 기본값이 없습니다. 모든 승인을 명시적으로 전달하고 — 관리자와 CISO는 서로 다른 사람이어야
합니다 — Tier-3 작업의 이름을 지정하십시오.

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
그 전에 사람이 직접 `engagement\scope.json` 을 편집해
`tier3Governance.enabled`, `socNotified`, `isolatedOrHardenedTargetConfirmed` 를
`true` 로 설정해야 합니다 — 실행기는 이 값들을 확인만 하며, 그렇지 않으면 안전하게 실패합니다. 실행기가 만드는 인쇄용
기록은 *운영자가 선언한* 승인 기록이며, 검증된 서명이나 규정 준수 인증서가 아닙니다.
또한 이 기록은 실행기가 Tier-3 승인을 받아들인 뒤에만 작성됩니다(거부된 승인은 기록을 남기지 않습니다).

### 선택 사항: 취약점 데이터 다운로드(실행 전에 받아 두면 좋으며, 이후에는 오프라인으로 작동)

컴퓨터에 수정 프로그램이 빠져 있는지 확실하게 알려 주기 위해 Axoltek은 Microsoft(MSRC), OSV.dev(Linux 배포판),
endoflife.date의 공급업체 데이터를 사용합니다. 이 데이터는 Axoltek에 포함되어 있지 않으며, 원할 때 직접
다운로드합니다. GUI에서는 취약점 데이터 다운로드 버튼을 누르십시오(상태 줄에 각 출처의 데이터가 얼마나
오래되었는지 표시됩니다). 명령줄에서는 다음을 실행합니다.

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
파일은 이 컴퓨터의 `data\intel-cache\msrc\`, `osv\`, `eol\` 에 보관되며, 커밋되거나 내보내지는 일이 없습니다.
대용량 파일 전체만 다운로드하므로 사용자의 컴퓨터나 소프트웨어 목록은 전송되지 않습니다. 그 이후의
대조 작업은 **오프라인** 으로 실행됩니다. 어떤 컴퓨터에도 접속하지 않고 이전 스캔을 최신 데이터와 다시
대조하려면 GUI의 다시 점검 기능이나 `tools\runner\run-engagement.ps1 ... -RematchOnly` 를 사용하십시오.

### 선택 사항: 컴퓨터 내부 살펴보기(자격 증명 기반 점검, Tier 2 이상)

외부 스캔은 버전 배너만 보고 추측할 수 있습니다. 사용자가 제공하는 계정이 있으면 Axoltek은
로그인하여 설치된 소프트웨어, 업데이트, 보안 설정을 **읽을** 수 있습니다. 아무것도 변경하지 않으며,
모든 명령은 증거 로그에 기록됩니다. GUI에서 자격 증명 기반 점검 단계를 따르십시오
(허가, 계정, 서버 신원, 선택 사항인 sudo, 검토). 다음이 필요합니다.

1. 평가의 승인 기록으로 저장된 **서면 허가**(누가 승인했는지, 서명된 문서의 참조 번호와 SHA-256,
   유효 기간, 대상 컴퓨터). 템플릿:
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md).
   유효한 기록이 없으면 어떤 컴퓨터에도 접속하지 않습니다.
2. **Windows 컴퓨터:** WinRM이 켜져 있어야 하며, 가능하면 **HTTPS** 를 사용하거나 이름으로
   **Kerberos** 를 사용하십시오. 또한 해당 컴퓨터에서만 로컬 관리자 권한을 가진 **스캔 전용 계정** 이
   필요합니다(Domain Admin이 아님). Axoltek은 TrustedHosts나 WinRM 설정을 절대 변경하지 않습니다.
3. **Linux 서버:** 이 컴퓨터에 **OpenSSH 클라이언트** 가 있어야 하며(Windows: *설정 > 시스템 >
   선택적 기능 > OpenSSH 클라이언트*), **키** 가 필요합니다(SSH 에이전트, 키 파일, 또는 GUI가 만들어 주는
   스캔 키). 암호는 사용하지 않습니다. 각 서버의 신원 지문을 한 번 승인하십시오.
   나중에 지문이 바뀌면 사용자가 의도적으로 바꿀 때까지 해당 서버는 차단됩니다.
   **sudo는 기본적으로 꺼져 있습니다**. 켜더라도 고정된 읽기 전용 명령 다섯 개만 사용합니다.

암호와 키는 절대 저장되지 않습니다. 자세한 내용은 전체 가이드의 [Credentialed checks,
vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence)(자격 증명 기반 점검, 취약점 데이터 및 프레임워크 증거) 섹션을 참조하십시오.

## 5. 더 깊이 살펴보기(스킬)

판단이 필요한 더 깊은 작업에는 Claude에게 관련 스킬을 불러오도록 요청하십시오 — 예:
*"보안 플레이북을 사용해 Active Directory를 검토해 줘"* — ID, 클라우드, 애플리케이션 보안, WiFi,
탐지 등을 다룹니다. 침투적인 작업(익스플로잇, 자격 증명 테스트, WiFi RF)은
사용자의 승인을 받을 때까지 멈춥니다(Tier 2).

## 6. 발견 사항 기록하기

발견 사항마다 `engagement\findings\_TEMPLATE.md` 를 새 파일로 복사하고(예:
`F-0001-...md`) 내용을 채우십시오. 각 항목은 `risk-scoring` 스킬로 점수를 매기십시오.

## 고급: 7. 보고서 만들기 <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
심각도 건수와 순위가 매겨진 위험 목록이 채워진 `engagement\report\posture-report.md` 를 만듭니다.
같은 데이터로 대상별 버전(`report\variant-*.html`)을 만들려면 `-Variant board,itadmin`(또는 `regulator`, `insurer`,
`all`)을 추가하십시오. 서술 섹션(경영진 요약,
공격 경로, 성숙도 벤치마크, 로드맵)은 `posture-report-generator` 와
`maturity-benchmark` 스킬로 완성하십시오.

**확인됨 또는 잠재적?** 각 취약점 발견 사항에는 배지가 붙습니다. *확인됨
(자격 증명 기반)* 은 Axoltek이 설치된 소프트웨어를 읽었고 공급업체 데이터에서 수정 프로그램이 빠져 있다고 나온다는
뜻입니다. *잠재적(버전 배너)* 은 외부에서 추측한 것일 뿐입니다. 자격 증명 기반 점검으로 수정 프로그램이 설치된 것이
확인되면, 잠재적 발견 사항은 사라지지 않고 **“자격 증명 기반 점검으로 해당 없음 판명”** 부록으로 옮겨집니다.

**프레임워크와 감사인 증거 패키지.** GUI나 `scope.json` 의 `reporting.frameworks` 에서 프레임워크를
선택하십시오(예: ISO 27001, SOC 2, PCI DSS, NZ Privacy Act ). 그러면 보고서에 프레임워크별
격차 보기가 표시되며, 감사인에게 줄 zip 파일을 만들 수 있습니다.

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
이것은 정합성 증거일 뿐이며, 인증, 감사 의견 또는 적용 가능성 보고서(Statement of
Applicability)가 **아닙니다**.

조직 프로필(`data/org-profiles.json`: home, small-office, smb, msp, enterprise,
regulated)은 스캔 깊이와 보고서 버전을 제안합니다. GUI에서 하나를 고르거나
`python -m axoltek.profiles recommend --help` 를 실행하십시오. (Python 모듈은 먼저 `$env:PYTHONPATH='tools'`(PowerShell) 또는 `PYTHONPATH=tools`(bash)를 설정한 뒤 저장소 루트에서 실행하십시오.) **ai-adversary-defense** 플러그인은
AI 공격자 대비 점검, 관리자 팩(`docs\templates\ADMIN-PACK.md`), 그리고 사용자의 AI 도구를 위한
보안 강화 기능을 추가합니다.

## 고급: 8. 벤치마크와 마무리 <!-- advanced -->

`maturity-benchmark` 를 사용해 NZISM / NZ PSR / CIS v8 / Essential
Eight / NIST CSF 기준으로 영역별 점수를 매기고, 무엇을 테스트했고 무엇을 테스트하지 않았는지 정직하게 밝히십시오. 보고서는
해당 등급에 맞게 보관하십시오. 공개 수준이 `masked` 보다 높으면 민감한 자료이므로 접근을 제한하고
절대 커밋하지 마십시오.

### 선택 사항: 휴대폰으로 알림 받기

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
알림 서비스는 사용자가 LAN 주소를 사용하도록 선택하지 않는 한 이 컴퓨터 안에서만 동작합니다. 격리 조치에는 항상
**서로 다른 두 사람** 이 각자의 휴대폰 링크로 승인해야 하며, `alerting.json` 에서 `execution.live: true` 를
설정하기 전까지는 모의 실행입니다. 유일한 자동 조치는 **사용자가 선택해야 켜지는** 미끼 대응입니다. 등록된 미끼가
사용되면 그 미끼를 비활성화하고 외부 출발지 IP를 1시간 동안 차단합니다.
실제 계정, 호스트, 내부 주소는 절대 자동으로 건드리지 않습니다.
자세한 내용은 전체 가이드의 [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals)에 있습니다.

### 선택: 대응 회의실(무언가 이상할 때 함께 결정하기)

앱에서 **방어 콘솔** 탭을 엽니다.

1. **경고 점검**: 9개 점검을 켜 둔 채로 로그를 가져온 뒤 **지금 점검**을(를) 누르십시오. 발견 사항이
   있으면 **대응실** 카드에 사고가 열립니다.
2. **대응실**: 사고를 고르고 카드(무슨 일이 일어나는지, 일상적인 비유, 승인하면 무엇이 일어나는지, 위험)를
   읽은 다음 전체 이름을 입력하십시오. 두 번째 승인자를 부르려면 **대응실 링크를 휴대전화로 보내기**에서 그 사람을
   고르십시오. 링크는 그 사람의 알림 채널로만 가며 그 사람의 등록된 휴대폰에서만 작동합니다.
3. 각자 자기 기기에서 **찬성** 또는 **반대**을(를) 누릅니다. 서로 다른 두 사람이 서로 다른 두 기기
   에서 승인하기 전에는 아무것도 실행되지 않습니다.
4. **Axoltek 자체 안전 점검**: **다시 점검**을(를) 누르고 문제나 확인 필요로 표시된 항목을 고치십시오.
5. **AI 도우미**(선택): 로컬 모델이 설치되어 있으면 **대응실에서 AI 도우미 사용**에 체크하십시오. 설명하고 질문에
   답하지만, 승인하거나 실행하는 일은 절대 없습니다.

쉬운 말 안내서는 [`docs/user/en/user-guide.md`](user-guide.md)("대응실")에 있습니다.

### 선택 사항: Axoltek 휴대용 장치

LAN Tripwire, New-Device Watch, 네트워크 진단, WireGuard, 여행용 라우터, 오프라인 음성, Sub-GHz
스펙트럼, 적외선 리모컨, USB 모드는 장치 튜토리얼에서 10개 언어로 단계별로 설명합니다:
[`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md). 장치의 상태를 바꾸는 작업은
USB 케이블로만 가능합니다. 장치와 펌웨어는 독점 소프트웨어이며
이 저장소에 포함되어 있지 않습니다. 펌웨어는 공개되지 않으며 Apache License 2.0 의 적용 대상이 아닙니다.

모든 GUI 카드에는 쉬운 말로 된 도움말을 보여 주는 **?** 버튼이 있으며, GUI의 레이블, 도움말,
메시지는 지원되는 10개 언어로 모두 번역되어 있습니다. 일부 텍스트는 아직 영어로 표시됩니다.
도구 이름과 도구의 출력, AI 채팅 프롬프트, 가이드 스크린샷, 그리고 로컬 모델이 번역하지 않는 언어의
보고서 본문입니다.

---

### 전체 흐름 한눈에 보기

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

완료된 상태가 어떤 모습인지 보여 주는 (가짜) 예시는 [`examples/sample-engagement/`](../../../examples/sample-engagement/)를
참조하십시오. 이 예시는 읽기 전용입니다. GUI는 그 보고서를 열기만 하며, 예시용 기록은 명시적으로
`-DemoMode` 를 지정해야만 도구에서 받아들여집니다. 실제 실행이 `examples/` 를 대상으로 하게 해서는 절대 안 됩니다.

## 9. 마무리하기

보고서를 전달했으면
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md)의 마무리 절차를 따르십시오. 평가 폴더를 묶고 해시를 계산한 뒤
넘겨주고, 작업 사본을 폐기하고(자격 증명 자료를 먼저), 간단한 폐기 기록을
남기십시오.
