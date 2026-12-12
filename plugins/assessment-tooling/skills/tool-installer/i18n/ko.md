<!-- translation: lang=ko source=plugins/assessment-tooling/skills/tool-installer/SKILL.md source-sha256=c18f91d172a1 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 도구 설치

플레이북의 스킬은 특정 도구를 지정합니다. 이 스킬은 그 도구를 평가자의 컴퓨터에 재현 가능한
방식으로 설치합니다. 이 스킬은 데이터 기반입니다. `tools/tools.json`이 유일한 목록이며, 설치
스크립트가 이 파일을 읽으므로 도구 목록과 설치 로직이 서로 어긋나지 않습니다.

**사용자가 관리하고 평가 용도로 사용할 권한이 있는 컴퓨터에만 도구를 설치하십시오.** 회사 장치에
보안 도구를 설치하는 일 자체에 승인이 필요할 수 있고 EDR 경보가 울릴 수 있습니다. 실행 전에
확인하고, 가능하면 평가 전용 워크스테이션을 사용하십시오.

## 자동 설치되는 것과 되지 않는 것

- **자동 설치 가능:** `cost: free`(오픈 소스 또는 무료)로 표시되고 해당 OS에서 사용할 수 있는
  패키지 설치 방법이 있는 모든 도구.
- **절대 자동 설치하지 않음:** 상용 도구 또는 약관이 있는 프리웨어(Nessus, Qualys, Rapid7,
  Burp Pro, PingCastle, Purple Knight). 설치 프로그램은 대신 안내와 URL을 출력하며, 사용자가 적절한
  라이선스로 직접 구합니다.

## 실행 방법

항상 카테고리 하나씩 **먼저 목록을 보고, 그다음 시험 실행(dry-run)을 하고, 그다음 설치**하십시오.

**Windows (PowerShell):**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # see everything
./install.ps1 -Category core -DryRun       # preview exact commands
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # preview the full set
```

**Linux / macOS (bash, jq 필요):**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

설치 프로그램은 패키지 관리자를 자동으로 감지하고(Windows에서는 winget/scoop/choco/pipx/PowerShell
모듈/go, Linux/macOS에서는 apt/brew/pipx/snap) 처음 사용할 수 있는 것을 고릅니다. 하나도 없으면
사용자에게 하나를 설치하고(Windows에서는 scoop 또는 chocolatey) 다시 실행하라고 알려 줍니다. 아무
말 없이 아무것도 하지 않고 끝나는 일은 없습니다.

## 카테고리 (평가 작업 흐름과 일치)

`core` (nmap + 기본 구성) · `recon` · `vuln` · `web` · `cloud` · `container` ·
`identity` · `wireless` · `cred` · `phishing` · `emulation` · `detection` ·
`hardening` · `secrets` · `supplychain` · `dfir`. 무료 도구 전체는 `all`을 사용합니다.

평가 범위에 실제로 필요한 카테고리만 설치하십시오. 사용하지 않을 컴퓨터에 자격 증명 크래킹이나
피싱 도구를 설치하지 마십시오.

## 안전장치

- 확실하지 않으면 **기본적으로 시험 실행**을 하십시오. 설치를 실행하기 전에 사용자에게 명령을
  보여 주십시오. 설치는 사용자의 시스템을 바꿉니다.
- 일부 도구는 성격상 **Tier 2**입니다(Hashcat, Gophish, CALDERA, aircrack-ng). 설치하는 것은
  괜찮지만, 환경에 대해 *사용*하는 것은 계속 `safety-ruleset`의 통제를 받으며 승인이 필요합니다.
- 민감한 항목은 패키지 ID와 서명을 확인하십시오. 매니페스트는 수동 다운로드가 필요한 항목
  (BloodHound, Gophish, Velociraptor)에 메모를 달아 두었습니다. 공식 릴리스에서 받고 서명을
  확인하십시오.
- `tools.json`을 기준 정보로 유지하십시오. 도구를 추가하거나 고치려면 스크립트가 아니라
  매니페스트를 편집합니다.
- 버전이 고정되지 않은 pip / pipx 항목(그리고 Windows의 PowerShell 모듈 항목)은 운영자가
  `-AllowUnpinned`(Linux/macOS에서는 `--allow-unpinned`)를 전달하지 않으면 거부됩니다. 이 옵션은
  "공개 레지스트리의 최신 릴리스"를 받아들인다는 뜻입니다. 사용자가 그 장단점을 이해할 때만
  제안하십시오.

## 자격 증명 기반 확인에는 추가 도구가 필요 없습니다

자격 증명 기반 호스트 확인(Windows나 Linux 컴퓨터에 로그인해 인벤토리와 설정을 읽는 작업)은
에이전트 없이 동작하며, `tools.json`의 도구가 아니라 평가자의 컴퓨터에 이미 있는 클라이언트를
사용합니다.

- **Windows 대상:** 기본 제공 Windows PowerShell / WinRM 클라이언트.
- **Linux 대상:** 시스템 OpenSSH 클라이언트, 버전 8.0 이상. Windows에서는 기본 제공 `OpenSSH`
  선택적 기능이 이를 제공합니다. 없으면 자격 증명 마법사가 쉬운 말로 알려 주고 추가하는 방법을
  보여 줍니다.

"SSH를 더 쉽게 하려고" 비밀번호 도우미를 설치하지 마십시오. 또한 사용자에게 채팅에 비밀번호를
입력하거나 붙여 넣으라고 절대 요청하지 마십시오. 로그인 정보는 사용자가 GUI 마법사에서만
입력합니다. 그 수집은 Tier 2이며, 이 스킬이 아니라 `credentialed-host-collection`과
`safety-ruleset` 스킬이 담당합니다.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 열고(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`)
**보안 도구** 카드(레이블 키 `gui.card_tools`, help id `tools`)로 이동합니다.

1. **상태 새로 고침** (`gui.tools_refresh`)을 눌러 어떤 도구가 설치되어 있는지 확인합니다.
2. **설치** 버튼은 이 컴퓨터가 그 도구를 실제로 설치할 수 있을 때만 나타납니다. 정확한 명령과
   패키지 관리자를 보여 주고, 무엇이든 실행하기 전에 확인을 요청합니다.
3. 모든 도구에는 이 운영 체제용 수동 설치 단계를 보여 주는 **i** 버튼이 있습니다. 유료 도구는
   공식 사이트 링크만 제공합니다.
4. "authorized use only"로 표시된 도구는 Tier 2 공격 도구입니다. 사용자가 실행 권한을 가진
   평가에만 설치하십시오.

**감사 환경 사전 점검** 카드(`gui.card_preflight`, help id `preflight`)는 핵심 도구 모음이
준비되었는지 한눈에 보여 줍니다.

**CLI.**

| 작업 | 명령 |
|---|---|
| 도구 목록 보기 | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| 카테고리 미리 보기 | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| ID로 도구 하나 설치 | `./tools/install.ps1 -Tool nuclei -DryRun`, 그다음 `-DryRun` 없이 / `./tools/install.sh --tool nuclei --dry-run` |
| 다른 도구 폴더 사용 | `-ToolsHome <folder>` / `--tools-home <folder>` (저장소 밖이어야 함) |
| Linux의 apt / snap 설치 | `--allow-sudo` 추가. 없으면 명령이 안내용으로만 출력됨 |
| 읽기 전용 준비 상태 확인 | `./tools/check-prereqs.ps1` (아무것도 바꾸지 않음) |
| 안내형 실행 중 누락된 무료 도구 설치 | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| 도구와 템플릿 업데이트 확인 | `./tools/Update-Utilities.ps1 -Check`, 그다음 `-UpdateTemplates` 또는 `-UpgradeTool <name>` |

취약점 데이터(MSRC, OSV, endoflife.date)는 도구 설치가 아닙니다. 자격 증명 마법사의 "검토 및
실행" 단계나 `./tools/Update-Utilities.ps1 -UpdateVulnContent`로 새로 고칩니다.
`vulnerability-content-and-correlation` 스킬을 참조하십시오.

**결과 저장 위치.** 설치는 평가 폴더가 아니라 이 컴퓨터를 바꿉니다. 패키지 관리자로 설치한 도구는
그 관리자가 정한 위치에 들어갑니다. 버전이 고정된 git 클론과 검증된 릴리스 다운로드는
`~/.axoltek-tools`에 들어갑니다(릴리스 바이너리는 `~/.axoltek-tools/bin`에 있으며, 런처가 이를
`PATH`에 추가합니다). 저장소 안에는 아무것도 기록되지 않습니다.

**Tier.** 설치는 평가 작업이 아니고 어떤 대상에도 접촉하지 않으므로 자체 Tier 관문이 없습니다.
하지만 사용자의 시스템을 바꾸므로 항상 시험 실행 결과를 보여 주고 먼저 동의를 받으십시오. Tier 2
도구(Hashcat, Gophish, CALDERA, aircrack-ng)를 환경에 대해 *사용*하는 것은 계속 `safety-ruleset`의
통제를 받습니다.

**확인 방법.** 보안 도구 카드에서 **상태 새로 고침**을 누르거나(도구가 "installed"로 표시됨),
`./tools/install.ps1 -List` 또는 `./tools/check-prereqs.ps1`을 다시 실행합니다. Windows에서는
업데이트된 `PATH`가 적용되도록 새 터미널을 여십시오. 목록 모드나 카테고리 모드에서는 설치가 하나라도
실패하면 두 설치 프로그램 모두 1로 종료합니다. `-Tool` / `--tool`을 사용하면 `AXOLTEK_RESULT {json}`
줄 하나를 출력하고 0(설치됨 또는 시험 실행), 1(실패), 2(수동 단계 필요, 아무것도 설치되지 않음),
3(거부됨, 예: 버전 고정 없음) 중 하나로 종료합니다. 0이 아닌 코드는 모두 "설치되지 않음"으로
취급하고, 설정이 끝났다고 말하는 대신 어떤 도구가 왜 설치되지 않았는지 사용자에게 분명히
알리십시오. 시험 실행에서 0으로 종료한 것도 아직 아무것도 설치되지 않았다는 뜻입니다. 결과 줄의
`status` 필드를 확인하십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tools` | Security Tools | 보안 도구 |
| `help.tools.title` | Security Tools | 보안 도구 |
| `gui.tools_refresh` | Refresh status | 상태 새로 고침 |
| `gui.card_preflight` | Audited Environment Pre-Flight | 감사 환경 사전 점검 |
| `help.preflight.title` | Environment pre-flight | 환경 사전 점검 |
<!-- labels:end -->
