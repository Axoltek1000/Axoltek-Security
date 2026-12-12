<!-- translation: lang=ko source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 자격 증명 기반 호스트 수집

외부에서 하는 스캔은 배너를 보고 버전을 추측합니다. 호스트에 로그인하면 실제로 무엇이 설치되어
있는지, 어떤 패치가 적용되어 있는지, 어떻게 구성되어 있는지를 읽을 수 있습니다. 그러면 "잠재적"
발견 사항이 확인된 발견 사항이 되고, 오탐을 걸러 낼 수 있으며, 보안 강화 점검이 비로소 가능해집니다.
이것은 Axoltek이 하는 일 중 가장 민감한 작업이므로, 모든 단계가 통제되고, 읽기 전용이며, 기록됩니다.

**사전 조건:** 범위 관문을 통과했고, 호스트가 `engagement/scope.json`에 있으며, 실행이 **Tier 2**이고,
서면 승인 기록이 모든 호스트를 포함하며, `safety-ruleset`에 따라 작업합니다. 대상의 어떤 것도
절대 바뀌지 않습니다. 모든 명령은 읽기 전용이며 증거 로그에 나열됩니다.

## 대화의 기본 원칙

- **채팅에서 비밀번호, 개인 키, 암호 문구를 절대 요청하지 마십시오.** 또한 명령줄, 파일, 발견 사항에
  절대 넣지 마십시오. 사용자는 Windows 로그인 정보를 GUI 마법사에만 입력합니다. 이 정보는 한 번의
  실행에만 사용되고 절대 저장되지 않습니다.
- **Linux는 키만 사용합니다.** SSH 에이전트(권장) 또는 키 파일. Linux에는 설계상 비밀번호 옵션이
  없습니다.
- **무엇을 읽을지 사용자에게 알리십시오.** 마법사는 모든 프로브와 명령을 나열합니다. 그 목록에 없는
  것은 실행되지 않습니다.
- **거부 사유를 쉽게 설명하십시오.** 관문이 거부하면(승인 기록 없음, 기간 만료, 호스트가
  포함되지 않음, 잘못된 로그인 방식, 신뢰할 수 없는 서버 신원, STOP 플래그) 아무것도 접촉하지
  않은 것입니다. 원인을 해결하도록 도우십시오. 우회 방법을 찾지 마십시오.

## 수집 계획

1. **먼저 서면 허가를 받으십시오.** 승인 기록을 작성합니다. 허가한 사람, 소유자로서인지
   위임받아서인지(위임 참조 번호 포함), 서명된 문서의 참조 번호, 날짜, SHA-256 지문, 시작일과
   종료일, 포함되는 Windows와 Linux 호스트 대역, 스캔용 계정 이름(비밀번호는 절대 아님), 로그인
   방법을 적습니다. 다른 사람이 운영하는 시스템(IT 제공업체, 클라우드 회사, 직원 개인 장치)은 그
   당사자의 동의도 필요합니다.
2. **최소 권한 전용 계정을 사용하십시오.** 개인 계정이나 도메인 관리자 계정이 아니라, 플랫폼별
   읽기 전용 스캔용 계정을 사용합니다.
3. **Windows (WinRM).** 암호화된 HTTPS(권장), Kerberos, Negotiate 중에서 선택합니다. Axoltek은
   Basic, 암호화되지 않은 WinRM, CredSSP, TrustedHosts 변경을 절대 사용하지 않습니다. 호스트마다
   읽기 전용 프로브 세 개가 실행됩니다: 패치 수준, 설치된 소프트웨어(제거 레지스트리 키, 핫픽스
   ID), 보안 설정(바이러스 백신, 디스크 암호화, 방화벽, 원격 데스크톱, PowerShell 로깅, 로컬
   관리자). 비밀번호는 명령줄이 아니라 표준 입력으로 로컬 PowerShell 프로세스에 전달됩니다.
4. **Linux/Unix (SSH).** Axoltek은 시스템 OpenSSH 클라이언트를 정확히 하나의 키로 사용합니다.
   선택한 에이전트 키 또는 키 파일입니다. 마법사는 스캔용 키를 만들어 주고, 서버 관리자를 위한
   `authorized_keys` 줄(이 컴퓨터로 제한됨)을 제공합니다. 허용 목록에 있는 읽기 전용 명령만
   실행됩니다.
5. **각 서버의 신원을 승인하십시오.** Linux에 로그인하기 전에 서버를 확인하고, 각 신원 지문을 관리자가
   서버에서 보는 값과 비교합니다. 신뢰된 서버에만 접속합니다. 신원이 바뀐 서버는 즉시 차단되어 더 이상 접속하지 않으며,
   명시적으로 교체하지 않는 한 다시 신뢰할 수 없습니다.
6. **관리자 권한 점검은 선택 사항입니다.** 일부 Linux 설정(실제 적용되는 SSH 설정, 방화벽 규칙,
   감사 규칙)에는 sudo가 필요합니다. 범위가 sudo를 허용하고 **그리고** 실행에서 이를 켠 경우에만,
   나열된 읽기 전용 명령만 `sudo -n`으로 실행합니다. 꺼 두어도 안전합니다. 그 설정은 "평가되지
   않음"으로 표시됩니다.

## 결과 읽기

- **호스트별:** 각 컴퓨터는 어떻게 접속했는지(WinRM, SSH, SSH+sudo)와 결과를 보여 줍니다:
  `ok`, `auth_failed`, `hostkey_mismatch`, `timeout`, `error`, `not_attempted`. 쉬운 "할 일"
  안내도 함께 표시됩니다.
- **데이터가 쓰이는 곳:** `vulnerability-content-and-correlation`은 소프트웨어 인벤토리를 공급업체
  데이터와 대조하고, `patch-and-eol-review`는 패치 수준과 지원 종료 정보를 사용하며, 보안 강화
  규칙은 수집된 설정을 평가합니다. 수집기 자체는 발견 사항을 작성하지 않습니다.
- **누락된 정보는 통과가 아닙니다.** 읽을 수 없었던 설정은 "평가되지 않음"이며, 절대 "준수"가
  아닙니다. 로그인에 실패한 호스트를 포함해 범위 적용 현황을 솔직하게 보고하십시오.

## 발견 사항 기록

발견 사항은 매처가 `risk-scoring` 스키마에 따라 만듭니다: `f-vuln-cred-*`(누락된 수정),
`f-eol-*`(지원 종료), `f-patch-remote-*`(Windows 패치 경과 기간과 대기 중인 업데이트),
`f-harden-*`(실패한 보안 강화 규칙마다 하나). 각각 `confidence: confirmed (credentialed)` 또는
`likely (credentialed version)`이 붙습니다. 프레임워크 참조에는 CIS Control 4 "Secure
Configuration"과 Control 7 "Continuous Vulnerability Management", Essential Eight 패치 적용, NZISM,
그리고 보고서에 선택된 프레임워크가 포함됩니다. 점수는 `risk-scoring`으로, 순서는
`engagement-orchestrator`로 정합니다.

## 안전장치

- Tier 2 전용입니다. Tier, 승인 기록, 범위 포함 여부, 테스트 기간, 보존, 제외 항목, STOP
  플래그, 그리고(SSH의 경우) 신뢰된 서버 신원을 호스트마다, 명령마다 다시 확인합니다. 하나라도
  실패하면 접촉 전에 멈춥니다.
- 항상 읽기 전용입니다. 어떤 대상에도 설치, 서비스 변경, 재부팅, 쓰기를 하지 않습니다.
- 비밀 정보는 기록에 남기지 않습니다. 기록된 출력에 비밀 정보가 들어 있으면 해당 증거 파일은
  `[redacted: secret detected]`로 대체됩니다.
- 범위 밖 시스템과 절대 접촉 금지 시스템은 건드리지 않습니다. 실행은 `activity-log.md`에
  기록하십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **02 · 실행 Tier & 거버넌스** (레이블 키 `gui.card_tier`, help id `tier`)에서 Tier 2를
   선택합니다.
2. **컴퓨터 내부 살펴보기(자격 증명 기반 점검)** (`wiz.cw_title`, help id `cred.wizard`)를 열고
   다섯 단계를 따릅니다.
   - **1/5단계: 허가** (`wiz.cw_s1_title`, help id `cred.permission`): 허용되는 컴퓨터
     종류에 체크한 다음 **서면 허가(승인 기록)** (`wiz.cw_auth_legend`, help id
     `cred.authrecord`)를 작성하고 **허가 기록 저장** (`wiz.cw_auth_save`)을 누릅니다.
   - **2/5단계: 로그인 정보** (`wiz.cw_s2_title`): **Windows 컴퓨터** (`wiz.cw_2a_title`,
     help id `cred.windows_depth`, 도메인 help id `cloud.domain`)와 **Linux / Unix 서버**
     (`wiz.cw_2b_title`, help id `cred.linux`). 먼저 **컴퓨터 한 대에서 테스트**
     (`wiz.cw_test_btn`)를 사용하십시오. 안전을 위해 테스트 후 Windows 비밀번호 칸은 비워집니다.
   - **3/5단계: 서버 신원 확인** (`wiz.cw_s3_title`, help id `cred.hostkeys`): **서버 확인**
     (`wiz.cw_ks_btn`)을 누르고 지문을 비교한 다음 **신뢰하는 서버 저장** (`wiz.cw_pins_save`)을
     누릅니다.
   - **4/5단계: 관리자 점검(선택 사항)** (`wiz.cw_s4_title`, help id
     `cred.sudo`).
   - **5/5단계: 검토 및 실행** (`wiz.cw_s5_title`, help id `cred.review`): 취약점
     데이터(help id `vulndata`)를 확인한 다음 **보안 평가 실행** (`gui.btn_run`, help id
     `run.controls`)을 누릅니다.
3. **자격 증명 기반 점검 결과** (`wiz.cw_res_title`, help id `cred.results`)를 읽습니다.

**CLI.** 권장 경로는 GUI입니다. 명령줄 실행은 `./tools/easy-run.ps1 -Tier 2`입니다. 이 명령은 실제로
실행되는 Tier 2 또는 3 실행에서만, 그리고 `docs/CONFIGURATION.md`에 설명된 1회용 로그인 변수가
설정된 경우에만 수집기를 시작합니다. 이 변수는 사용자가 자신의 터미널에서 설정합니다. 사용자를
대신해 설정하거나, 읽거나, 출력하지 마십시오. Linux에는 `AXOLTEK_SSH_USER`와 함께
`AXOLTEK_SSH_KEY`(키 파일 경로) 또는 `AXOLTEK_SSH_AGENT=1`과 `AXOLTEK_SSH_AGENT_PUB`가 필요합니다.
Linux 비밀번호 변수는 존재하지 않습니다. 개별 단계는 `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| Linux 수집만 | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Windows 수집만 (로그인 정보는 GUI 실행 경로에서 설정) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| 수집된 설정에 보안 강화 규칙 평가 (오프라인) | `python -m axoltek.patch.hardening_rules ../engagement` |
| 보안 강화 규칙 파일만 확인 | `python -m axoltek.patch.hardening_rules --validate-only` |

**결과 저장 위치 (평가 폴더).**

- `assets/software-inventory.json`과 `assets/host-config.json`(WinRM과 SSH 결과를 IP 주소 기준으로
  병합), 그리고 `assets/remote-patch-results.json`(Windows).
- `credentialed/ssh-host-keys.json`(신뢰된 서버 신원)과 `evidence/credentialed/pins/`의 스냅샷.
- `evidence/credentialed/<run_id>/commands.jsonl`: 호스트별로 실행된 모든 명령.
- `evidence/check-results.jsonl`: 통과한 점검에 대한 긍정적 증거.
- `scope.json`: 승인 기록과 허용된 플랫폼.

**Tier.** 모든 로그인은 Tier 2입니다. 오프라인 보안 강화 평가는 Tier 1입니다.

**확인 방법.** **자격 증명 기반 점검 결과**에서 범위 안의 모든 호스트가 `ok` 또는 사유를 표시해야 합니다.
`evidence/credentialed/<run_id>/commands.jsonl`을 열어 나열된 읽기 전용 명령만 실행되었는지
확인하십시오. 평가 폴더의 어떤 파일에도 비밀번호가 들어 있지 않은지 확인하십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `help.cred.wizard.title` | Look inside your computers | 컴퓨터 내부 살펴보기 |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | 1/5단계: 허가 |
| `help.cred.permission.title` | Permission | 허가 |
| `wiz.cw_auth_legend` | Written permission (authorization record) | 서면 허가(승인 기록) |
| `help.cred.authrecord.title` | Written permission record | 서면 허가 기록 |
| `wiz.cw_auth_save` | Save the permission record | 허가 기록 저장 |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | 2/5단계: 로그인 정보 |
| `wiz.cw_2a_title` | Windows computers | Windows 컴퓨터 |
| `help.cred.windows_depth.title` | Windows sign-in | Windows 로그인 |
| `help.cloud.domain.title` | Windows domain login | Windows 도메인 로그인 |
| `wiz.cw_2b_title` | Linux / Unix servers | Linux / Unix 서버 |
| `help.cred.linux.title` | Linux sign-in | Linux 로그인 |
| `wiz.cw_test_btn` | Test on one computer | 컴퓨터 한 대에서 테스트 |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | 3/5단계: 서버 신원 확인 |
| `help.cred.hostkeys.title` | Server identity | 서버 신원 |
| `wiz.cw_ks_btn` | Check servers | 서버 확인 |
| `wiz.cw_pins_save` | Save trusted servers | 신뢰하는 서버 저장 |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | 4/5단계: 관리자 점검(선택 사항) |
| `help.cred.sudo.title` | Administrator checks (sudo) | 관리자 점검(sudo) |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | 5/5단계: 검토 및 실행 |
| `help.cred.review.title` | Review before you run | 실행 전 검토 |
| `help.vulndata.title` | Vulnerability data | 취약점 데이터 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `wiz.cw_res_title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `help.cred.results.title` | Credentialed results | 자격 증명 기반 점검 결과 |
<!-- labels:end -->
