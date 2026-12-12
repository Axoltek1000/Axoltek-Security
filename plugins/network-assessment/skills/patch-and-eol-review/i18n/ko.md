<!-- translation: lang=ko source=plugins/network-assessment/skills/patch-and-eol-review/SKILL.md source-sha256=ee3b94141c51 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 패치 및 지원 종료(EOL) 검토

패치되지 않았거나 지원이 끝난 시스템은 어떤 환경에서든 가장 확실하게 악용되는 약점입니다. 미묘해서가
아니라, 어디에나 있고 찾기 쉽기 때문입니다. 이 스킬은 원시 버전 데이터를 바탕으로 무엇이 뒤처져
있는지, 무엇은 더 이상 고칠 수 없는지, 무엇을 먼저 조치해야 하는지를 분명하게 보여 줍니다.

**사전 조건:** 범위 관문을 통과했고, 대상이 `engagement/scope.md`에 있으며, 인증 스캔 결과와
`asset-discovery` 인벤토리를 사용할 수 있고, `safety-ruleset`에 따라 작업합니다(이 검토는 Tier 1의
읽기 전용 분석입니다).

## 패치 상태 파악

1. **자격 증명 기반 데이터에서 시작하십시오.** `vulnerability-scanning`의 인증 스캔과
   `asset-discovery` 인벤토리는 실제 설치된 버전과 패치 수준을 알려 주며, 원격 추측보다 훨씬
   신뢰할 수 있습니다.
2. **최신 버전과 설치된 버전을 비교하십시오.** 각 OS와 주요 애플리케이션에 대해 설치된 버전/패치
   수준을 현재 지원되는 기준과 비교합니다. 근본 원인별로 묶으십시오. "호스트 60대에 이번 달 누적
   업데이트 누락"은 영향받는 개수가 붙은 하나의 발견 사항입니다.

## 지원 종료 및 미지원 식별

- **OS, 소프트웨어, 펌웨어, 장비.** 공급업체의 지원 종료(EOL) 또는 지원 기간이 끝난 것은 모두
  표시하십시오. 더 이상 보안 업데이트를 받지 못하므로, 앞으로 생길 취약점을 막아 줄 패치는 영원히
  나오지 않습니다. 잊기 쉬운 네트워크 장비, 하이퍼바이저, 임베디드/OT 장비도 포함하십시오.
- **지원 종료와 단순히 뒤처진 것을 구별하십시오.** 뒤처졌지만 지원되는 시스템은 패치할 수 있고,
  지원이 끝난 시스템은 교체, 격리, 또는 문서화된 위험 수용이 필요합니다. 조치 방법이 다르므로
  발견 사항에 어느 쪽인지 적어야 합니다.

## 지연 시간 측정과 우선순위 지정

- **패치 지연 시간과 SLA 비교.** 패치까지 걸린 시간을 기관의 SLA와 Essential Eight 기한에 비추어
  측정합니다. 구조적인 지연은 개별 패치 누락과는 별개의 프로세스 발견 사항입니다.
- **노출 + KEV 기준으로 우선순위를 정하십시오.** CVSS만이 아니라 실제 노출(인터넷 노출인지
  세그먼트로 분리되어 있는지)과, 누락된 패치가 CISA KEV / 실제로 악용 중인 CVE를 해결하는지에 따라
  순위를 매깁니다. 노출된 EOL 장치의 악용 중인 결함이 목록의 맨 위입니다.

## 확인됨과 잠재적, 그리고 데이터의 최신성

- **각 결과가 얼마나 확실한지 말하십시오.** 네트워크 배너에서 읽은 버전은 `potential`입니다. 배너에
  보이지 않는 백포트로 서비스가 패치되어 있을 수 있기 때문입니다. 호스트에 로그인해 읽은 버전은
  `likely (credentialed version)` 또는 `confirmed (credentialed)`입니다. 그대로 보고하고, 잠재적
  일치를 확인된 패치 누락으로 제시하지 마십시오.
- **자격 증명 기반 결과가 이전 추측을 대체합니다.** 자격 증명 기반 확인이 같은 호스트에서 같은
  CVE를 찾으면 잠재적 발견 사항은 그 결과에 병합됩니다. 공급업체 데이터가 수정이 설치되어 있다고
  보여 주면 잠재적 발견 사항은 제거되고 "자격 증명 기반 확인으로 배제됨" 아래에 나열됩니다.
  로그인할 수 없었던 호스트는 그 이유를 적은 메모와 함께 잠재적 발견 사항을 유지합니다.
- **EOL 판단에는 자격 증명 기반 버전이 필요합니다.** Axoltek은 로그인한 호스트에 대해서만
  (endoflife.date 데이터로) 지원 종료 발견 사항을 만듭니다. 인증하지 않은 호스트는 절대 EOL로
  표시하지 않습니다.
- **먼저 데이터의 최신성을 확인하십시오.** 패치와 EOL 판단은 다운로드한 취약점 데이터(Windows는
  MSRC, Linux 배포판은 OSV, 그리고 endoflife.date)만큼만 최신입니다. 데이터가 없거나 오래되었으면
  환경이 최신이라고 주장하는 대신 보고서에 그렇게 적으십시오.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 영향 개수), 증거(스캔 참조, 버전, EOL 날짜), 비즈니스 영향, 조치 방법(구체적인
업데이트, 업그레이드 경로, 교체, 또는 격리), 프레임워크 참조(Essential Eight "Patch Operating
Systems"와 "Patch Applications" 성숙도, CIS Control 7 "Continuous Vulnerability Management",
NZISM 패치 관리, NIST CSF Identify 및 Protect에 대응)를 포함합니다. 입력은 `asset-discovery`와
`vulnerability-scanning`에서 가져오고, 점수는 `risk-scoring`으로, 순서는
`engagement-orchestrator`로 정합니다.

## 안전장치

- 이 검토는 이미 수집된 데이터의 읽기 전용 분석(Tier 1)입니다. 아무것도 패치하거나, 바꾸거나,
  재부팅하지 않습니다. 조치는 기관의 변경 프로세스가 담당합니다.
- 자격 증명 기반 데이터가 있는데 원격 버전 배너만 믿고 EOL을 판단하지 마십시오. 시스템을 미지원으로
  선언하기 전에 확인하십시오.
- 특정 취약 호스트를 지목하는 EOL 및 패치 누락 세부 정보는 `safety-ruleset`에 따라 다루고, 분석
  실행은 `activity-log.md`에 기록하십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **이 컴퓨터.** **패치 및 업데이트 상태** (레이블 키 `gui.patch_title`, help id `patch`)에서
   **지금 내 패치 상태 확인** (`gui.patch_check`)을 누릅니다. 이 컴퓨터 자체의 패치 수준과 대기
   중인 업데이트를 읽습니다. 읽기 전용이며 아무것도 설치하지 않습니다.
2. **다른 컴퓨터 (Tier 2).** **컴퓨터 내부 살펴보기(자격 증명 기반 점검)** (`wiz.cw_title`, help id
   `cred.wizard`)를 사용합니다. `credentialed-host-collection`을 참조하십시오. Windows 호스트는
   빌드, 마지막 업데이트, 대기 중인 업데이트를, Linux 호스트는 패키지 버전을 알려 줍니다.
3. **취약점 데이터.** 그 마법사의 5단계에서 **이 컴퓨터의 취약점 데이터** (`wiz.cw_vuln_title`,
   help id `vulndata`)가 MSRC, OSV, endoflife.date 데이터가 얼마나 오래되었는지 보여 줍니다.
   **최신 취약점 데이터 다운로드** (`wiz.cw_vuln_download`)로 새로 고치고, **다시 확인**
   (`wiz.cw_vuln_refresh`)으로 상태를 다시 읽습니다. `vulnerability-content-and-correlation`을
   참조하십시오.
4. **호스트에 접속하지 않고 다시 확인.** **자격 증명 기반 점검 결과** (`wiz.cw_res_title`, help id
   `cred.results`) 아래의 **최신 취약점 데이터로 다시 확인** (`wiz.cw_rematch_btn`)은 오프라인
   대조와 보고서를 다시 실행합니다.

**CLI.** 저장소 루트에서 실행합니다. `python -m` 모듈은 `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| 이 컴퓨터의 패치 상태 | `python -m axoltek.patch.os_patch --engagement ../engagement` (선택 사항 `--now YYYY-MM-DD`) |
| 취약점 데이터 다운로드 (네트워크 사용, 공개 피드만) | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| 데이터 최신성 표시 (네트워크 사용 안 함) | `python -m axoltek.intel.vuln_content_sync --status` |
| 지원 종료 확인 (오프라인) | `python -m axoltek.intel.eol ../engagement` (먼저 endoflife.date 데이터를 받으려면 `--sync` 추가) |
| 모든 오프라인 대조와 보고서 다시 실행 | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**결과 저장 위치 (평가 폴더).**

- `assets/patch-posture.json`과 `findings/F-PATCH-*.md`: 이 컴퓨터.
- `assets/remote-patch-results.json`과 `findings/f-patch-remote-*.md`: WinRM으로 접속한 Windows
  호스트(check id `credentialed-os-patch-age`, `credentialed-pending-updates`).
- `findings/f-eol-*.md`: 공급업체 지원 종료(check id `credentialed-eol`).
- `assets/host-vuln-status.json`과 `findings/f-vuln-cred-*.md`: 호스트별 누락된 수정.
- 다운로드한 데이터 자체는 평가 폴더 밖, 이 컴퓨터의 `data/intel-cache/`에 남으며 절대 함께 전달되지
  않습니다.

**Tier.** 이 컴퓨터를 읽는 것과 수집된 데이터를 분석하는 것은 Tier 1입니다. 다른 호스트에 로그인하는
것은 서면 승인 기록이 필요한 Tier 2입니다. 사용자에게 채팅에 비밀번호나 키를 입력하라고 절대
요청하지 마십시오. GUI는 로그인 정보를 한 번의 실행에만 사용합니다.

**확인 방법.** 각 발견 사항에는 `confidence` 줄이 있습니다. 잠재적 발견 사항이 확인된 것으로
설명되지 않았는지 확인하십시오. `python -m axoltek.intel.vuln_content_sync --status`를 실행하고
보고서에 `as_of` 날짜를 인용하십시오. 보고서의 "자격 증명 기반 확인으로 배제됨" 목록은 사라진 모든
잠재적 발견 사항을 설명합니다.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | 패치 및 업데이트 상태 |
| `help.patch.title` | Patch & Update Status | 패치 및 업데이트 상태 |
| `gui.patch_check` | Check my patch status now | 지금 내 패치 상태 확인 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `help.cred.wizard.title` | Look inside your computers | 컴퓨터 내부 살펴보기 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | 이 컴퓨터의 취약점 데이터 |
| `help.vulndata.title` | Vulnerability data | 취약점 데이터 |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | 최신 취약점 데이터 다운로드 |
| `wiz.cw_vuln_refresh` | Check again | 다시 확인 |
| `wiz.cw_res_title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `help.cred.results.title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 최신 취약점 데이터로 다시 확인 |
<!-- labels:end -->
