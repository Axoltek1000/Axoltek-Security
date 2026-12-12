<!-- translation: lang=ko source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 위협 인텔리전스와 취약점 우선순위 지정 (`threat-intel-and-vuln-prioritisation`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

CVSS 기본 점수는 결함이 이론적으로 얼마나 심각할 수 있는지를 말해 줄 뿐, 누군가 실제로 그것을 악용하고 있는지는 알려 주지 않습니다. 이 스킬은 환경의 발견 사항에 위협 인텔리전스, 즉 알려진 악용 여부와 악용 가능성 확률을 더합니다. 그래서 기관은 어떤 공격자도 건드리지 않는 높은 CVSS 숫자를 쫓는 대신 정말 중요한 것부터 패치할 수 있습니다.

**사전 조건:** 범위 확인을 통과했고, `vulnerability-scanning`과 `patch-and-eol-review`의 발견 사항이 `engagement/findings/`에 있어야 합니다. 이 작업은 `safety-ruleset` 아래에서 이미 수집된 데이터를 읽기 전용으로 분석하는 것(Tier 1)입니다.

## 발견 사항 보강

1. **CISA KEV가 먼저입니다.** Known Exploited Vulnerabilities 카탈로그에 있는 항목은 실제로 악용되고 있습니다. CVSS와 상관없이 가장 먼저 패치할 대상으로 다루십시오.
2. **EPSS를 더합니다.** FIRST의 Exploit Prediction Scoring System은 CVE가 가까운 시일 안에 악용될 확률을 알려 줍니다. 아직 KEV에 없는 나머지 많은 항목의 순위를 정하는 데 사용하십시오.
3. **NVD 추정보다 공급업체 수정 데이터를 우선합니다.** 자격 증명으로 호스트를 읽은 경우에는 공급업체 자체의 수정 데이터를 사용합니다. Windows에는 Microsoft Security Response Center(MSRC), Linux 패키지에는 OSV.dev 배포판 권고(Linux 패키지에는 절대 NVD를 쓰지 마십시오. 배포판은 수정 사항을 백포트하므로 NVD 버전 범위는 오탐을 만듭니다), 더 이상 수정이 나오지 않는 제품에는 endoflife.date를 사용합니다.
4. **선택 사항: 인텔리전스 공유.** 기관이 공유 커뮤니티에 참여하고 있다면 MISP로 IOC와 커뮤니티 인텔리전스를 가져와 연관 분석할 수 있습니다. 여기의 도구는 팀이 직접 운영하며 예시입니다.

## 각 발견 사항의 확실성 따져 보기

악용 여부뿐 아니라 증거의 강도로도 우선순위를 정하십시오. Axoltek은 각 CVE 발견 사항에 신뢰도를 표시합니다.

- **confirmed (credentialed)**(확인됨, 자격 증명 기반): 설치된 버전을 호스트에서 읽었고 공급업체 데이터상 취약합니다. 이것부터 조치하십시오.
- **likely (credentialed version)**(가능성 높음, 자격 증명 기반 버전): 버전은 호스트에서 읽었지만 일치 정도가 덜 정확합니다(예: 사용자별 설치나 느슨한 제품 매핑).
- **potential (version-based)**(잠재적, 버전 기반): 네트워크 배너만으로 추정한 것입니다. 절대 확인되었다고 하지 마십시오. 나중에 자격 증명으로 읽으면 확인되거나(하나의 발견 사항으로 병합), 배제되거나(삭제되지 않고 보고서의 배제 항목 부록에 표시), 미해결로 남습니다.

KEV에 등재된 CVE가 "potential"뿐이라도 *확인하는 일*은 급합니다. 다만 조치는 "이 호스트가 침해되었다"가 아니라 "호스트에서 확인하라"입니다.

## SSVC 방식으로 결정하기

하나의 숫자가 아니라 세 가지 축을 결합하여 결정합니다.

- **악용** — 활발히 악용됨(KEV) / 높은 EPSS / 관찰되지 않음.
- **노출** — 인터넷에 노출됨 / 분리된 네트워크 / 내부 전용.
- **업무 영향** — 영향을 받는 시스템과 데이터의 중요도.

조합을 **즉시 조치 / 일정 수립 / 보류**에 대응시킵니다. 노출된 핵심 시스템에 있는 알려진 악용 결함은 CVSS가 중간이어도 즉시 조치입니다. 격리된 저가치 호스트에 있고 EPSS가 거의 0인 높은 CVSS 문제는 일정을 잡거나 보류할 수 있습니다.

## 발견 사항 기록

보강한 내용을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 다시 기록합니다. 영향을 받는 각 발견 사항에 KEV 상태, EPSS 백분위, SSVC 방식의 결정과 그 근거를 추가하고 심각도를 그에 맞게 조정합니다. 프레임워크 참조: CISA KEV, FIRST EPSS, SSVC, NIST CSF Identify, CIS Control 7 "Continuous Vulnerability Management". 이 스킬은 `risk-scoring`을 명시적으로 보완하고 그 입력이 됩니다. 심각도와 순서를 바꿀 뿐 별도의 발견 사항 집합을 만들지 않습니다. 순서는 `engagement-orchestrator`로 정합니다.

## 안전 수칙

- 기존 발견 사항만 분석합니다(Tier 1). 악용 가능성을 확인하려고 무언가를 스캔, 탐색, 악용하지 않습니다.
- 위협 인텔리전스는 빨리 낡습니다. 오래된 보강 결과가 최신으로 오해받지 않도록 KEV/EPSS 스냅숏 날짜를 기록하십시오. 7일이 지난 인텔리전스를 최신이라고 설명해서는 안 됩니다.
- 공개된 개념 증명(PoC)이 있다는 사실만으로 우선순위를 올리거나 기한을 앞당기지 마십시오. 결정은 KEV, EPSS, 노출, 영향에 근거하십시오.
- 어떤 시스템에 악용된 결함이 있는지는 민감한 정보로 취급하고 `safety-ruleset`에 따라 다루며, 분석 실행을 `activity-log.md`에 기록하십시오.

## Axoltek으로 실행하기

대부분은 자동으로 이루어집니다. 보고서를 만들 때마다 오프라인 인텔리전스 캐시(`data/intel-cache/`)를 사용해 각 CVE 발견 사항에 CISA KEV 상태, EPSS 점수, SSVC 방식의 결정을 더합니다. 여러분이 할 일은 데이터를 최신으로 유지하고 결과를 정직하게 읽는 것입니다.

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **AI 공격자 방어** 카드(`aad.title`, 도움말 ID `aad`)의 **INTEL** 표시를 확인합니다. FRESH는 24시간 미만, STALE은 7일 이내, NOT CURRENT는 그보다 오래된 상태입니다. FRESH가 아니면 순위를 믿기 전에 새로 고치십시오.
2. 자격 증명 마법사의 5단계에 **이 컴퓨터의 취약점 데이터**(`wiz.cw_vuln_title`, 도움말 ID `vulndata`)가 표시됩니다. **최신 취약점 데이터 다운로드**(`wiz.cw_vuln_download`)는 공개된 MSRC, OSV, endoflife.date 데이터를 가져옵니다. 공개 데이터만 다운로드하며 네트워크에 관한 정보는 아무것도 보내지 않습니다.
3. 다운로드한 뒤 **자격 증명 기반 점검 결과**(도움말 ID `cred.results`) 아래의 **최신 취약점 데이터로 다시 확인**(`wiz.cw_rematch_btn`)을 누릅니다. 새로 로그인하지 않고 오프라인으로 다시 대조합니다.
4. **04 · 산출물 & 경영진 허브**(`gui.card_deliverables`, 도움말 ID `deliverables`)에서 보고서를 엽니다. 발견 사항에 KEV, EPSS, SSVC 결정, 신뢰도 배지가 표시됩니다.

KEV 긴급 처리(fast lane)와 정부 권고 피드용 GUI 버튼은 아직 없습니다. 아래 CLI를 사용하십시오.

**CLI.** 저장소 루트에서 실행합니다. `python -m axoltek...` 명령 전에 PowerShell에서는 `$env:PYTHONPATH='tools'`, bash에서는 `PYTHONPATH=tools`를 설정하십시오.

| 작업 | 명령 |
|---|---|
| KEV, Tor 출구 목록, abuse.ch Feodo 새로 고침 | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| EPSS와 NVD 제품 색인 새로 고침 | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| MSRC, OSV, endoflife.date 새로 고침 | `./tools/Update-Utilities.ps1 -UpdateVulnContent` 또는 `python -m axoltek.intel.vuln_content_sync` |
| 취약점 데이터 최신 상태 보기 (네트워크 사용 안 함) | `python -m axoltek.intel.vuln_content_sync --status` |
| 평가를 오프라인으로 다시 대조 | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| 기한이 포함된 KEV 긴급 목록 (오프라인) | `python -m axoltek.intel.kev_fastlane <eng>`. 마지막 KEV 스냅숏 이후 추가된 CVE만 보려면 `--delta-only`를 붙입니다 |
| 정부 권고를 가져온 뒤 자산 목록과 대조 | `python -m axoltek.intel.advisories --update`, 그다음 `python -m axoltek.intel.advisories --engagement <eng>` |
| 새 보강 결과로 보고서 다시 만들기 | `python -m axoltek.report.cli render <eng>` |

다운로드는 명시적으로 실행하며 인터넷 연결이 필요합니다. 대조와 보고서 생성은 오프라인으로 이루어집니다.

**결과 위치.** 피드 캐시: `data/intel-cache/`(실행 시에만 사용하며 배포되지 않음, 최신 상태는 `data/intel-cache/manifest.json`). 평가별: `<eng>/assets/host-vuln-status.json`(호스트별, CVE별 상태), `<eng>/findings/f-vuln-cred-*.md`(자격 증명 기반), `<eng>/findings/f-vuln-*.md`(잠재적, 배너 기반), `<eng>/findings/f-eol-*.md`(지원 종료), `<eng>/intel/kev-emergency.json`과 `<eng>/intel/kev-version-checks.json`(긴급 처리), `<eng>/intel/advisory-matches.json`(권고). 보강된 화면은 `<eng>/report/`에 있습니다.

**Tier.** Tier 1입니다. 공개 피드 다운로드는 대상에 접근하지 않으며, 모든 대조는 로컬에서 이루어집니다.

**확인 방법.** `vuln_content_sync --status`와 INTEL 표시로 각 피드가 얼마나 오래되었는지 알 수 있습니다. 긴급 처리 명령은 `KEV emergency items: N`을 출력하며, 각 항목에는 시간 단위 기한이 있습니다(기본값: 랜섬웨어와 연결된 KEV는 24시간, 인터넷 노출은 48시간, 내부는 7일). 보고서에서 KEV에 등재된 발견 사항에 KEV 표시가 있는지, "potential" 발견 사항이 확인된 것으로 설명되지 않는지 확인하십시오. 피드가 없으면 관련 점검은 평가되지 않았다고 말하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `aad.title` | AI-Adversary Defence | AI 공격자 방어 |
| `help.aad.title` | AI-Adversary Defence | AI 공격자 방어 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | 이 컴퓨터의 취약점 데이터 |
| `help.vulndata.title` | Vulnerability data | 취약점 데이터 |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | 최신 취약점 데이터 다운로드 |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 최신 취약점 데이터로 다시 확인 |
| `help.cred.results.title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
<!-- labels:end -->
