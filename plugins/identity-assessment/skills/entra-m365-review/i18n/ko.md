<!-- translation: lang=ko source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Entra ID / M365 검토

클라우드 ID는 오늘날 테넌트의 가장 중요한 자산입니다. Entra ID는 메일함, 파일, 그리고 Single Sign-On
뒤의 모든 SaaS 앱에 대한 접근을 중개합니다. 상시 Global Admin 하나, 보호되지 않은 레거시 인증 경로
하나, 부정한 OAuth 부여 하나만으로도 테넌트가 조용히 장악될 수 있습니다. 이 검토는 방어 관점에서 그런
빈틈을 찾아 각각에 대한 수정 방법을 함께 제시합니다.

**사전 조건:** 범위 관문을 통과했고, 대상 테넌트가 `engagement/scope.md`에 있으며, `safety-ruleset`에
따라 작업합니다. 최소 권한 읽기 역할로 Microsoft Graph와 관리 포털을 통해 하는 읽기 전용 검토는
Tier 1(자율)입니다. 모든 정책 변경, 역할 활성화, 자격 증명/MFA 테스트는 Tier 2입니다(사람의 명시적
승인, 계정 잠금에 안전한 방식, 읽기 전용 증명 우선). 파괴적인 작업, DoS, 데이터 유출은 모든 Tier에서
금지입니다. 하이브리드 테넌트는 온프레미스와 연결되므로 `active-directory-review`와 함께
진행하십시오.

## 특권 역할과 조건부 액세스

- 특권 역할 할당을 검토하십시오. Global Admin 수를 세고(이름이 지정된 소수를 목표로), 역할이 승인과
  활성화 제한이 있는 PIM을 통해 **상시**인지 **적격**인지 확인합니다. 수정: 상시 관리자를 적격/JIT로
  옮기고, 활성화 시 MFA를 요구하고, Global Admin은 2~4명으로 유지합니다.
- 조건부 액세스 적용 범위의 빈틈을 평가하십시오. 일부 앱만이 아니라 모든 곳에서 MFA 필수, 레거시
  인증 차단, 장치 준수 / 관리 장치 요구, 위험 기반 로그인 정책, 실수로 들어간 "모든 사용자" 제외가
  없는지 확인합니다. 수정: 보고 전용이거나 할당되지 않은 정책을 정리하고, 적용 범위에 구멍이 없는지
  확인합니다.
- 보안 기본값과 사용자 지정 CA 중 무엇을 쓰는지 확인하십시오. 둘 다 쓰지 않는 테넌트는 노출되어
  있습니다. 수정: 사용자 지정 CA를 쓰지 않는다면 보안 기본값을 켭니다.

## 인증 방법, 비상 계정, 레거시 인증

- 등록된 MFA/암호 없는 인증 방법을 검토하고, SMS/음성에서 벗어나 피싱 방지 방식(FIDO2/패스키,
  Windows Hello, 인증서 기반)으로 유도하십시오. 수정: 인증 방법 정책에서 피싱 방지 요소를 우선하도록
  설정합니다.
- 비상(break-glass) 계정이 있는지, 계정을 잠글 수 있는 CA에서 제외되어 있는지, 길고 고유한 자격
  증명을 쓰는지, 모니터링되는지 확인하십시오. 수정: 클라우드 전용 비상 계정 두 개를 두고, 사용 시
  경보를 보냅니다.
- 레거시 인증 프로토콜(IMAP/POP/SMTP AUTH, 구형 Office)을 탐지하십시오. 이들은 MFA를 우회합니다.
  수정: CA로 레거시 인증을 차단하고 프로토콜을 끕니다.

## 게스트, 앱, 동의, 하이브리드 동기화

- 게스트/외부(B2B) 접근과 테넌트 간 설정을 검토하십시오. 지나치게 넓은 게스트 초대 권한과 오래된
  게스트를 확인합니다. 수정: 초대할 수 있는 사람을 제한하고, 외부 협업 설정을 검토하고, 오래된
  게스트를 만료시킵니다.
- 앱 등록과 서비스 주체, 그리고 부정 동의 위험(위임/앱 권한이 과도하거나 확인되지 않은 앱)에 대한
  OAuth 동의 부여를 검토하십시오. 수정: 위험한 범위에는 관리자 동의를 요구하고, 사용자 동의를
  제한합니다.
- Entra Connect / 클라우드 동기화 노출을 검토하십시오. 동기화 서버는 tier-0 자산입니다. 비밀번호 해시
  동기화와 통과 인증 중 무엇을 쓰는지, 온프레미스 관리자가 클라우드로 피벗할 수 없는지 확인합니다.
  수정: 동기화 호스트를 보안 강화하고 tier-0 수준으로 보호합니다.

팀이 권한을 받아 실행하는 읽기 전용 도구의 예: Microsoft Secure Score, Maester, ScubaGear(CISA SCuBA
기준), Graph 읽기 전용 쿼리. 도구와 버전을 기록하십시오. 실제로 역할을 활성화하거나 자격 증명을
테스트하는 것은 Tier 2입니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 계정/앱 식별자), 증거(포털/Graph 출력 또는 도구 ID와 당신의 메모), 비즈니스 영향,
조치 방법(구체적인 설정), 프레임워크 참조(Essential Eight "Multi-factor authentication"과 "Restrict
administrative privileges", CIS Controls 5 & 6, NZISM, NZ PSR, NIST CSF 2.0 Protect/Detect)를
포함합니다. 뉴질랜드 기관은 관련 M365 보안 강화 기준에도 맞춰야 합니다. 발견된 자격 증명은
`safety-ruleset`에 따라 다루십시오. 마스킹하고, 절대 붙여 넣지 마십시오.

## Axoltek으로 실행하기

적용 범위에 대해 사용자에게 솔직하게 말하십시오. **현재 이 검토의 대부분은 방법론만 제공합니다.**
Axoltek은 아직 조건부 액세스, PIM, 인증 방법, 게스트, OAuth 동의 부여, 레거시 인증 로그인, 비상 계정,
Entra Connect 설정을 읽지 않습니다. 이 점검은 위에 나온 읽기 전용 도구로 직접 수행하고, 발견 사항도
직접 기록하십시오.

**Axoltek이 자동화하는 부분 (Tier 2, 읽기 전용).** 클라우드 수집기(`axoltek.cloud.cloud_posture`)는
Microsoft Entra / Azure가 평가 범위에서 승인되고 읽기 권한 정보가 제공된 경우 Tier-2 실행의 5단계에서
실행됩니다. 수집기는 다음을 합니다.

- 읽기 접근이 동작하는지 확인하는 읽기 전용 프로브 하나를 실행하고, 해당 신호가 있을 때만 두 가지
  기본 규칙(보안 기본값과 조건부 액세스 MFA가 모두 없음, Global Administrator가 5명 초과)을
  적용합니다.
- Resource Graph와 Defender for Cloud를 통해 Azure 구독 리소스를 읽습니다(예: 스토리지 공유 키 접근,
  웹 앱 기본 게시 자격 증명, 열린 관리 포트).
- "진단 설정으로 내보낸 Entra ID 로그인 및 감사 로그"(`D0-ENTRA-DIAG-SETTINGS`)는 읽기 전용 허용
  목록으로 읽을 수 없으므로 **평가되지 않음**으로 기록합니다. Entra 관리 센터에서 확인하십시오.

수집기는 Azure CLI(`az`)를 사용합니다. `az`가 설치되어 있고, 운영자가 자신의 터미널에서 읽기 역할만
가진 상태로 승인된 테넌트에 로그인했는지 확인하십시오.

**자격 증명은 채팅에 넣지 않습니다.** 앱 등록의 클라이언트 비밀은 GUI에만 입력합니다. 해당 실행에만
전달되고 절대 저장되지 않습니다. **사용자에게 비밀, 비밀번호, 토큰을 채팅에 입력하라고 절대 요청하지
마십시오.** 명령줄에도 절대 넣지 마십시오. 사용자가 공유하려 하면 멈추게 하고 GUI 입력란을
안내하십시오.

**GUI 경로** (`python tools/gui_server.py`, 또는 `easy-gui.bat` / `easy-gui.sh`):

1. 카드 `gui.card_scope`("01 · 범위 & 평가", help `scope`): 평가를 설정하고 권한을 부여합니다
   (`gui.btn_apply_auth` "권한 적용", help `scope.authorize`).
2. 카드 `wiz.cw_title`("컴퓨터 내부 살펴보기(자격 증명 기반 점검)", help `cred.wizard`):
   `gui.env_cloud_detected`("클라우드 / 하이브리드 환경 감지됨", help `cloud.cloud`)가 나타나지
   않으면 `gui.env_more_summary`(help `cloud.manual`)를 열고 `gui.env_opt_entra`("Microsoft Entra /
   Azure")에 체크합니다. "Microsoft Entra / Azure 읽기 전용 검색 승인"에 체크하고, **읽기 전용** 앱
   등록의 Azure Client ID, Azure Tenant ID, Azure Client Secret을 입력합니다.
3. 카드 `gui.card_tier`("02 · 실행 Tier & 거버넌스", help `tier`): Tier 2를 선택합니다.
4. `gui.btn_run`("보안 평가 실행")을 누르고 카드 `gui.card_deliverables`(help `deliverables`)를
   읽습니다.

하이브리드 테넌트는 `active-directory-review`도 실행하십시오. Entra Connect 서버는 tier-0 자산입니다.

**CLI** (Python 모듈은 패키지로 설치되지 않으므로 `tools` 폴더에서 실행하며, 평가 폴더는 한 단계 위에
있습니다. Tier 2 이상이고, 테넌트가 `scope.json`의 `credentialedScope.cloudTenants`에서 승인되었고,
GUI가 한 번의 실행을 위해 설정하는 프로세스 환경에 읽기 권한 정보가 있을 때만 실행됩니다):

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

읽기 권한 정보가 없으면 모듈은 "skipped" 메모를 출력하고 아무것도 쓰지 않습니다. 이는 안전하며
예상된 동작입니다.

**결과 저장 위치** (평가 폴더 안):

| 파일 | 내용 |
|---|---|
| `assets/cloud-tenant-posture.json` | 출처 정보가 표시된 정규화된 컨트롤 플레인 결과 |
| `findings/F-CLOUD-*.md` | 신호가 있을 때의 기본 ID 규칙(기본 MFA, Global Admin 수) |
| `findings/F-CPOST-*.md` | Azure 컨트롤 플레인 발견 사항 |
| `findings/telemetry-prereqs.json` | 평가되지 않은 Entra 진단 설정을 포함한 로깅 전제 조건 |
| `report/posture-report.html` | 프레임워크 격차 보기가 포함된 보고서 |

**확인됨과 잠재적.** 테넌트에서 읽은 설정은 확인된 사실입니다. 수집기가 읽지 못한 점검은 "평가되지
않음"이며, 절대 "통과"가 아닙니다. 직접 추가하는 발견 사항에는 어떤 도구와 버전이 증거를 만들었는지
적어야 합니다.

**프레임워크와 증거.** `wiz.fw_title`("보고서의 프레임워크", help `frameworks`)에서 프레임워크를
고릅니다. 감사인 인계 자료는 `wiz.pack_title`("감사인 증거 패키지", help `auditorpack`)에서 또는
`tools` 폴더에서 `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`로
만듭니다.

**결과 확인 방법.** `assets/cloud-tenant-posture.json`을 열어 Entra/Azure 테넌트가 오류 메모 없이
나타나는지 확인하십시오. 실행 로그에 "no authorized cloud tenants in scope" 또는 "no credentials in
environment"라고 나오면 승인이나 읽기 권한 정보를 고치고 다시 실행하십시오.

## 안전장치

- 기본적으로 최소 권한 읽기 역할로 읽기 전용 검토를 하십시오. 검토 중에 CA 정책, 역할, 테넌트 설정을
  절대 바꾸지 마십시오.
- Tier 2 승인과 계정 잠금에 안전한 계획 없이 자격 증명이나 MFA 테스트, 비밀번호 스프레이를 하지
  마십시오(Smart Lockout을 지키고 속도를 제한).
- 테넌트 데이터나 토큰을 절대 유출하지 마십시오. 모든 작업을 `activity-log.md`에 기록하고, 확실하지
  않은 단계는 `engagement-orchestrator`를 통해 확인을 요청하십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `gui.btn_apply_auth` | Apply Authorization | 권한 적용 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | 클라우드 / 하이브리드 환경 감지됨 |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 내 환경에는 다음도 포함됩니다… (자동 감지되지 않은 경우 수동으로 표시) |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
<!-- labels:end -->
