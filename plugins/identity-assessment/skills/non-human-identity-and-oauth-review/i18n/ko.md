<!-- translation: lang=ko source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 비인간 ID(NHI) 및 OAuth 동의 상태 검토

오늘날 대기업과 중견 기업에서는 비인간 ID(서비스 계정, Entra 앱 등록, AWS IAM 역할, Kubernetes 서비스
계정, CI/CD 토큰, OAuth 통합)가 직원 수보다 10배에서 50배 많습니다. NHI는 대화형 MFA를 사용할 수
없고 자격 증명을 거의 교체하지 않기 때문에, 클라우드 및 하이브리드 침해(예: Midnight Blizzard와
Scattered Spider 캠페인)에서 지속성과 권한 상승의 주요 경로가 됩니다.

**사전 조건:** `scope-and-authorization`을 통과했고 `safety-ruleset`에 따라 작업합니다.

## Tier 1 — 자율 읽기 전용 NHI 및 OAuth 인벤토리
1. **Entra ID / M365와 Google Workspace의 OAuth 앱 동의 부여:**
   - 모든 엔터프라이즈 애플리케이션(`ServicePrincipal`)과 `OAuth2PermissionGrants`를 열거합니다.
   - 확인되지 않았거나 제3자 게시자에게 부여된 고위험 위임 또는 애플리케이션 권한을 표시합니다:
     `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Directory.ReadWrite.All`,
     `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`.
   - **사용자 동의**가 꺼져 있는지, 또는 관리자 워크플로 승인이 있는 확인된 게시자로 제한되어
     있는지 확인합니다(`CIS M365 5.1.5`).
2. **서비스 주체와 앱 등록의 자격 증명 관리 상태:**
   - 만료 기간이 365일을 넘는 활성 비밀번호 자격 증명(클라이언트 비밀)이나 인증서를 가진 앱 등록과
     서비스 주체, 또는 한 번도 교체되지 않은 여러 개의 겹치는 비밀을 식별합니다.
   - Tier-0 디렉터리 역할(`Global Administrator`, `Application Administrator`,
     `Cloud Application Administrator`, `Privileged Role Administrator`)이 할당된 서비스 주체를
     모두 표시합니다.
3. **온프레미스 AD 서비스 계정:**
   - 서비스 계정으로 쓰이는 대화형 사용자 계정(`servicePrincipalName` 설정 + `DONT_EXPIRE_PASSWORD`)을
     식별합니다. **그룹 관리 서비스 계정(gMSA)** 또는 **위임된 관리 서비스 계정(dMSA)**으로의 전환을
     권고합니다.
4. **클라우드 워크로드 ID 페더레이션 (AWS / Azure / GCP):**
   - 정적 IAM 사용자 액세스 키(`AKIA...`), GCP 서비스 계정 JSON 키, Azure 스토리지 계정 키를
     감사합니다. GitHub Actions, GitLab CI, AKS/EKS/GKE 파드에서는 정적 비밀을 수명이 짧은 **OIDC
     워크로드 ID 페더레이션**으로 바꾸도록 권고합니다.

## Tier 2 — 운영자가 승인한 토큰 및 범위 검증
`approvals.json`에 운영자의 명시적 승인이 필요합니다.
1. **사용되지 않거나 권한이 과도한 NHI 확인:**
   - 로그인 및 활동 로그(Entra 서비스 주체 로그인, AWS IAM Access Advisor, GCP Policy Analyzer)를
     부여된 권한과 대조해, 회수할 수 있는 사용되지 않는 고권한 부여를 식별합니다.

## Tier 3 — 엄격히 제한된 ID 위협 탐지(ITDR) 확인
관리자 + CISO의 이중 서명, SOC 통지, 변경 기간이 필요합니다.
1. **OAuth 동의 및 토큰 재사용 경보 확인:**
   - 운영 환경이 아닌/카나리 테넌트에 무해한 테스트 애플리케이션을 등록하거나, 예상하지 못한 ASN에서
     비정상적인 서비스 주체 토큰 요청을 시뮬레이션해, Microsoft Defender for Cloud Apps / SIEM이
     즉시 높은 심각도의 경보를 울리는지 확인합니다(`MITRE T1528`, `T1098.001`).

## 프레임워크 참조
- **MITRE ATT&CK:** `T1528` (Steal Application Access Token), `T1550.001` (Use Alternate Authentication Material: Application Access Token), `T1098.001` (Additional Cloud Credentials)
- **OWASP Non-Human Identities Top 10 (2025):** NHI1 (Improper Offboarding), NHI2 (Secret Leakage), NHI3 (Vulnerable Third-Party NHI), NHI5 (Overprivileged NHI)
- **CIS Controls v8 & CISA SCuBA:** Control 5.2, 5.3, 6.8; CISA MS.AAD.5.1v1

## Axoltek으로 실행하기

적용 범위에 대해 사용자에게 솔직하게 말하십시오. 현재 Axoltek은 이 검토의 온프레미스 부분만
자동화합니다. **서비스 주체, 앱 등록, 클라이언트 비밀, OAuth 동의 부여, Google Workspace, 클라우드
액세스 키, 워크로드 페더레이션은 방법론만 제공합니다.** 읽기 전용 도구로 직접 검토하고 발견 사항을
직접 기록하십시오.

**자동화된 부분.**

- **Tier 1, 읽기 전용:** 모든 전체 실행의 3b 단계(`tools/Invoke-ExpandedDiscovery.ps1`, Module 2)가
  SPN이 있는 사용자 계정(gMSA나 dMSA로 바꿔야 하는 서비스 계정)의 수와 gMSA의 수를 셉니다. 이를
  위해서는 평가용 PC가 도메인에 가입되어 있고, 도메인이 `engagement/scope.json`의
  `identityScope.adDomains`에 나열되어 있어야 합니다. `active-directory-review`를 참조하십시오.
- **Tier 2, `T2-NHI-OAUTH-01`:** 그 디렉터리 증거를 재사용합니다. 새로 보내는 것은 없습니다.
  `GAP_CONFIRMED`는 SPN이 있는 사용자 계정이 존재한다는 뜻이고, `CONTROL_VERIFIED`는 **그 점검
  하나에 한해서만** 발견되지 않았다는 뜻입니다. 요약에는 서비스 주체와 OAuth 동의 부여가 평가되지
  않았다고 적혀 있습니다. 보고서에도 그렇게 반복해 적으십시오.
- **Tier 3, `T3-NHI-CANARY-01`:** 계획만 있으며 `NOT_EXECUTED`로 기록됩니다. 아무것도 보내지
  않습니다. 운영자가 승인된 변경 기간에 카나리 워크로드 ID 로그인을 수행한 다음 SIEM이 어떻게
  반응했는지 기록합니다(아래 CLI 참조).
- **코드와 구성 안의 비밀:** 저장소에서 유출된 키와 클라이언트 비밀은
  `secrets-and-exposure-scanning`을 참조하십시오.

**비밀 정보는 채팅에 넣지 않습니다.** 사용자에게 클라이언트 비밀, 액세스 키, 토큰, 비밀번호를
채팅에 입력하라고 절대 요청하지 말고, 명령줄에도 절대 넣지 마십시오. 비밀 정보는 ID, 소유자, 만료
날짜만 기록하며, `safety-ruleset`에 따라 마스킹합니다.

**GUI 경로** (`python tools/gui_server.py`, 또는 `easy-gui.bat` / `easy-gui.sh`):

1. 카드 `gui.card_scope`("01 · 범위 & 평가", help `scope`): 평가를 설정하고 권한을 부여합니다
   (`gui.btn_apply_auth` "권한 적용", help `scope.authorize`).
2. 카드 `gui.card_tier`("02 · 실행 Tier & 거버넌스", help `tier`): Tier 2를 선택하고
   `gui.legend_t2`(help `tier.tasks`) 아래에서 `T2-NHI-OAUTH-01`에 체크합니다. Tier 3의 경우 이중
   승인은 `gui.tier3_heading`("Tier-3 이중 승인 거버넌스 & 감사 기록", help `tier.tier3`) 아래에
   있으며, 여기서 `T3-NHI-CANARY-01`에 체크할 수 있습니다.
3. `gui.btn_run`("보안 평가 실행")을 누르고 카드 `gui.card_deliverables`(help `deliverables`)를
   읽습니다.

**CLI** (저장소 루트에서):

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

Python 모듈은 `tools` 폴더에서 실행하므로(패키지로 설치되지 않음), 평가 폴더는 한 단계 위에
있습니다.

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

Tier-3 작업을 먼저 실행하지 않으면 확인 기록(attestation)은 거부되며, 기존 확인 기록은 절대 조용히
덮어쓰지 않습니다.

**결과 저장 위치** (평가 폴더 안):

| 파일 | 내용 |
|---|---|
| `assets/ad-identity-posture.json` | SPN이 있는 사용자 계정과 gMSA 수 |
| `assets/tier23-validation-results.json` | `T2-NHI-OAUTH-01`과 `T3-NHI-CANARY-01`의 결과와 확인 기록 |
| `findings/F-*.md` | "서비스 계정이 gMSA 대신 SPN이 있는 사용자 계정을 사용함" 및 관련 ID 발견 사항 |
| `report/posture-report.html` | 보고서 |

**확인됨과 잠재적.** 사용자 계정의 SPN은 확인된 사실입니다. 그 비밀번호가 약한지는 승인된 테스트로
보여 주지 않는 한 알 수 없습니다. `TELEMETRY_VERIFIED`는 운영자의 확인 기록에서만 나오며, 프로브
단독으로는 절대 나오지 않습니다.

**프레임워크와 증거.** `wiz.fw_title`("보고서의 프레임워크", help `frameworks`)에서 프레임워크를
고르고, `wiz.pack_title`("감사인 증거 패키지", help `auditorpack`)에서 또는 `tools` 폴더에서
`python -m axoltek.report.cli auditor-pack ../engagement`로 감사인 인계 자료를 만듭니다.

**결과 확인 방법.** `assets/tier23-validation-results.json`에서 `T2-NHI-OAUTH-01`을 찾으십시오. 결과가
`NOT_EXECUTED`이면 디렉터리를 읽지 못한 것입니다. `identityScope.adDomains`를 고치고 다시
실행하십시오. 보고서에 어떤 NHI 영역은 직접 검토했고 어떤 영역은 전혀 검토하지 않았는지 분명히
적혀 있는지 확인하십시오.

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 이중 승인 거버넌스 & 감사 기록 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
<!-- labels:end -->
