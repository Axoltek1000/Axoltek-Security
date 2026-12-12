<!-- translation: lang=ko source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Active Directory 검토

Active Directory는 가장 중요한 자산입니다. 사용자를 인증하고, 다른 모든 것이 신뢰하는 권한을
부여합니다. 권한이 과도한 계정 하나나 잘못 구성된 ACL 하나만으로도 공격자가 도메인 전체를 손에
넣을 수 있습니다. 이 검토는 적대적인 누군가가 먼저 찾기 전에, 방어 관점에서 그런 경로를 찾아 각각에
대한 수정 방법을 함께 제시합니다.

**사전 조건:** 범위 관문을 통과했고, 대상 도메인/포리스트가 `engagement/scope.md`에 있으며,
`safety-ruleset`에 따라 작업합니다. 최소 권한 계정으로 하는 읽기 전용 열거는 Tier 1(자율)입니다.
모든 자격 증명 테스트, 비밀번호 스프레이, 실제 권한 상승 검증은 Tier 2입니다(사람의 명시적 승인,
계정 잠금에 안전한 방식, 읽기 전용 증명 우선). 파괴적인 작업, DoS, 데이터 유출은 모든 Tier에서
금지입니다. 호스트 수준의 맥락은 `internal-network-pentest`와 조율하십시오.

## 특권 그룹과 관리자 계층 관리

- Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account/Backup Operators의
  구성원을 열거합니다. 과도하거나, 사용되지 않거나, 권한을 낮출 수 있는 사람 계정을 표시하십시오.
  수정: tier-0 그룹은 거의 비워 두고 Just-In-Time으로 운영합니다.
- 중첩 그룹을 추적하십시오. Domain Admins에 중첩된 평범해 보이는 그룹은 숨겨진 경로입니다.
- 관리자 계층을 확인하십시오. tier-0(도메인/DC 제어) 관리자는 전용 계정과 **깨끗한 출발점**(특권
  액세스 워크스테이션)을 사용해야 하며, 자격 증명이 수집될 수 있는 tier-1/2 호스트에 절대 로그온하지
  않아야 합니다. 수정: 로그온 제한과 인증 정책 사일로를 강제합니다.

## 계정, 서비스 계정, Kerberos 노출

- 오래되었거나 사용되지 않는 계정(90일 넘게 로그온 없음), 비활성화되었지만 특권이 있는 계정, 소유자가
  없는 계정(소유자 없음/퇴사자)을 식별합니다. 수정: 비활성화한 다음 제거합니다.
- 서비스 계정을 검토하십시오. SPN이 있는 계정은 Kerberoasting 대상이 되고, "사전 인증 필요 없음"
  계정은 AS-REP roasting 대상이 됩니다. 실제 위험은 이런 계정의 약하거나 오래된 비밀번호입니다.
  수정: 그룹 관리 서비스 계정(gMSA)과 길고 무작위인 비밀번호를 사용하고, 불필요한 SPN / 사전 인증
  예외를 제거합니다.
- 위임: **제약 없는** 위임(가장 높은 위험)을 표시하고, 제약된 위임과 리소스 기반 제약 위임(RBCD)의
  대상이 지나치게 넓지 않은지 검토하십시오. 수정: 제약 없는 위임을 제거하고, tier-0 계정을
  민감/위임 불가로 표시합니다.

## ACL, GPO, 로컬 관리자

- 특권 사용자, 그룹, OU에 대한 위험한 개체 ACL(GenericAll/WriteDACL/WriteOwner)을 찾으십시오. 낮은
  권한의 계정이 권한을 다시 쓸 수 있게 해 주는, 흔하고 조용한 권한 상승 경로입니다. 수정: 최소
  권한으로 재설정하고 AdminSDHolder를 감사합니다.
- GPO 보안을 검토하십시오. 연결된 GPO를 누가 편집할 수 있는지, 약한 설정이나 비밀번호를 배포하는
  GPO가 있는지 확인합니다. 수정: 편집 권한을 제한하고 포함된 비밀 정보를 제거합니다.
- LAPS(또는 Windows LAPS)가 호스트마다 로컬 관리자 비밀번호를 무작위로 만들고, 읽기 권한이
  제한되어 있는지 확인하십시오. 수정: LAPS를 배포하고 공유된 로컬 관리자 비밀번호를 없앱니다.

권한 상승 경로는 무기화된 도구가 아니라 잘못된 구성과 조치 수준에서 설명하십시오. 팀이 권한을 받아
실행하는 읽기 전용 그래프/구성 도구의 예: 공격 경로 그래프에는 BloodHound/SharpHound, 점수화된 상태
점검에는 PingCastle과 Purple Knight. 도구와 버전을 기록하십시오. 실제로 권한을 상승시켜 경로를
검증하는 것은 Tier 2입니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 계정/호스트 개수), 증거(열거 출력 또는 도구 ID와 당신의 메모), 비즈니스 영향, 조치
방법(구체적인 구성 변경), 프레임워크 참조(Essential Eight "Restrict administrative privileges"와
"Multi-factor authentication", CIS Controls 5 & 6, NZISM 접근 통제, NZ PSR, NIST CSF 2.0 Protect)를
포함합니다. 발견된 자격 증명은 `safety-ruleset`에 따라 다루십시오. 마스킹하고, 절대 붙여 넣지
마십시오.

## Axoltek으로 실행하기

Axoltek은 이 검토의 일부를 자동화합니다. 무엇이 다뤄지고 무엇이 다뤄지지 않는지 사용자에게 분명히
말하십시오.

**자동으로 실행되는 부분 (Tier 1, 읽기 전용).** 모든 전체 실행의 3b 단계
(`tools/Invoke-ExpandedDiscovery.ps1`, Module 2)가 LDAP으로 디렉터리를 읽습니다. 사용되지 않는 계정,
만료되지 않는 비밀번호, "비밀번호 필요 없음" 계정, SPN이 있는 사용자 계정(Kerberoasting 대상), 제약
없는 위임, 오래된 `adminCount=1` 계정, LAPS가 없는 컴퓨터, AD CS ESC1 템플릿, 기본값이 아닌 DCSync
권한, Protected Users 밖의 tier-0 계정, gMSA 사용을 확인합니다. 이 단계는 **평가용 PC에 로그인한
Windows 사용자로** 실행되며, 다음 조건에서만 실행됩니다.

- 평가용 PC가 도메인에 가입되어 있고,
- 그 도메인이 `engagement/scope.json`의 `identityScope.adDomains`에 나열되어 있어야 합니다
  (예: `"identityScope": { "adDomains": ["corp.example.test"] }`). 현재 GUI는 이 목록을 채우지
  않으므로 `scope.json`에 직접 추가하십시오. 나열되지 않은 도메인은 건너뛰며, 실행 로그에
  "not in scope"라고 표시됩니다.

도메인 컨트롤러 레지스트리 읽기(LDAP 서명, 채널 바인딩, NTLM 감사)에는 `scope.json`에
`identityScope.readDcRegistry: true`도 필요합니다. 도메인 컨트롤러는 명시적으로 선택하지 않는 한
절대 건드리지 않기 때문입니다.

**Tier 2가 필요한 부분.** 구성원 컴퓨터의 설정 읽기(LAPS 사용 여부, 로컬 관리자 구성원, WDigest, LSA
보호, LM/NTLMv1, SMB 서명, DC의 Print Spooler)는 WinRM을 통한 자격 증명 기반 Windows 점검입니다.
이것은 Tier 2입니다. 운영자가 GUI에서 켜고, 서비스 계정 정보는 GUI에만 입력합니다. **사용자에게
비밀번호, 비밀, 해시를 채팅에 입력하라고 절대 요청하지 마십시오.** 사용자가 입력하려 하면 멈추게 하고
GUI 입력란을 안내하십시오. 범위 안 OU에 로컬 관리자 권한이 있는 전용 서비스 계정(Domain Admin이
아님)을 사용하고, 스캔이 끝나면 비활성화하십시오.

**GUI 경로** (`python tools/gui_server.py`, 또는 `easy-gui.bat` / `easy-gui.sh`):

1. 카드 `gui.card_scope`("01 · 범위 & 평가", help `scope`): 평가를 설정하고 권한을 부여합니다
   (`gui.btn_apply_auth` "권한 적용", help `scope.authorize`).
2. 카드 `wiz.cw_title`("컴퓨터 내부 살펴보기(자격 증명 기반 점검)", help `cred.wizard`):
   `wiz.cw_domain_label`("Windows 도메인", help `cloud.domain`)에 체크하고 `wiz.cw_2a_title`
   ("Windows 컴퓨터", help `cred.windows_depth`)을 작성한 다음, 전체 실행 전에 "컴퓨터 한 대에서
   테스트"를 사용합니다.
3. 카드 `gui.card_tier`("02 · 실행 Tier & 거버넌스", help `tier`): 자격 증명 기반 호스트 점검을
   위해 Tier 2를 선택합니다. `gui.legend_t2`(help `tier.tasks`) 아래의 `T2-CRED-AUDIT-01`은 승인자가
   로컬 자격 증명 상태 점검에 동의한 경우에만 체크하십시오. Tier-3 ITDR 카나리 `T3-IAM-CANARY-01`
   (`gui.tier3_heading` 아래, help `tier.tier3`)은 계획만 있습니다. 아무것도 보내지 않으며, 운영자가
   카나리를 작동시키고 SIEM 결과를 기록합니다.
4. `gui.btn_run`("보안 평가 실행")을 누릅니다.
5. 카드 `gui.card_deliverables`(help `deliverables`)와 `wiz.cw_res_title`("자격 증명 기반 점검 결과",
   help `cred.results`)에서 결과를 읽습니다.

**CLI** (저장소 루트에서):

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

Python 모듈은 `tools` 폴더에서 실행하므로(패키지로 설치되지 않음), 평가 폴더는 한 단계 위에
있습니다.

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

자격 증명 기반 호스트 수집(WinRM)은 GUI나 러너를 통해서만 실행됩니다. 비밀번호를 절대 명령줄로
전달해서는 안 되기 때문입니다.

**결과 저장 위치** (평가 폴더 안):

| 파일 | 내용 |
|---|---|
| `assets/ad-identity-posture.json` | 디렉터리 개수와 마스킹된 샘플. `queryErrors`와 `skippedReason`은 무엇이 평가되지 않았는지 알려 줌 |
| `assets/host-config.json` | WinRM으로 읽은 호스트별 설정 (Tier 2) |
| `assets/tier23-validation-results.json` | Tier-2/3 작업 결과 (`GAP_CONFIRMED`, `CONTROL_VERIFIED`, `NOT_EXECUTED`) |
| `findings/F-*.md` | AD 발견 사항(Kerberoasting 노출, 사용되지 않는 계정, 만료되지 않는 비밀번호, 제약 없는 위임, ESC1, DCSync, Protected Users, LDAP 서명)과 `AXH-WIN-009`(LAPS), `AXH-WIN-013`(추가 로컬 관리자), `AXH-WIN-014`(WDigest), `AXH-WIN-015`(LSA 보호), `AXH-WIN-016`(LM/NTLMv1) 같은 `F-HARDEN-*` 호스트 규칙 |
| `report/posture-report.html` | 프레임워크 격차 보기가 포함된 보고서 |

**확인됨과 잠재적.** 디렉터리에서 바로 읽은 개수(예: "제약 없는 위임이 있는 계정 12개")는 확인된
사실입니다. "Kerberoasting 대상"은 계정이 오프라인 공격을 받을 *수 있다*는 뜻입니다. Axoltek은
아무것도 크래킹하지 않으므로, 승인된 Tier-2 테스트로 보여 주지 않은 한 비밀번호가 약하다고 주장하지
마십시오. `null` 개수나 `queryErrors`의 항목은 "평가되지 않음"을 뜻하며, 절대 "문제없음"이
아닙니다.

**프레임워크와 증거.** `wiz.fw_title`("보고서의 프레임워크", help `frameworks`)에서 프레임워크를
고릅니다. 결과를 감사인에게 넘기려면 `wiz.pack_title`("감사인 증거 패키지", help `auditorpack`)에서
패키지를 만들거나, `tools` 폴더에서
`python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`를 실행합니다.

**결과 확인 방법.** `assets/ad-identity-posture.json`을 열어 `domainJoined`가 `true`이고
`skippedReason`이 비어 있는지 확인하십시오. 도메인을 건너뛰었다면 `identityScope.adDomains`를 고치고
다시 실행하십시오. 각 발견 사항에는 증거 파일 이름이 있습니다. 보고하기 전에 개수 하나를 Active
Directory Users and Computers나 PingCastle과 대조해 확인하십시오.

## 안전장치

- 기본적으로 최소 권한 계정으로 읽기 전용 열거를 하십시오. 검토 중에 AD 개체, GPO, 그룹 구성원을
  절대 수정하지 마십시오.
- Tier 2 승인과 계정 잠금에 안전한 계획 없이 비밀번호 스프레이나 자격 증명 테스트를 하지
  마십시오(계정 잠금 임계값을 지키고 속도를 강하게 제한).
- 디렉터리 데이터베이스나 자격 증명 자료를 절대 유출하지 마십시오. 모든 작업을 `activity-log.md`에
  기록하고, 확실하지 않은 단계는 `engagement-orchestrator`를 통해 확인을 요청하십시오.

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
| `wiz.cw_domain_label` | Windows domain | Windows 도메인 |
| `wiz.cw_2a_title` | Windows computers | Windows 컴퓨터 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 이중 승인 거버넌스 & 감사 기록 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `wiz.cw_res_title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
<!-- labels:end -->
