<!-- translation: lang=ko source=plugins/cloud-assessment/skills/email-and-domain-security/SKILL.md source-sha256=37324d2552a8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 이메일 및 도메인 보안

공격자는 정부 기관을 사칭해 시민과 다른 부서를 피싱합니다. 따라서 누구나 위조할 수 있는 도메인은
시민과 협력 기관에 직접적인 위험입니다. 이 스킬은 외부에서 확인할 수 있는 DNS와 레코드 조회를
사용해 기관 자체의 이메일 인증과 도메인 관리 상태를 평가합니다. 메일을 보내지 않으며, 아무것도
위조하지 않습니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 도메인과 메일 발송 서비스가 `engagement/scope.md`에
나열되어 있으며, `safety-ruleset`에 따라 작업합니다. 공개 DNS 레코드를 읽고 게시된 정책(SPF, DKIM,
DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI)을 분석하는 것은 비침투적이며 Tier 1(읽기 전용, 자율)입니다.
테스트 메일 발송, 위조, 제3자나 직원을 대상으로 한 피싱 형태의 테스트는 기껏해야 Tier 2이며 여기서는
범위 밖입니다. 별도로 조율하십시오. 소유하지 않은 도메인을 위조하거나 테스트하는 것은 모든 Tier에서
금지입니다.

## 이메일 인증 평가 (SPF, DKIM, DMARC)

- **SPF.** 존재하고, 문법이 올바르며, hard/soft fail로 끝나야 합니다. `+all`은 절대 안 됩니다.
  레코드가 DNS 조회 10회 제한을 넘지 않는지, 정당한 발신자가 모두 포함되어 있는지 확인하십시오.
- **DKIM.** 각 발송 서비스에 서명이 구성되어 있고, 키 길이가 충분하며(1024보다 2048비트 RSA 권장),
  키가 오래 방치되지 않고 교체되는지 확인합니다.
- **DMARC.** 위조 방지의 핵심입니다. 정책을 솔직하게 평가하고 단계적 강화를 권하십시오. `p=none`은
  모니터링만 하며, 목표는 `p=quarantine`, 그다음 `p=reject`로 강제하는 것입니다. `rua`/`ruf` 집계 및
  포렌식 보고가 구성되어 모니터링되는지, SPF/DKIM 정렬이 유지되는지 확인하십시오.

## 전송과 도메인 관리 상태 평가

- **MTA-STS + TLS-RPT.** 수신 메일에 TLS를 요구하도록 MTA-STS 정책이 있고 강제되며, 전달 실패가
  보고되도록 TLS-RPT가 있는지 확인합니다.
- **DNSSEC.** 이름 확인이 쉽게 변조되지 않도록 영역이 서명되어 있는지, 신뢰 체인이 검증되는지
  확인합니다.
- **BIMI (선택 사항).** 브랜드 표시를 사용하는 경우 DMARC가 강제되는 도메인에서 동작하는지
  확인하십시오. 강제 없는 BIMI는 의미가 없습니다.
- **유사 도메인 / 타이포스쿼팅 인지.** 기관을 사칭할 수 있는 등록된 유사 도메인과 동형 문자 도메인을
  기관이 모니터링하는지 기록합니다. 수동적 인지만 하십시오. 제3자 도메인을 조사하거나 상호 작용하지
  마십시오.

## 도구

팀이 실행하는 비침투적 도구의 예: 레코드 조회에는 `dig` / `nslookup`, 반복 가능한 상태 점검에는
`nuclei` DNS 및 이메일 템플릿, 그리고 공개 DMARC/SPF/MX 분석기. 도구와 버전을 기록하십시오. 이
도구들은 게시된 레코드를 읽을 뿐 메일을 보내거나, 위조하거나, 제3자를 테스트하지 않습니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 도메인), 증거(게시된 DNS 레코드 또는 분석기 출력. 발송한 메일의 출력은 절대 아님),
비즈니스 영향(기관이 사칭되어 시민이나 직원이 피싱당할 수 있음), 조치 방법(예: SPF 강화, DKIM 추가,
DMARC를 reject로 단계적 강화), 프레임워크 참조(NZISM 이메일, NZ PSR, CIS Control 9 (Email and Web
Browser Protections), NIST CSF 2.0 Protect)를 포함합니다. 근본 원인별로 중복을 제거하고, 검증되지
않은 항목은 `candidate`(그럴듯함)로 표시하십시오.

## 안전장치

- 기본적으로 비침투적입니다. 공개 DNS와 레코드만 읽습니다. 이 스킬에서는 테스트 메일 발송, 위조,
  직원이나 제3자를 대상으로 한 피싱 형태의 테스트를 하지 않습니다.
- 유사/제3자 도메인을 절대 조사하거나, 등록하거나, 상호 작용하지 마십시오. 인지한 사실만
  기록하십시오. 발견된 엔드포인트에 데이터를 제출하지 마십시오.
- 수행한 조회를 `activity-log.md`에 기록하고, 민감한 내용은 `safety-ruleset`에 따라 다루십시오
  (마스킹하고, 절대 붙여 넣지 마십시오).
- 이 스킬은 `external-exposure-and-ddos-resilience`(경계에서 이메일 상태도 다룸)를 확장합니다. 점수는
  `risk-scoring`으로, 벤치마크는 `maturity-benchmark`로 하고, `engagement-orchestrator`에
  보고하십시오.

## Axoltek으로 실행하기

Axoltek은 모든 평가 실행에서 이 스킬의 DNS 부분을 **Tier 1**로 자동 실행합니다(읽기 전용 공개 DNS
조회. 메일을 보내지 않고 아무것도 위조하지 않음).

**확인하는 것.** `scope.json` `inScopeDomains`의 각 도메인에 대해: MX, SPF(토큰화, `redirect=` 추적,
`+all`, `?all`, neutral, 여러 레코드 표시), DMARC(정책, 부분 강제로서 100 미만의 `pct`, 하위 도메인
정책 `sp=`), 일반적인 선택자 고정 목록(`selector1`, `selector2`, `s1`, `s2`, `google`, `default`,
`k1`, `mail`, `mandrill`, `smtp`, `dkim`)에 대한 DKIM, MTA-STS TXT 레코드, DNSSEC(영역의 DNSKEY
**그리고** 상위 영역의 DS 레코드).

**자동화되지 않은 것 (위에서 설명한 대로 직접 하십시오).** TLS-RPT, HTTPS로 제공되는 MTA-STS 정책
파일, BIMI, DKIM 키 길이, 사용자 지정 선택자의 DKIM, SMTP STARTTLS와 오픈 릴레이 동작, 유사 도메인
인지. "DKIM이 감지되지 않음"은 도메인이 목록 밖의 선택자를 쓴다는 뜻일 수도 있습니다. 누락으로
보고하기 전에 메일 관리자와 확인하십시오.

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **01 · 범위 & 평가** (`gui.card_scope`, help id `scope`)에서 평가를 선택합니다. 도메인은
   `scope.json`의 `inScopeDomains`에서 가져옵니다(범위 사전 설정으로 설정하거나 파일을 편집).
   실행 요약에는 **공개 도메인 (이메일/DNS)** (`js.kv_domains`)으로 나열됩니다.
2. **보안 평가 실행** (`gui.btn_run`)을 누릅니다. 이메일 점검은 "Expanded Posture Discovery" 단계에서
   실행됩니다.
3. 선택 사항, Tier 2: **02 · 실행 Tier & 거버넌스** (`gui.card_tier`, help id `tier`, 작업 승인
   help id `tier.tasks`)에서 작업 `T2-EMAIL-SPOOFCHECK-01`을 승인합니다. 같은 DNS 증거로 DMARC와 SPF
   강제를 다시 확인하고 검증 결과를 기록합니다. 메일을 **보내지 않으며**, STARTTLS나 오픈 릴레이를
   **테스트하지 않습니다**. 요약에도 그렇게 적혀 있습니다.
4. **04 · 산출물 & 경영진 허브** (`gui.card_deliverables`, help id `deliverables`)에서 결과를
   읽습니다. **보고서의 프레임워크** (`wiz.fw_title`, help id `frameworks`)로 대응시킵니다.

**CLI.** `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| 전체 안내형 실행 (이메일 점검 포함) | `./easy-run.ps1 -Tier 1` |
| 확장 검색만 (이메일과 범위 안의 다른 상태 모듈) | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Tier 2 DMARC/SPF 검증 | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| 보고서 다시 만들기 | `./build-report.ps1 -EngagementDir <engagement>` |

**결과 저장 위치** (평가 폴더 안):

- `assets/email-domain-posture.json`: 평가한 도메인당 기록 하나.
- `assets/email-domain-unassessed.json`: SPF 또는 DMARC 조회가 **실패한** 도메인. 이들은 "평가되지
  않음"이며 절대 통과가 아니고, 보고서는 이를 범위 적용의 빈틈으로 나열합니다.
- `findings/F-NNNN.md`: DMARC 누락 또는 모니터링 전용, 허용적인 SPF 같은 발견 사항.
  `ConvertTo-Findings.ps1`이 작성합니다.
- `assets/tier23-validation-results.json`: 실행한 경우 `T2-EMAIL-SPOOFCHECK-01` 결과.
- `report/posture-report.html`: 렌더링된 보고서.

**확인 방법.** `assets/email-domain-posture.json`을 열어 도메인 하나의 `spfRecord`와 `dmarcRecord`를
수동 `nslookup -type=TXT _dmarc.<domain>` 결과와 비교하십시오. 도메인에 문제가 없다고 말하기 전에
`assets/email-domain-unassessed.json`을 확인하십시오. 조회에는 Windows의 `Resolve-DnsName`을
사용합니다. Linux나 macOS에서는 도메인이 "unassessed" 파일에 들어갈 수 있으니, `dig`로 직접
점검하십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `js.kv_domains` | Public Domains (Email/DNS) | 공개 도메인 (이메일/DNS) |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 작업 승인 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
<!-- labels:end -->
