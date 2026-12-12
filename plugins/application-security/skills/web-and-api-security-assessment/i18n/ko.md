<!-- translation: lang=ko source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 웹 및 API 보안 평가

웹 앱과 API는 기관에서 가장 많이 노출된 공격 표면이며, 데이터와 공간 정보를 다루는 조직에서는 API가
곧 *제품*입니다. 대량 데이터 엔드포인트, 지도/타일 서비스, 통합 피드는 어떤 단일 UI보다 더 큰 위험을
안고 있습니다. 이 스킬은 기관이 소유한 애플리케이션과 서비스를 공격자가 실제로 사용하는 공격 유형에
대해 테스트하고, 각 빈틈을 조치 단계로 넘깁니다. 이것은 기회주의적 해킹이 아니라 권한을 받은 내부
테스트입니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 앱/API와 그 환경(운영 환경을 반영한 테스트/스테이징
권장)이 `engagement/scope.md`에 나열되어 있으며, `safety-ruleset`에 따라 작업합니다. 수동 검토,
스파이더링, TLS 검사, 안전 모드 DAST는 Tier 1입니다. 운영 중인 앱에 대한 능동 퍼징/주입은 Tier 2(사람의
승인)입니다. 비파괴적인 읽기 전용 증명을 우선하고, 파괴적인 페이로드를 절대 보내지 말고, 데이터를 절대
유출하지 마십시오. DoS와 파괴적인 작업은 모든 Tier에서 금지입니다.

## 평가 설계

1. **먼저 지도를 그리십시오.** OWASP WSTG를 따라 엔드포인트, 메서드, 매개변수, 인증 흐름, 역할을
   열거합니다. API의 경우 OpenAPI/Swagger 명세와 GraphQL 스키마를 가져오십시오. 테스트되지 않은
   엔드포인트가 침해되는 엔드포인트입니다.
2. **인증된 상태와 인증되지 않은 상태 모두 테스트하십시오.** 먼저 인증 없이 실행해 익명 공격자가
   무엇에 도달하는지 보고, 그다음 역할별 최소 권한 테스트 계정으로 인증해 접근 제어 결함(낮은 권한
   사용자가 높은 권한 데이터에 도달)을 드러냅니다.
3. **Top 10을 다루십시오.** OWASP Top 10: 주입, 손상된 접근 제어, 보안 구성 오류, SSRF, 암호화 실패.
   OWASP API Security Top 10: 특히 BOLA/손상된 개체 수준 권한 부여(개체 ID를 바꿔 다른 테넌트의
   기록이 반환되는지 확인), 손상된 인증, 손상된 개체 속성 수준 권한 부여.
4. **TLS와 비즈니스 로직을 확인하십시오.** TLS 버전, 암호 스위트, 인증서 체인, HSTS를 검증합니다.
   그다음 도구가 놓치는 로직 결함을 테스트합니다: 워크플로 우회, 대량 할당, 데이터 내보내기
   엔드포인트의 속도 제한 및 할당량 악용.

## 도구 (팀이 실행, 예시)

OWASP ZAP(스파이더 + 안전 모드 능동 스캔), Nikto(서버 구성 오류), nuclei(템플릿 기반 점검),
testssl.sh(TLS 상태). Burp Suite는 상용이므로 의존하기 전에 라이선스를 확인하십시오. 보고서를 위해
도구, 버전, 규칙 세트/템플릿 날짜를 기록하십시오. 잡음은 걸러 내십시오. 스캐너 출력은 발견 사항이
아니라 단서 목록입니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 엔드포인트/호스트), 증거(민감한 데이터를 마스킹한 요청/응답 발췌와 당신의 검증
메모), 비즈니스 영향, 조치 방법(구체적인 통제 항목: 매개변수화된 쿼리, 개체 수준 권한 점검,
헤더/구성 변경), 프레임워크 참조(OWASP Top 10과 API Security Top 10 ID, OWASP WSTG 테스트 ID, CIS
Controls v8 (16 Application Software Security), NZISM, NIST CSF 2.0)를 포함합니다. 근본 원인별로
중복을 제거하고, 검증되지 않은 결과는 확인될 때까지 `candidate`(그럴듯함)로 표시하십시오.

## 안전장치

- 능동 주입/퍼징은 Tier 2입니다. 승인을 위해 멈추고, 테스트/스테이징을 우선하고, 읽기 전용으로
  증명하십시오(기록 하나를 가져오되, 테이블을 바꾸거나 덤프하지 마십시오).
- 파괴적인 페이로드(DROP, 대량 DELETE, 실제 사용자에게 가는 저장형 XSS)를 절대 보내지 말고, 발견
  사항을 보여 주려고 데이터를 절대 유출하지 마십시오(금지).
- 성능 저하를 지켜보고, 앱이 힘들어하면 속도를 줄이십시오. 모든 테스트 세션을 `activity-log.md`에
  기록하십시오.
- 범위는 `asset-discovery`에서 가져오고, 인프라 문제는 `vulnerability-scanning`과 조율하고, 점수는
  `risk-scoring`으로 매기고, `engagement-orchestrator`에 보고하고, 도구는 `tool-installer`로
  설치하십시오.

## Axoltek으로 실행하기

**Tier:** 기본 제공 웹 점검은 웹 또는 TLS 포트에 응답하는 범위 안의 모든 호스트에 대한 nuclei 노출
스캔입니다. 기본적으로 Tier 1이며 자동으로 실행되고, 가드는 항상 `dos`, `intrusive`, `fuzz`, `brute`
템플릿 태그를 제거하며 익스플로잇 페이로드를 보내는 템플릿을 거부합니다. 대신 러너가 이를 Tier 2로
대기시킬 수도 있습니다(`tools/runner/run-engagement.ps1`에 `-NucleiTier 2`). 이 경우 호스트마다
`T2-NUCLEI-<host>` 작업이 하나씩 생기며, 사람이 승인한 뒤에만 실행됩니다. `T2-APPSEC-SCAN-01`은 Tier 2
요약 작업으로, nuclei가 찾은 것을 셉니다. ZAP, Nikto, 로그인 상태의 테스트는 실행하지 않습니다. 로그인 상태의 DAST,
비즈니스 로직 테스트, BOLA/IDOR 점검은 **방법론만 제공하며**, Axoltek에는 이를 위한 기본 제공 자동화가
없습니다.

**GUI 경로:** "01 · 범위 & 평가" 카드(`gui.card_scope`, help id `scope`)를 채운 다음 "보안 평가
실행"(`gui.btn_run`, help id `run.controls`)을 누릅니다. Tier 1 웹 스캔은 일반 평가의 일부로
실행됩니다. Tier 2 요약 작업의 경우: "02 · 실행 Tier & 거버넌스" 카드(레이블 키 `gui.card_tier`, help
id `tier`)에서 "통제된 능동 검증"(`gui.tier2_desc`)을 선택한 다음, "승인하는 Tier-2 작업 (기본적으로
승인된 항목 없음)"(`gui.legend_t2`, help id `tier.tasks`) 아래에서 `T2-APPSEC-SCAN-01`에 체크합니다.
"보안 평가 실행"(`gui.btn_run`, help id `run.controls`)을 누릅니다.

**CLI:** `tools/easy-run.ps1`이 같은 평가를 실행합니다. Tier 2에는
`-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`을 추가합니다. TLS
상태는 가드를 통해 확인할 수 있습니다(Tier 1):
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`.
`--phone-out`을 추가하면 Tier 2가 됩니다(제3자 CRL/OCSP 서버에 접속하기 때문). `-ToolArgs --phone-out`에는
`-Tier 2 -TaskId <task id>`와 `<engagement>/approvals.json`에 그 작업에 대한 승인이 필요합니다. 없으면
가드가 실행을 거부합니다. 공개(인터넷 노출) 대상은 먼저 소유권 기록이 필요합니다
(`tools/Test-Ownership.ps1`).

**결과 저장 위치:** nuclei 출력은 `evidence/nuclei_<host>.jsonl`, testssl.sh JSON은
`evidence/defensive/testssl.sh/`, Tier 2 결과는 `assets/tier23-validation-results.json`, 발견 사항은
`findings/`, 보고서는 `report/posture-report.html`. 증거를 추가한 뒤에는 발견 사항과 보고서를 다시
만드십시오: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` 다음에
`tools/build-report.ps1 -EngagementDir <engagement>`.

**가드로 실행한 도구 결과에 대해 (알려진 빈틈).** 가드는 각 도구의 JSON을
`evidence/defensive/<tool>/` 아래에 저장하지만, 현재 `tools/ConvertTo-Findings.ps1`은 `evidence/`
최상위에서만, 그리고 파일 이름에 도구 이름이 들어 있을 때만 도구 JSON을 읽습니다(예:
`evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`,
`evidence/testssl-host.json`). 이 문제가 고쳐질 때까지는 파일을 한 단계 위로 복사하되 이름에 도구
이름을 유지하고, 그다음 발견 사항과 보고서를 다시 만드십시오. 이렇게 했다는 사실을 사용자에게
알리고 숨기지 마십시오. 이동하지 말고 복사하십시오. `evidence/defensive/<tool>/` 아래의 원본이
매니페스트에 기록된 증거로 남습니다. 복사본과 그 SHA-256(`Get-FileHash`)을 `activity-log.md`에
기록하십시오.

**확인 방법:** 보고서의 각 웹 발견 사항에는 nuclei 템플릿이나 testssl 점검 이름이 있습니다. 스캐너
결과는 `candidate`로 시작합니다. 확인됨으로 부르기 전에 각각을 직접(읽기 전용 요청 하나로)
확인하십시오. 웹 포트를 노출한 호스트가 없으면 보고서에 웹 스캔이 실행되지 않았다고 적힙니다. 이는
"안전함"이 아니라 "평가되지 않음"을 뜻합니다. 사용자에게 그렇게 말하십시오. `T2-APPSEC-SCAN-01`의
`CONTROL_VERIFIED` 결과는 어떤 `evidence/nuclei_*.jsonl`에서도 nuclei 줄이 발견되지 않았다는 뜻일
뿐입니다. nuclei가 한 번도 실행되지 않았을 때도 같은 결과가 나오며, 대상만이 아니라 모든 호스트의
파일을 셉니다. 호스트를 확인됨이라고 부르기 전에 그 호스트의 `evidence/nuclei_<host>.jsonl`이
있는지 확인하십시오. 없으면 그 호스트는 평가되지 않은 것으로 보고하십시오.

발견 사항을 ISO 27001, SOC 2, PCI DSS, 개인정보 보호법에 대응시키려면 "04 · 산출물 & 경영진 허브"
카드(`gui.card_deliverables`, help id `deliverables`)의 "보고서의 프레임워크"(`wiz.fw_title`, help id
`frameworks`)를 사용하십시오. 감사인을 위해서는 "감사인 증거 패키지"(`wiz.pack_title`, help id
`auditorpack`)를 만들거나, `tools` 폴더에서
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`을
실행합니다. 이 대응은 안내일 뿐이며, 절대 인증이나 준수라고 설명하지 마십시오.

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
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `gui.tier2_desc` | Controlled Active Validation | 통제된 능동 검증 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 작업 승인 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->
