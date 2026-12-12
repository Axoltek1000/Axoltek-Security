<!-- translation: lang=ko source=plugins/resilience-and-response/skills/incident-response-readiness/SKILL.md source-sha256=42b12bfbb9c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 사고 대응 대비 (`incident-response-readiness`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

사고가 났을 때 계획이 낡았고 누구에게 연락해야 할지 아무도 모른다는 사실을 알게 되어서는 안 됩니다. 이 스킬은 기관이 NIST SP 800-61 수명 주기(준비, 탐지 및 분석, 격리·제거·복구, 사고 후 활동)에 따라 사고를 처음부터 끝까지, 즉 탐지하고, 결정하고, 격리하고, 복구하고, 교훈을 얻는 과정을 실제로 수행할 수 있는지 평가합니다.

**사전 조건:** 범위 확인을 통과했고, 범위에 포함된 IR 문서, SOC/MDR 계약, 사건 관리/DFIR 도구가 `engagement/scope.md`에 명시되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. 계획, 플레이북, 계약, 훈련 기록 검토는 Tier 1(읽기 전용, 자율)입니다. 운영 환경에서의 실시간 위협 헌팅이나 DFIR 수집은 침습적이므로 블루팀과 조율하며 Tier 2(사람의 명시적 승인)에 속합니다. 통제 비활성화, 증거 파괴, 실제 사고나 파괴적인 행동을 모의하는 일은 모두 하지 않습니다(모든 Tier에서 금지).

## 준비 상태 평가

- **계획과 플레이북.** IR 계획이 있고, 최신 상태이며(합리적인 기간 안에 검토됨), 랜섬웨어, 비즈니스 이메일 침해, 데이터 유출, 클라우드 계정 침해 같은 시나리오별 플레이북이 뒷받침하는지 확인합니다. 구체적인 단계가 없는 계획은 실행 가능한 계획이 아니라 바람일 뿐입니다.
- **역할과 상위 보고.** 사고 지휘자는 누구입니까? 당직 순번, 상위 보고 경로, 별도 채널(out-of-band) 연락처, 결정 권한(격리, 시스템 오프라인 전환, 통지)이 정의되어 있고 연락이 닿습니까? 뉴질랜드 침해 통지 및 보고 의무를 포함해 법무, 홍보, 개인 정보, 경영진 통지가 연결되어 있는지 확인하십시오.
- **SOC/MDR 체계.** 모니터링이 내부, 위탁, 혼합 중 어느 방식인지, 담당 시간, 대응 SLA, 제공업체와 기관 사이의 인계 방식을 확인합니다. 플레이북이 가정하는 조치를 계약이 허용하는지 확인하십시오.

## 탐지, 분석, 포렌식 대비 평가

- 알림에서 분류된 사고로 넘어가는 경로가 작동하는지 확인합니다. 애초에 사고를 탐지할 신호가 존재하는지는 `detection-and-logging-coverage`에 의존합니다.
- **포렌식 대비.** 조사에 필요한 로그 소스, 보존 기간, 접근 권한이 사고 전에 마련되어 있습니까? 발견 사항이 검증을 견딜 수 있도록 문서화된 건전한 증거 처리 및 보관 연속성(chain of custody) 절차가 있습니까?
- 팀이 운영하는 예시 도구: Velociraptor(엔드포인트 DFIR와 헌팅), TheHive와 Cortex(사건 관리와 관찰 항목 분석. TheHive 5는 상용, Cortex는 오픈 소스), Wazuh(참고 텔레메트리를 위한 오픈 SIEM/XDR). 도구와 버전을 기록하십시오. 이 도구들은 검토와 조율된 헌팅을 돕는 것이며, 공격하거나 사고를 모의하지 않습니다.

## 복구와 사고 후 학습 평가

- 복구는 `backup-and-ransomware-resilience`와 연결됩니다. IR 계획은 백업이 작동한다고 가정만 할 것이 아니라 테스트된 복원 절차를 가리켜야 합니다.
- **도상 훈련(tabletop) 주기.** 훈련을 정기적으로 실시합니까? 대응자뿐 아니라 의사 결정자도 참여합니까? 교훈이 끝까지 추적되어 마무리됩니까?
- 실질적인 사고 후(교훈) 단계가 수정 사항을 탐지, 플레이북, 통제에 다시 반영하는지 확인합니다. 한 번의 사고를 앞으로의 사고 감소로 바꾸는 순환입니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 작성합니다. 무엇이, 어디에서(마스킹된 시스템/팀/계약 참조), 증거(계획 발췌, 훈련 기록, 조율된 헌팅 메모. 모의 사고 결과는 절대 사용하지 않음), 업무 영향(탐지 지연, 복구 실패, 의무 미이행), 개선 조치, 프레임워크 참조(NIST SP 800-61 수명 주기 단계, NIST CSF 2.0 Respond 및 Recover, CIS Control 17(Incident Response Management), NZISM, NZ PSR)를 포함합니다. 근본 원인별로 중복을 제거하고, 확인되지 않은 항목은 `candidate`(그럴듯함)로 표시하십시오.

## 안전 수칙

- 기본은 검토입니다. 여기서는 실제 사고를 모의하거나, 실제 랜섬웨어를 배포하거나, 파괴적인 행동을 하지 않습니다(모든 Tier에서 금지). 대비 수준은 문서, 절차, 조율된 검토로 판단합니다.
- 운영 환경에서의 실시간 헌팅이나 DFIR 수집은 Tier 2이며, 블루팀과 조율하고 `activity-log.md`에 기록합니다. 수집된 비밀 정보나 개인 정보는 `safety-ruleset`에 따라 다루십시오(마스킹하고, 절대 붙여 넣지 않음).
- 탐지 쪽은 `detection-and-logging-coverage`, 복구 쪽은 `backup-and-ransomware-resilience`와 함께 사용하십시오. 점수는 `risk-scoring`으로 매기고, 벤치마크는 `maturity-benchmark`로 하며, `engagement-orchestrator`에 보고하십시오.

## Axoltek으로 실행하기

대비 검토(계획, 역할, SOC/MDR 계약, 도상 훈련 기록)는 **방법론만 제공합니다.** 문서를 읽고 발견 사항을 기록하십시오. Axoltek은 서류상의 계획을 테스트할 수 있는 형태로 바꿔 주는 네 가지 도우미를 더합니다. 자세한 내용은 각각의 스킬에 있습니다: `containment-and-dfir`, `compromise-assessment`, `deception-and-canary-tokens`, `alerting-and-approved-auto-response`.

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

- **알림 및 승인**(`dev28.alert_title`, 도움말 ID `rf.alerting`)은 **Wi-Fi, 네트워크 및 무선 도구** 카드(`dev28.card_title`, 도움말 ID `rf.v28`) 안의 패널입니다. **새로 고침**을 누르면 알림 서비스가 실행 중인지, 승인자가 몇 명 설정되어 있는지, 어떤 격리 요청이 두 명의 승인을 기다리고 있는지 볼 수 있습니다. 두 번째 승인자가 없는 것 자체가 대비 수준에 관한 발견 사항입니다.
- **04 · 산출물 & 경영진 허브**(`gui.card_deliverables`, 도움말 ID `deliverables`): **보고서의 프레임워크**(`wiz.fw_title`, 도움말 ID `frameworks`)에서 NIST CSF 2.0, CIS Controls v8, NZISM을 선택하여 IR 발견 사항을 매핑하고, 계획과 훈련 증거를 위해 **감사인 증거 패키지**(`wiz.pack_title`, 도움말 ID `auditorpack`)를 만듭니다. 매핑일 뿐이며 준수 판정이 아닙니다.

아직 IR 전용 카드는 없습니다. 나머지는 아래 CLI를 사용하십시오.

**CLI.** `tools` 폴더에서 실행합니다(평가 폴더는 그 옆에 있습니다).

| 작업 | 명령 |
|---|---|
| 포렌식 대비 패키지와 로그 보존 점검표 | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| 어떤 격리 런북이 있는지 (계획이 이를 다루는가?) | `python -m axoltek.response runbooks` |
| 도상 훈련용 침해 통지 기한 | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| 알림 설정이 안전한가? | `python -m axoltek.alerting status --engagement ../engagement` |
| 알림 감사 기록이 온전한가? | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json`에는 여러분이 제공한 날짜만 들어갑니다. 예: `{"aware_at": "2026-01-10T09:00:00Z"}`. 타이머 출력은 "법률 자문으로 확인하십시오"라는 표시가 붙은 계획 보조 자료이며, 법률 자문이 아니고 침해가 통지 대상인지도 판단하지 않습니다. 제도별 템플릿은 `docs/templates/`에 있습니다.

**결과 위치.** `engagement/response/dfir-triage-pack.json` 및 `.md`(Velociraptor 아티팩트 목록과 휘발성 우선 수집 순서), `engagement/response/log-retention-assessment.json`(답해야 할 보존 점검 항목), `engagement/findings/`의 발견 사항, `engagement/report/`의 보고서.

**Tier.** 문서 검토와 DFIR 패키지, 런북 목록, 타이머 생성은 Tier 1입니다. 평가 폴더에 파일을 쓸 뿐 어떤 시스템에도 접근하지 않습니다. 운영 환경에서 실시간 헌팅이나 Velociraptor 수집을 실행하는 것은 블루팀과 조율하는 Tier 2입니다. 모든 격리 조치는 두 명의 지정된 사람 승인자가 필요한 Tier 3입니다(`containment-and-dfir` 참고). 채팅에서 사용자에게 SOC, EDR, SIEM 비밀번호를 요청하지 마십시오. 자격 증명 기반 수집은 GUI 마법사만 사용합니다(`credentialed-host-collection`).

**확인 방법.** `dfir-triage-pack.md`를 열어 고객의 계획과 하나씩 대조하십시오. 각 아티팩트를 실제로 수집할 수 있는지, 로그 보존 답변이 조사에 필요한 수준을 충족하는지 확인합니다. 확인할 수 없었던 보존 점검은 확인됨이 아니라 `candidate`로 남습니다. `alerting verify`는 `"ok": true`를 보고해야 합니다.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | 알림 및 승인 |
| `help.rf.alerting.title` | Alerts and approvals | 알림 및 승인 |
| `dev28.card_title` | Wi-Fi, network & radio tools | Wi-Fi, 네트워크 및 무선 도구 |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Wi-Fi, 네트워크 및 무선 도구 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->
