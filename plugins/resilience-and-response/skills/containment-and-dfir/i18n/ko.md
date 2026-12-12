<!-- translation: lang=ko source=plugins/resilience-and-response/skills/containment-and-dfir/SKILL.md source-sha256=5a39401bfd43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 격리와 DFIR (`containment-and-dfir`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

문제가 생기면 사람들은 서두르다가 일을 그르칩니다. 도메인 컨트롤러를 격리하거나, 증거를 지우거나, 법적 기한을 놓칩니다. 이 스킬은 대응자에게 검토를 거친 매개변수화된 단계, 포렌식 수집 계획, 통지 기한 시계를 제공하고, 누가 무엇을 결정했는지 기록을 남깁니다. 이 스킬은 준비하고 문서화할 뿐이며, 단계는 사람이 수행합니다.

**사전 조건:** 범위 확인을 통과했고, 사고 또는 훈련이 `engagement/scope.md`에 명시되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. 계획, 분류(triage) 패키지, 보관 연속성(chain of custody) 기록, 타이머를 만드는 것은 Tier 1입니다(평가 폴더 안의 파일만). 운영 환경에서 Velociraptor 수집을 실행하는 것은 블루팀과 조율하는 Tier 2입니다. 격리 단계를 실제로 수행하는 것은 모두 Tier 3입니다.

## 격리 런북과 관문

런북은 다음을 다룹니다: AD 계정 비활성화, Entra 계정 비활성화, Entra 세션 취소, AWS 액세스 키 비활성화, Defender, CrowdStrike, SentinelOne에서 장치 격리, 외부 통신 범주 차단. 격리 요청은 **사람이 작성한** 작은 JSON 파일입니다. 코드에서 다음 관문(gate)으로 검사합니다.

1. **AI 출력으로는 절대 시작되지 않습니다.** 요청 출처는 `human` 또는 `operator`여야 합니다. 어시스턴트인 여러분은 AI입니다. 형식을 설명하거나 예시를 보여 줄 수는 있지만, 대상, 신호, 티켓, 승인은 사람이 채우고 파일을 저장합니다. 사람을 대신해 `"origin": "human"`을 쓰지 말고, 승인자 이름을 지어내지 마십시오.
2. **절대 건드리면 안 되는 자산은 거부됩니다.** 승인 내용과 관계없이 도메인 컨트롤러, 백업 서버, 하이퍼바이저, OT, `scope.neverTouchAssets`에 있는 모든 것이 해당합니다. 이들을 격리하면 공격자보다 더 큰 피해를 줄 수 있습니다.
3. **증거:** 서로 다른 탐지기에서 나온 독립적인 신호가 최소 두 개 있거나, 지정된 사람의 판단으로 시작되어야 합니다.
4. **Tier 3 거버넌스:** `scope.tier3Governance`가 활성화되어 있고, SOC에 통보했으며, 실제 변경 티켓이 있어야 합니다.
5. **2인 규칙:** 서로 다른 두 명의 지정된 승인자가 필요하며, 각 승인은 4시간 이내여야 합니다.
6. **명시적 요청:** `--execute`가 없으면 결과는 항상 시험 실행(dry run)입니다.

모든 관문을 통과해도 Axoltek은 SHA-256에 묶인 실행 패키지를 작성할 뿐입니다. 명령을 실행하거나 API를 호출하지 않으며, 사람이 패키지를 실행합니다.

## DFIR 분류와 보관 연속성

- 분류 패키지는 운영 체제별 Velociraptor 아티팩트를 RFC 3227의 휘발성 우선 순서(디스크보다 메모리와 네트워크 상태를 먼저)로 나열합니다. 운영자가 자신의 Velociraptor 서버에서 실행하며, Axoltek은 아무것도 수집하지 않습니다. 아티팩트 이름은 Velociraptor 참조를 따르므로, 사용하는 서버 버전과 대조하십시오.
- 로그 보존 점검표는 조사에 필요한 로그가 있는지, 충분히 오래 보관되는지, 변경할 수 없는지를 묻습니다.
- 증거를 넘겨줄 때마다 보관 이벤트(보낸 사람, 받는 사람, 목적, UTC 시각, 보관 장소, 선택 사항으로 SHA-256)가 해시 체인으로 연결된 증거 목록에 추가됩니다.

## 침해 통지 기한

사용자가 제공한 날짜(`aware_at`, `suspected_at`, `believed_at`, 이미 통지한 내용)를 바탕으로, Axoltek은 뉴질랜드 Privacy Act 2020(s 114, 실행 가능한 한 빨리. 내부 목표 72시간은 참고용으로 표시), 호주 NDB 제도(30일 평가 후 실행 가능한 한 빨리), GDPR(감독 기관에 72시간)의 계획용 기한을 계산합니다. 모든 결과에는 "법률 자문으로 확인하십시오"라는 표시가 붙습니다. 침해가 통지 대상인지는 판단하지 않습니다. 템플릿은 `docs/templates/`에 있습니다.

## 발견 사항 기록

준비 중에 찾은 공백(런북 소유자 없음, 두 번째 승인자 없음, 로그 미보존, 보관 연속성 절차 없음)은 NIST SP 800-61 단계, NIST CSF 2.0 Respond/Recover, CIS Control 17, NZISM 참조와 함께 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 절차를 직접 시도해서 확인한 공백은 확인된 것이고, 인터뷰만으로 얻은 공백은 `candidate`입니다.

## 안전 수칙

- 이 스킬에서 격리 단계를 수행하지 마십시오. 사용자가 실행 패키지를 요청하고 승인이 그들 자신의 것이 아니라면 `--execute`를 넘기지 마십시오.
- 절대 건드리면 안 되는 자산 범주에는 손대지 마십시오. 증거를 파괴하거나 변경하지 마십시오.
- 채팅에서 EDR, SIEM, 클라우드, 디렉터리 비밀번호를 요청하지 마십시오. 승인자 이름과 티켓 번호는 사용자가 입력합니다.
- 침해 통지 기한은 계획 보조 도구로 취급하고, 사용자에게 법률 자문으로 확인하라고 안내하십시오.
- `incident-response-readiness`, `compromise-assessment`, `alerting-and-approved-auto-response`(같은 패키지의 승인 링크)와 함께 사용하십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`). **Wi-Fi, 네트워크 및 무선 도구** 카드(`dev28.card_title`, 도움말 ID `rf.v28`)의 **알림 및 승인** 패널(`dev28.alert_title`, 도움말 ID `rf.alerting`)에 두 명의 승인을 기다리는 격리 요청이 나열됩니다. 승인 링크는 각 승인자 본인의 휴대폰으로만 전송되며 GUI에는 절대 표시되지 않습니다. 격리를 시작하는 GUI 버튼은 의도적으로 없습니다. 런북, DFIR 패키지, 보관 연속성, 타이머는 CLI를 사용합니다.

**CLI.** `tools` 폴더에서 실행합니다(평가 폴더는 그 옆에 있습니다).

| 작업 | 명령 |
|---|---|
| 런북과 매개변수 목록 보기 | `python -m axoltek.response runbooks` |
| 사람이 작성한 요청 검사 (시험 실행) | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| 실행 패키지 요청 (모든 관문 통과 필요) | `--execute`를 추가합니다 |
| DFIR 분류 패키지 만들기 | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| 이미 알고 있는 보존 정보 추가 | `--retention retention-facts.json`을 추가합니다 |
| 보관 인계 기록 | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| 침해 통지 기한 | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

가상의 값으로 만든 예시 요청은 `tools/axoltek/tests/fixtures/respond/containment-request.sample.json`에 있습니다. 보관 연속성 기록에는 실제 이름이 있는 사람이 필요합니다(자리 표시자는 거부됩니다). `--path`는 항상 평가 폴더 안에 있는, 그 폴더 기준 상대 경로입니다(다른 곳에 보관된 증거는 `evidence/offsite/disk-01.e01`처럼 그것을 가리키는 자리 표시 경로를 사용합니다). 파일이 폴더에 없으면 `--sha256`을 64자리 소문자 16진수로 지정하십시오. 종료 코드 3은 요청이나 보관 기록이 거부되었다는 뜻이며, JSON 출력에 이유가 나옵니다.

**결과 위치.** `engagement/response/runbooks/<runbook>-<time>.md`(작성된 단계), `engagement/response/decisions/decision-<time>.json`(거부 여부와 관계없이 모든 결정), `engagement/response/approved/<runbook>-<time>.json`(모든 관문을 통과한 경우에만), `engagement/response/dfir-triage-pack.json` 및 `.md`, `engagement/response/log-retention-assessment.json`, `engagement/response/custody-log.jsonl`, 그리고 `engagement/evidence/evidence-manifest.jsonl`의 보관 항목. 타이머는 화면에만 출력됩니다.

**Tier.** 생성과 기록은 Tier 1입니다. Velociraptor 수집 실행은 Tier 2입니다. 격리 단계 수행은 두 명의 지정된 승인자가 필요한 Tier 3입니다.

**확인 방법.** `decision` 필드를 읽으십시오: `DRY_RUN`, `REFUSED`, `EXECUTION_PACKAGE_APPROVED` 중 하나이며, `gate_failures`와 `hard_refusals`에 모든 이유가 나열됩니다. 절대 건드리면 안 되는 자산에 대한 요청은 반드시 `REFUSED`로 돌아와야 합니다. 누군가 사용하기 전에 작성된 런북을 열어 사전 점검, 롤백, 사후 점검 단계를 확인하십시오.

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
<!-- labels:end -->
