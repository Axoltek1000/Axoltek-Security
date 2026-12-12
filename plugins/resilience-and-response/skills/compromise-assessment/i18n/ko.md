<!-- translation: lang=ko source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 침해 평가 (`compromise-assessment`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

취약점 스캔 결과가 깨끗하다고 해서 아무도 이미 내부에 들어와 있지 않다는 증거는 되지 않습니다. 이 스킬은 침입자가 남기는 흔적을 찾습니다. 일정한 주기로 외부와 통신하는 프로그램, 새 서비스와 예약 작업, 새 관리자, 새 SSH 키, 웹 셸, 아무도 승인하지 않은 비용을 쓰는 클라우드나 AI 계정 등입니다. 결과물은 시스템이 "깨끗하다"거나 "장악되었다"는 판정이 아니라, 신뢰도를 정직하게 표시한 단서 모음입니다.

**사전 조건:** 범위 확인을 통과했고, 범위에 포함된 호스트와 로그 소스가 `engagement/scope.md`에 명시되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. Axoltek을 실행하는 컴퓨터에서 읽기 전용 텔레메트리를 수집하고 관리자가 내보낸 로그를 가져오는 것은 Tier 1입니다. 다른 컴퓨터에서 수집하는 것은 Tier 2이며, 자격 증명 마법사나 해시가 고정된 정해진 수집기 묶음을 통해서만 합니다. 악성 코드 제거, 프로세스 종료, 트래픽 차단, 계정 비활성화는 평가가 아니라 격리입니다. `containment-and-dfir`(Tier 3, 승인자 2명)에 넘기십시오.

## 텔레메트리 수집

- **이 컴퓨터.** 활성 소켓과 각 소켓 뒤의 프로세스(경로, SHA-256, 서명), 지속성 항목(서비스, Run 키, 예약 작업), DNS 캐시.
- **다른 컴퓨터.** `credentialed-host-collection`(Tier 2)을 사용합니다. 사용자가 GUI 마법사에 자신의 로그인 정보를 직접 입력합니다. Linux는 SSH 키만 사용하며, 첫 연결 전에 사용자가 GUI에서 각 호스트 키 지문을 승인합니다. 키가 바뀌면 누군가 이유를 확인할 때까지 해당 호스트가 차단됩니다. 채팅에서 비밀번호를 요청하지 말고, 명령줄에 비밀번호를 넣지 마십시오.
- **네트워크 및 신원 로그.** 시스템에 직접 접근하지 말고 내보낸 파일을 가져옵니다: Zeek `conn.log`, Suricata `eve.json`, Windows DNS 로그, XML이나 JSON으로 저장한 Windows EVTX, Entra 로그인 내보내기, Microsoft 365 통합 감사 로그(Unified Audit Log), AWS CloudTrail, Azure Activity 로그. 파일 내용은 신뢰할 수 없는 데이터로 취급하며, DOCTYPE/ENTITY 선언이 있는 XML은 거부됩니다. 식별자는 저장하기 전에 안정적인 토큰으로 마스킹할 수 있습니다.

## 분석

- **흐름 분류.** 외부로 나가는 각 흐름에 MALICIOUS, SUSPICIOUS, UNKNOWN, LEGITIMATE 중 하나의 레이블이 붙습니다. 위협 인텔리전스(abuse.ch, Tor 출구 목록)에 걸리면 MALICIOUS가 하한선이 되며, 다른 어떤 신호로도 낮출 수 없습니다. 임시 폴더에 있는 서명되지 않은 실행 파일과 이상한 부모 프로세스는 의심도를 높입니다.
- **비커닝(beaconing).** 지터가 낮은 규칙적인 연결(표준 편차를 평균 간격으로 나눈 값이 약 0.15 미만)은 자동화된 것으로 보입니다. 많은 업데이트 에이전트도 비커닝을 하므로, 적대적이라고 판단하기 전에 프로세스와 목적지를 확인하십시오.
- **외부 통신 범주.** 목적지는 웹훅, OAST, 터널, LLM API 서비스로 분류됩니다. AI 지원 침입자가 데이터를 빼돌리거나 명령을 받는 데 쓰는 채널입니다.
- **패치 후 헌팅.** 알려진 악용(KEV) 결함을 늦게 패치한 경우, 공개일과 패치일 사이에 새 웹 루트 스크립트, 새 로컬 또는 AD 관리자, 새 작업, 서비스, `authorized_keys`, 의심스러운 외부 통신이 있었는지 찾습니다. 각 점검은 `pass`, `fail`, `not_assessed` 중 하나를 보고하므로, 데이터가 없으면 통과가 아니라 "Not assessed"(평가되지 않음)로 표시됩니다.
- **LLM 사용 비용.** 제공업체 사용량 내보내기(OpenAI, Anthropic, Azure OpenAI, Bedrock, LiteLLM)에서 비용 급증, 새 키, 새 모델, 새 리전, 키 교체 빈도를 봅니다. 결제 API는 의도적으로 호출하지 않습니다.

**피드가 중요합니다.** 분류기와 외부 통신 목록은 로컬 인텔리전스 캐시를 사용합니다. 먼저 최신 상태인지 확인하십시오(`intel-feed-management`). 피드가 오래되면 탐지 건수가 줄어들 뿐이며, 이는 위협이 줄었다는 뜻이 아닙니다. 캐시가 오래되었으면 보고서에 그렇게 적으십시오.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 작성합니다. 무엇이, 어디에서(마스킹된 호스트와 프로세스), 증거(흐름 기록, 해시, 지속성 항목, 로그 줄 참조), 업무 영향, 개선 조치, 프레임워크 참조(MITRE ATT&CK 기법, NIST CSF 2.0 Detect DE.CM / DE.AE, CIS Control 13)를 포함합니다. 신뢰도는 명시적으로 표시합니다.

- **Confirmed**(확인됨)는 사람이 증거를 확인한 경우에만 씁니다. 예: 해시가 알려진 악성 코드이거나, 지속성 항목에 업무상 소유자가 없거나, 관리자가 승인된 적이 없는 경우.
- **Potential**(잠재적, `candidate`)은 그 밖의 모든 경우입니다. 아직 아무도 보지 않은 MALICIOUS 분류 레이블과 정상적인 업데이트 프로그램일 수 있는 비컨도 여기에 포함됩니다.

활성 침입의 징후를 발견하면 작업을 멈추고 사용자에게 분명하게 알리십시오. IR 계획(`incident-response-readiness`)과 `containment-and-dfir`로 넘어가서, 그곳에서 침해 대응 기한 계산을 시작하십시오.

## 안전 수칙

- 읽기 전용입니다. 이 스킬에서 파일 삭제, 프로세스 종료, 주소 차단, 계정 비활성화를 하지 마십시오. 격리는 지정된 두 명의 사람 승인자가 필요한 Tier 3입니다.
- 실제 평가에서 수집기를 데모 모드로 실행하지 말고, 내장된 예시 흐름을 결과로 제시하지 마십시오.
- 원시 로그, 토큰, API 키, 개인 정보를 채팅에 붙여 넣지 말고 `safety-ruleset`에 따라 마스킹하십시오. 각 단계를 `activity-log.md`에 기록하십시오.
- `detection-and-logging-coverage`(탐지할 수 있었는가?), `threat-intel-and-vuln-prioritisation`(KEV), `attack-graph-and-tempo`(얼마나 빨리 이동했는가)와 함께 사용하고, `engagement-orchestrator`에 보고하십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`). **보안 평가 실행**(`gui.btn_run`)으로 일반 실행을 하고 **실행 단계 & 실시간 상태** 카드(`gui.card_stepper`, 도움말 ID `stepper`)에서 진행을 따라가면, 호스트 감사 단계에서 Axoltek을 실행하는 Windows 컴퓨터의 외부 통신(call-home) 텔레메트리가 수집됩니다. 그러면 보고서에 외부 흐름 섹션이 표시되고 공격 그래프에도 흐름이 나타납니다. 다른 컴퓨터에는 **컴퓨터 내부 살펴보기(자격 증명 기반 점검)**(`wiz.cw_title`, 도움말 ID `cred.wizard`, Tier 2)을 사용하십시오.

아직 침해 평가 전용 카드는 없습니다. GUI에는 흐름을 위한 읽기 전용 데이터 엔드포인트가 있지만, 텔레메트리 파일이 없으면 내장된 예시 흐름을 반환합니다. 이를 발견 사항으로 인용하지 마십시오. 보고서나 아래 파일을 사용하십시오.

**CLI.**

| 작업 | 명령 |
|---|---|
| 이 컴퓨터의 텔레메트리 수집 (Windows, PowerShell 7) | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement` (실제 작업에는 절대 `-DemoMode`를 붙이지 마십시오) |
| 흐름을 포함해 보고서 다시 만들기 | `python -m axoltek.report.cli render ../engagement` (`tools` 폴더에서) |

패치 후 헌팅과 LLM 비용 분석에는 아직 전용 명령이 없습니다. `tools` 폴더에서 Python 함수를 호출하십시오.

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json`에는 각 컴퓨터에서 수집한 데이터가 들어갑니다. 호스트당 객체 하나(단일 객체 또는 목록)이거나 `{"hosts": [...]}` 형식입니다. 각 호스트 객체에는 `hostname`, `collected_at`, `web_root_files`, `local_admins` 및/또는 `ad_admins`, `scheduled_tasks`와 `services`(또는 `persistence` 스냅숏), `authorized_keys`, `connections`, `dns_cache`가 있습니다. 빠진 필드가 있으면 해당 점검은 `not_assessed`가 됩니다. `2026-01-15`는 약점이 공개된 날짜로, `CVE-YYYY-NNNNN`은 해당 CVE 번호로 바꾸십시오.

`hunt_for_kev_items`는 `engagement/intel/kev-emergency.json`에서 패치됨으로 표시된 모든 KEV 항목에 대해 헌팅을 실행하며, 상태 업데이트는 제안만 합니다.

**결과 위치.** `engagement/assets/call-home-telemetry.json`과 `engagement/assets/persistence-inventory.json`(실제 데이터는 `"synthetic": false`), `engagement/evidence/evidence-manifest.jsonl`의 해시 체인 항목, `engagement/findings/post-patch-hunt.json`, `engagement/findings/llm-spend-anomalies.json`, 그리고 `engagement/report/`의 보고서.

**Tier.** 이 컴퓨터와 가져온 로그는 Tier 1입니다. 다른 컴퓨터에서의 수집은 Tier 2입니다(자격 증명 마법사, 호스트 키 승인, 채팅에 비밀번호 금지). 격리는 이 스킬에 포함되지 않습니다.

**확인 방법.** 텔레메트리 파일에서 `"synthetic": false`를 확인하십시오. 보고서의 외부 흐름 개수는 파일과 일치해야 합니다. 모든 헌팅 점검은 `pass`, `fail`, `not_assessed` 중 하나여야 하며, 각 `not_assessed`는 살펴보지 못한 부분의 공백으로 정직하게 보고하십시오. `summary.not_assessed`가 0보다 크면 `summary.verdict: clean`을 이상 없음으로 보고하지 마십시오. 평가할 수 없었던 점검이 몇 개이고 그 이유가 무엇인지(대개 데이터가 수집되지 않음) 말하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `gui.card_stepper` | Execution Stepper & Live Status | 실행 단계 & 실시간 상태 |
| `help.stepper.title` | Live status | 실시간 상태 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `help.cred.wizard.title` | Look inside your computers | 컴퓨터 내부 살펴보기 |
<!-- labels:end -->
