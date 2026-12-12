<!-- translation: lang=ko source=plugins/resilience-and-response/skills/deception-and-canary-tokens/SKILL.md source-sha256=ab34fa08c965 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 기만 기법과 카나리아 토큰 (`deception-and-canary-tokens`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

정당한 사용자가 절대 쓰지 않는 미끼는 가장 저렴하고 믿을 만한 경보 가운데 하나입니다. 누군가 건드렸다면 무언가 잘못된 것입니다. 하지만 미끼는 잊히기도 쉽고, 잊힌 가짜 관리자 계정은 실제 위험이 됩니다. 이 스킬은 각 미끼를 엄격하게 관리합니다. 소유자를 정해 계획하고, 승인받고, 알림이 오는지 검증하고, 제때 증거와 함께 제거합니다.

**사전 조건:** 범위 확인을 통과했고, 미끼 위치가 `engagement/scope.md`에 명시되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. 계획, 등록부 읽기, 만료 점검(sweep)은 Tier 1입니다(파일만 다룸). 실제 디렉터리, 클라우드 계정, 데이터베이스, 파일 공유에 미끼를 배포하면 환경이 바뀌므로 Tier 3입니다. `scope.tier3Governance`가 활성화되어 있고, 해당 작업에 대해 이중 서명된 승인(서로 다른 두 명의 지정된 사람)이 있어야 합니다.

## 토큰 유형

| 유형 | 내용 | 보여야 하는 알림 |
|---|---|---|
| `canary_cloud_key` | 모든 것을 거부하는 경계가 설정된 액세스 키 (AWS 또는 Azure) | CloudTrail / 로그인 로그에 나타나는 키 사용 |
| `honey_spn` | 아무도 사용하지 않는 SPN이 있는 서비스 계정 | 그 계정에 대한 Kerberos 티켓 요청 (이벤트 4769) |
| `decoy_tier0_account` | 모든 종류의 로그온이 거부되는, 특권 계정처럼 보이는 가짜 계정 | 조회나 로그온 시도 |
| `canary_file` | 안에 표식만 들어 있는 눈길을 끄는 파일 | 읽기 감사 이벤트 (Windows에서는 4663) |
| `canary_db_row` | 실제 테이블에 있는 가짜 레코드 | 그 레코드를 반환하는 모든 쿼리 |
| `decoy_url` | 아무도 링크하지 않는 경로 | 그 경로에 대한 모든 요청 |

매개변수는 계획에 들어가기 전에 엄격한 패턴으로 검사되므로, 악의적인 값이 추가 명령을 몰래 넣을 수 없습니다. 공개 호스팅 위치(공개 저장소, 붙여넣기 사이트, 패키지 색인)는 거부됩니다.

## 수명 주기

1. **계획:** 유형, 매개변수, 소유자, 승인자, 알림 경로, 유효 기간(기본 90일, 최대 180일). Axoltek은 사람이 검토할 수 있도록 배포, 모니터링, 검증, 폐기, 폐기 확인 단계가 담긴 계획을 작성합니다.
2. **배포 (Tier 3):** 사람이 배포 단계를 수행한 다음 기록합니다. Tier 3 거버넌스와 유효한 이중 서명 승인이 없으면 기록이 거부됩니다.
3. **검증:** 계획에 설명된 대로 미끼를 안전하게 작동시키고 알림을 증거로 기록합니다. 알림이 오지 않은 미끼는 성공이 아니라 탐지에 관한 발견 사항입니다.
4. **만료 점검:** 만료일이 지난 항목은 강한 경고와 함께 `expired`로 표시됩니다. 만료일은 그 자리에서 연장할 수 없으며, 만료된 미끼는 다시 배포하거나 검증할 수 없습니다.
5. **폐기:** 사람이 폐기 단계를 수행한 다음, 객체가 더 이상 존재하지 않는다는 증거로 확인합니다.

비밀 정보(카나리아 키 자료, honey SPN 비밀번호)는 운영자가 계획을 실행할 때 운영자 자신의 컴퓨터에서 만들어지며, 계획이나 등록부에 절대 기록되지 않습니다. 사용자에게 이를 채팅에 붙여 넣으라고 요청하지 마십시오.

## 발견 사항 기록

`engagement/findings/`(`risk-scoring` 스키마)에 기록합니다: 알림이 오지 않은 미끼(탐지 공백), 만료되었는데 아직 남아 있는 미끼, 소유자가 없는 미끼. 프레임워크 참조: MITRE D3FEND 미끼 기법, NIST CSF 2.0 DE.CM, CIS Control 13. 알림이 발생하는 것을 직접 봤다면 확인된 것이고, "SIEM이 잡을 것이다"는 `candidate`입니다.

## 안전 수칙

- Tier 3 승인 없이 미끼를 배포하지 말고, 범위에 포함되지 않은 위치에는 절대 배포하지 마십시오. 실제 사람의 계정을 미끼로 쓰지 마십시오.
- 모든 미끼에는 만료일, 소유자, 폐기 단계가 있습니다. 점검할 때마다 만료 점검을 실행하십시오.
- 미끼는 실제 접근 권한을 주어서는 안 됩니다. 카나리아 키에는 모든 것을 거부하는 경계를 두고, 미끼 계정은 Tier 0 그룹 정책으로 모든 종류의 로그온을 거부합니다.
- 미끼를 건드렸을 때의 자동 대응은 지정된 사람이 켜지 않는 한 꺼져 있습니다(`alerting-and-approved-auto-response` 참고).
- `detection-and-logging-coverage`(알림이 사람에게 도달하는가?), `incident-response-readiness`와 함께 사용하십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

- Tier 3 카나리아 작업(예: 신원, 클라우드, 데이터베이스, 웹 카나리아)은 **02 · 실행 Tier & 거버넌스**(`gui.card_tier`, 도움말 ID `tier.tier3`)에서 선택하며, 여기서 2인 승인을 요구합니다. 이런 작업이 실행되면 Axoltek은 해당 허니토큰을 계획만 할 뿐, 절대 배포하지 않습니다.
- **Wi-Fi, 네트워크 및 무선 도구** 카드(`dev28.card_title`, 도움말 ID `rf.v28`)의 **LAN 트립와이어 (네트워크 카나리아)** 패널(`dev28.trip_title`, 도움말 ID `rf.tripwire`)은 페어링된 Axoltek 휴대 장치에서 미끼 포트를 활성화합니다. 수신 대기하면서 누가 연결하는지 기록만 합니다.
- **미끼를 건드렸을 때의 자동 대응**은 **알림 및 승인** 패널(`dev28.alert_title`, 도움말 ID `rf.alerting`)에 읽기 전용으로 표시됩니다.

아직 등록부 카드는 없습니다. CLI를 사용하십시오.

**CLI.** `tools` 폴더에서 실행합니다. `--engagement`가 명령 **앞에** 온다는 점에 유의하십시오.

| 작업 | 명령 |
|---|---|
| 토큰 계획 | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| 사람이 배포했음을 기록 (Tier 3) | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| 알림이 발생했음을 기록 | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| 만료된 토큰 찾기 | `python -m axoltek.deception --engagement ../engagement sweep` |
| 폐기를 시작한 뒤 없어졌음을 확인 | `... retire --id DC-XXXXXXXX --by "<name>"`, 그다음 `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| 등록부 보기 | `python -m axoltek.deception --engagement ../engagement status` |
| Tier 3 작업에 연결된 토큰 요약 | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

유형: `canary_cloud_key`, `honey_spn`, `decoy_tier0_account`, `canary_file`, `canary_db_row`, `decoy_url`. `--params`에서 Windows 경로는 JSON 안이므로 백슬래시를 두 번 써야 합니다. 증거 파일은 직접 작성하는 작은 JSON 객체입니다(무엇을, 언제 했고, 무엇을 보았는지). 종료 코드 3은 수명 주기 단계가 거부되었다는 뜻이며, 이유는 출력에 나옵니다.

**결과 위치.** `engagement/deception/deception-register.json`(모든 토큰과 이력), `engagement/deception/plans/<id>.md` 및 `.json`(검토된 단계), `engagement/deception/engagement-canary.json`(평가 자체의 카나리아 값).

**Tier.** 계획, 만료 점검, 읽기는 Tier 1입니다. 배포는 이중 서명 승인이 있는 Tier 3입니다.

**확인 방법.** `status`는 각 토큰을 `planned`, `deployed`, `verified`, `verification_failed`, `expired`, `retire_pending`, `retired` 중 하나로 보여 줍니다. 평가가 끝날 때 모든 토큰은 `retired`여야 하고, `sweep`은 경고를 하나도 보고하지 않아야 합니다.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.tier3.title` | Tier 3 dual approval | Tier 3 이중 승인 |
| `dev28.trip_title` | LAN Tripwire (network canary) | LAN 트립와이어 (네트워크 카나리아) |
| `help.rf.tripwire.title` | Network tripwire | 네트워크 트립와이어 |
| `dev28.card_title` | Wi-Fi, network & radio tools | Wi-Fi, 네트워크 및 무선 도구 |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Wi-Fi, 네트워크 및 무선 도구 |
| `dev28.alert_title` | Alerts and approvals | 알림 및 승인 |
| `help.rf.alerting.title` | Alerts and approvals | 알림 및 승인 |
<!-- labels:end -->
