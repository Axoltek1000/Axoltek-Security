<!-- translation: lang=ko source=plugins/resilience-and-response/skills/alerting-and-approved-auto-response/SKILL.md source-sha256=1cf5dd0ef97b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 알림과 승인된 자동 대응 (`alerting-and-approved-auto-response`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

아무도 보지 않는 알림은 쓸모가 없고, 사무실 게이트웨이를 멈춰 버리는 자동 차단은 공격보다 더 나쁩니다. 이 스킬은 작은 알림 서비스를 설정합니다. 이 서비스는 적절한 사람에게 빠르게 알리고, 그중 두 사람이 휴대폰에서 대응을 승인할 수 있게 하며, 이름이 기록된 사람이 직접 켠 하나의 좁고 되돌릴 수 있는 경우에만 스스로 조치합니다.

**사전 조건:** 범위 확인을 통과했고, 평가 폴더가 있으며, `safety-ruleset` 아래에서 작업해야 합니다. 상태 읽기, 감사 로그 검증, 테스트 알림 보내기는 Tier 1입니다. 알림을 받도록 서비스를 실행하는 것은 Tier 2입니다(네트워크에서 수신 대기하고 메시지를 보냅니다). 실제 자산을 격리하는 모든 작업은 Tier 3이며 `containment-and-dfir`를 거칩니다.

## 작동 방식

- **수신.** SIEM과 카나리아 소스는 각 요청에 서명합니다(타임스탬프와 논스를 포함한 HMAC). 휴대 장치는 자체 장치 키로 서명합니다. 서명이 없거나, 재전송되었거나, 너무 크거나, 형식이 잘못된 요청은 거부됩니다. 속도 제한이 적용됩니다.
- **알림**에는 정확히 다섯 개의 필드만 담깁니다: 평가 짧은 ID, 심각도, 이벤트 유형, 패키지 ID, 링크. 호스트 이름, 사용자 이름, IP 주소, 미끼 값은 절대 제3자 채널로 나가지 않습니다. SMTP는 항상 STARTTLS를 사용합니다.
- **승인.** 격리 제안은 SHA-256 값이 있는 패키지가 됩니다. 승인자마다 일회용 링크를 따로 받습니다(기본 2시간, 4시간인 패키지 유효 기간보다 길어지지 않음). 링크를 열면 확인 페이지만 표시됩니다. 승인하려면 승인자가 이름과 사유를 직접 입력해야 하며, 세 번 틀리면 링크가 폐기됩니다. 서로 다른 두 명의 지정된 사람이 승인하면 패키지가 APPROVED가 됩니다. 그다음 격리 관문(gate)이 판단하며, 최대로 해도 사람이 직접 실행할 실행 패키지가 작성될 뿐입니다.
- **시작 시 2인 규칙.** 승인자가 서로 다른 실제 두 사람이 아니거나 같은 채널을 공유하면 서비스가 시작을 거부합니다.
- **미끼 자동 대응(기본값 꺼짐).** 지정된 사람이 자신의 이름과 날짜를 `scope.json` 또는 `alerting.json`에 기록하여 켰을 때만 작동합니다. 할 수 있는 일은 두 가지뿐입니다. 기만 등록부(deception register)에 이름이 있는 미끼 객체를 비활성화하는 것(알림에 나온 계정이나 호스트는 절대 아님)과, 외부 출발지 주소를 1시간 동안 차단하는 것(한 번만 연장 가능, 2시간을 넘지 않음)입니다. 게이트웨이, DNS 서버, 도메인 컨트롤러, 절대 건드리면 안 되는 호스트, 승인자 네트워크, 사설 주소와 루프백 주소는 절대 차단하지 않습니다. 만료된 차단은 제거되고 제거 여부가 확인됩니다. 제거가 확인되지 않으면 사람이 확인할 때까지 긴급 알림이 계속 발생합니다.
- **감사.** 모든 이벤트는 해시 체인으로 연결된 로그에 기록되며, 그 마지막 해시는 증거 목록(evidence manifest)에 고정되므로 수정이나 삭제가 탐지됩니다.

## 발견 사항 기록

대비 공백을 `engagement/findings/`(`risk-scoring` 스키마)에 기록합니다. 예: 사람에게 전달되는 경로가 없는 알림, 승인자가 한 명뿐인 경우, 같은 휴대폰이나 채널을 쓰는 승인자, 최근 훈련에서 테스트 알림을 보내지 않은 경우. 프레임워크 참조: NIST CSF 2.0 DE.AE / RS.CO, CIS Control 17. 도착하는 것을 직접 본 알림은 확인된 것이며, 작동한다고 가정한 알림은 `candidate`입니다.

## 안전 수칙

- 실제 실행(`execution.live`)이나 미끼 자동 대응을 직접 켜지 마십시오. 둘 다 지정된 사람의 결정이 필요하며, 그 사람의 이름과 날짜를 함께 기록해야 합니다.
- 승인자 이름을 지어내지 말고, 한 사람이 두 승인자 자리를 모두 차지하게 두지 마십시오.
- 비밀 정보(SIEM HMAC 비밀, ntfy 토큰, 웹훅 URL, 장치 키)는 `*Env` 키가 가리키는 환경 변수나 gitignore 처리된 평가 폴더에만 둡니다. 사용자에게 이를 채팅에 붙여 넣으라고 요청하지 말고, 도구가 출력한 장치 키를 다시 보여 주지 마십시오.
- 사용자가 LAN 바인딩을 명시적으로 필요로 하고 `service.allowNonLoopbackBind`를 true로 설정하지 않았다면 루프백에만 바인딩하십시오.
- `deception-and-canary-tokens`(미끼가 무엇인지), `containment-and-dfir`(승인된 패키지가 무엇을 하는지)와 함께 사용하십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 열고(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`) **Wi-Fi, 네트워크 및 무선 도구** 카드(`dev28.card_title`, 도움말 ID `rf.v28`)에서 **알림 및 승인** 패널(`dev28.alert_title`, 도움말 ID `rf.alerting`)을 엽니다.

1. **새로 고침**(`dev28.refresh`)을 누릅니다. 패널에 서비스 실행 여부, 주소, 연결된 장치, 승인자, 시험 실행(dry run)인지 실제 실행인지가 표시됩니다.
2. 플랫폼은 서비스를 대신 시작하지 않습니다. 패널에 표시된 시작 명령을 복사하여(**복사**, `dev28.copy`) 터미널에서 실행하십시오.
3. 휴대 장치가 USB로 페어링되어 있으면 **장치를 알림 서비스에 연결**(`dev28.alert_link`)이 장치 키를 만들어 케이블을 통해 장치에 전달합니다. **테스트 이벤트 보내기**(`dev28.alert_test`)로 처음부터 끝까지 경로를 확인합니다.
4. **두 명의 승인을 기다리는 격리 요청**(`dev28.alert_pending`)에 열린 패키지가 나열됩니다. 승인 링크는 여기에 절대 표시되지 않으며, 각 승인자의 휴대폰으로만 전송됩니다.
5. **미끼를 건드렸을 때의 자동 대응**(`dev28.alert_decoy`)은 읽기 전용입니다.

**CLI.** 먼저 `data/alerting/alerting.template.json`을 `engagement/alerting.json`으로 복사하고 모든 `REPLACE` 값을 실제 이름과 길고 무작위적인 토픽으로 바꿉니다. 그다음 `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| 구성, 동의 설정, 차단, 패키지 확인 | `python -m axoltek.alerting status --engagement ../engagement` |
| 모든(또는 하나의) 채널에 테스트 알림 보내기 | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| 서비스 시작 (기본값은 루프백) | `python -m axoltek.alerting serve --engagement ../engagement` |
| LAN 바인딩 (구성의 동의 설정도 필요) | `--bind <address> --port 8711`을 추가합니다 |
| 만료된 차단을 지금 제거 | `python -m axoltek.alerting sweep --engagement ../engagement` |
| 감사 로그 검증 | `python -m axoltek.alerting verify --engagement ../engagement` |
| 확인되지 않은 차단 제거를 사람이 확인 | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| GUI 없이 장치 키 만들기 | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device`는 키를 한 번만 출력합니다. 키를 장치에 직접 전달하는 GUI 버튼을 우선 사용하십시오. 명령을 사용하는 경우 사용자가 페어링된 시리얼 연결로 키를 장치에 전달합니다. 키를 채팅에 붙여 넣거나 다른 곳에 저장해서는 안 됩니다.

**결과 위치.** `engagement/alerting.json`(구성과 장치 키, gitignore 처리됨), `engagement/alerts/packages/<PKG-ID>.json`, `engagement/alerts/approvals/tokens.json`(링크의 해시만 저장), `engagement/alerts/state/blocks.json`, `engagement/alerts/audit.jsonl`, 그리고 `engagement/evidence/evidence-manifest.jsonl`의 감사 고정값.

**Tier.** `status`, `verify`, `test-notify`는 Tier 1입니다. 서비스 실행은 Tier 2입니다. 실제 자산을 격리하는 모든 작업은 두 명의 지정된 승인자가 필요한 Tier 3입니다. 미끼 자동 대응이 유일한 자동 조치이며, 지정된 사람이 동의한 뒤에만 작동합니다.

**확인 방법.** 누군가 일부러 바꾸지 않았다면 `status`는 `execution_live: false`와 `decoy_auto_response: false`를 이유와 함께 보여 줍니다. 2인 규칙이 지켜지지 않으면 `serve`는 이유를 설명하고 종료 코드 2로 끝납니다. `verify`는 `"ok": true`를 반환합니다. `test-notify`는 채널마다 `ok`를 반환하며, 승인자들은 메시지가 도착했음을 확인합니다.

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
| `dev28.refresh` | Refresh | 새로 고침 |
| `dev28.copy` | Copy | 복사 |
| `dev28.alert_link` | Link device to alert service | 장치를 알림 서비스에 연결 |
| `dev28.alert_test` | Send test event | 테스트 이벤트 보내기 |
| `dev28.alert_pending` | Containment requests waiting for two approvers | 두 명의 승인을 기다리는 격리 요청 |
| `dev28.alert_decoy` | Automatic response when a decoy is touched | 미끼를 건드렸을 때의 자동 대응 |
<!-- labels:end -->
