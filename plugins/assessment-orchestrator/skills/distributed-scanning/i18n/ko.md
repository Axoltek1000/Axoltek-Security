<!-- translation: lang=ko source=plugins/assessment-orchestrator/skills/distributed-scanning/SKILL.md source-sha256=a98bcdb3ebbb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 분산 스캔 (여러 사이트, 하나의 보고서)

한곳에서는 전체를 볼 수 없는 네트워크가 있습니다. 예를 들어 본사, 데이터 센터 VLAN, 지사가
각각 자체 방화벽 뒤에 있는 경우입니다. 분산 스캔은 각 세그먼트 안에 작은 **수집기(collector)**
컴퓨터를 두고, 중앙에 **집계기(aggregator)** 하나를 둡니다. 각 수집기는 범위 중 자신이 맡은
부분에 대해 평소와 같은 가드가 적용된 평가를 실행합니다. 집계기는 수집기가 보내온 결과를 읽기만
하고, 전송 중에 아무것도 바뀌지 않았는지 확인한 뒤 하나의 보고서를 만듭니다.

**전제 조건:** **전체** 환경에 대해 `scope-and-authorization`을 통과했고, 마스터 범위에 사람이
서명했습니다. 모든 수집기는 로컬 실행과 똑같이 `safety-ruleset`을 따릅니다.

## 안전 원칙 한 줄 요약

분산은 승인된 범위를 **나눌** 뿐, 절대 **넓히지** 않습니다. 마스터 범위 밖의 주소를 하나라도
포함한 조각이 있으면 분할 전체가 거부되며, 부분 출력도 만들어지지 않습니다. 이후 각 수집기의
가드는 로컬 범위와 마찬가지로 자신의 조각을 강제합니다.

모든 수집기에 그대로 적용되는 것: 범위 제외 목록, 속도 상한, 테스트 기간과 금지 시간대,
보존 기간, Tier-3 거버넌스, `STOP` 플래그(수집기별), 자격 증명 기반 수집 관문(`credentialedScope`,
`authorization` 기록, 프레임워크 선택), 추가만 가능한 해시 체인 증거 기록.

조각이나 번들에 절대 포함되지 않는 것: 비밀번호, 키, 암호 문구. 각 수집기의 운영자는 자신의
실행에 필요한 로그인 정보를 GUI나 자신의 터미널에 입력합니다. 채팅에서 이를 요청하지 마십시오.

## 작동 방식

1. **분할을 계획합니다.** `scope.master.json`(스키마 `axoltek.distributed-scope/1`)을
   작성합니다. 승인된 전체 환경과 함께, 각 수집기에 `id`, `site` 레이블, `inScopeCidrs` /
   `inScopeHosts`를 지정하는 `collectors` 목록을 적습니다. 사람이 내용을 검토합니다.
2. **서버 신원은 중앙에서 한 번만 승인합니다(Linux 자격 증명 기반 점검에만 해당).** SSH 호스트
   키는 마스터 평가에서 승인합니다. 분할 시 각 수집기에는 자기 호스트의 승인된 키만 전달되고,
   그 파일은 서명된 조각에 묶입니다. 따라서 전송 중에 키 파일이 바뀌면 SSH 수집기가 멈춥니다.
   키와 함께 조각을 받은 수집기는 로컬에서 새 키를 승인할 수 없습니다. 마스터에서 승인한 뒤
   다시 분할하십시오.
3. **분할하고 서명합니다.** `New-CollectorScope.ps1`은 수집기마다 `<id>/scope.json`을 하나씩
   만들고, `-SignWith`를 쓰면 각각을 운영자 키로 서명합니다. 수집기의 가드는 실행 전에 서명을
   확인합니다. 항상 서명하십시오. 서명되지 않은 조각 폴더는 전송 중에 변조될 수 있습니다.
4. **각 수집기에서 실행합니다.** 조각을 수집기로 복사하고 그곳에서 평소와 같이 평가를
   실행합니다(GUI 또는 `run-engagement.ps1`). Tier 규칙은 수집기별로 적용됩니다. Tier-2
   작업에는 해당 수집기에서의 사람 승인이 따로 필요합니다.
5. **서명된 번들을 내보냅니다.** `Export-CollectorBundle.ps1`은 완료된 평가(범위 조각, 증거
   체인과 파일, 자산, 발견 사항, 활동 로그)를 `.tgz` 하나로 묶고, 그 매니페스트를 수집기 키로
   서명합니다. 클라우드 동기화 폴더에는 쓰기를 거부합니다.
6. **번들을 오프라인으로 옮깁니다.** `.tgz` 파일을 이동식 매체나 승인된 다른 파일 전송
   방법으로 집계기에 복사합니다. 수집기와 집계기 사이의 네트워크 전송은 아직 구현되지 않았습니다.
7. **집계합니다.** `Invoke-Aggregator.ps1`은 각 번들의 서명을 해당 수집기용으로 고정된 공개
   키로 확인하고, 콘텐츠 해시를 다시 확인하며, 증거 해시 체인을 따라가고, 모든 파일의 해시를 다시
   계산합니다. 확인에 하나라도 실패한 번들은 **격리**되어 보고서에서 제외되고, 종료 코드는 0이
   아닙니다. 정상 번들은 수집기별로 병합되며(`evidence/collectors/<id>/`, `assets/<id>/`,
   `findings/<id>__<name>` 파일), 각 수집기의 체인은 바이트 단위로 그대로 보존되고 집계기는 그
   위에 자체 포인터 체인을 기록합니다. 그런 다음 병합된 데이터에 대해 오프라인 취약점 매칭을
   실행하고(대상 접촉 없음), 수집기별 커버리지 섹션이 포함된 보고서 하나를 만듭니다.

## 정직한 보고

- 어떤 수집기가 수락되고 어떤 수집기가 격리되었는지, 그 이유와 함께 알리십시오. 격리된
  사이트는 이 보고서에서 "문제 없음"이 아니라 **평가되지 않음**입니다.
- 병합된 "평가된 범위"는 수집기들이 실제로 실행한 범위의 합집합이며, 기본적으로 마스터 범위
  전체가 되지 않습니다.
- 수집기가 자기 조각 밖에서 찾은 호스트는 그 수집기에서 **제안** 상태로 남습니다. 이를
  다루려면 사람이 마스터를 넓히고 다시 분할합니다.
- 서명은 번들이 그 수집기 키의 보유자에게서 왔고 이후 변경되지 않았음을 보여 줍니다. 수집기
  컴퓨터 자체가 신뢰할 수 있었다는 것까지 증명하지는 않습니다.

## Axoltek으로 실행하기

**GUI 경로.** GUI에는 아직 분산 스캔 카드가 없습니다. 각 수집기는 자신의 실행에 일반 GUI를
사용합니다(**01 · 범위 & 평가**, `gui.card_scope`, help id `scope`. **보안 평가 실행**,
`gui.btn_run`, help id `run.controls`). 이때 조각을 평가의 `scope.json`으로 복사해 둡니다.
분할, 내보내기, 집계는 현재 명령줄 단계입니다.

**CLI.** 저장소 루트에서 실행합니다(`python -m` 명령은 `tools/`에서 실행).

| 단계 | 명령 |
|---|---|
| 마스터 범위를 분할하고(실패 시 차단) 각 조각에 서명 | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| 서명 없이 같은 분할 (실습 환경 전용) | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| 각 수집기에서 실행: 계획한 뒤 실행 | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`, 그다음 `-Execute` 추가 |
| 각 수집기에서 서명된 번들 내보내기 | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| 보내기 전에 번들 하나 확인 | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| 집계하여 보고서 하나 만들기 | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| 증거 체인 검증 | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| 가상 데이터로 연습 (스캔 없음, 산출물 아님) | `python -m axoltek.distributed.demo <empty practice folder>` |

신뢰 파일에는 각 수집기의 공개 키를 적습니다:
`{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`.
아직 키 생성 명령은 없습니다. 수집기와 운영자의 Ed25519 키는 조직에서 평소 쓰는 키 관리 도구로
만들고, 개인 키는 공유 폴더나 동기화 폴더에 두지 마십시오. 실제 평가에서는 `-AllowUnsigned`나
`-DemoMode`를 절대 사용하지 마십시오.

**결과 저장 위치.** 조각: `<slices folder>/<id>/scope.json`(그리고 `scope.json.sig`, 마스터에서
키를 승인했다면 필터링된 `credentialed/ssh-host-keys.json`). 번들:
`<bundle folder>/collector-<id>-<engagement>-<time>.tgz`. 병합된 평가:
`<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl`(각 원본 체인),
`<merged folder>/evidence/evidence-manifest.jsonl`(집계기의 포인터 체인), 보고서는
`<merged folder>/report/`에 있습니다.

**Tier.** 분할, 내보내기, 검증, 집계는 대상에 접촉하지 않으므로 Tier가 필요 없습니다. 각
수집기 실행은 자체 조각과 승인에 따라 Tier 1, 2 또는 3입니다.

**확인 방법.** 조각이 마스터를 벗어나면 `New-CollectorScope.ps1`은 아무것도 출력하지 않고
거부합니다. 격리된 번들이 있으면 `Invoke-Aggregator.ps1`은 0이 아닌 코드로 종료합니다. 그 JSON
출력(`accepted`와 `quarantined`. 격리된 각 항목에는 `errors`가 나열됨)을 읽으십시오. 보고서의
증거 무결성 섹션에는 수락된 각 수집기의 체인이 손상되지 않았다고 표시됩니다. `chain_verify`와
`bundle verify`는 모든 확인을 통과했을 때만 `0`으로 종료합니다.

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
<!-- labels:end -->
