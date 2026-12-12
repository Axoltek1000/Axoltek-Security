<!-- translation: lang=ko source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 공격자 에뮬레이션과 공격 매핑 (`adversary-emulation-and-attack-mapping`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

통제 항목은 실제 공격 기법 앞에서 어떻게 작동하는지만큼만 가치가 있습니다. 이 퍼플팀 스킬은 알려진 공격자 행동을 합의된 비파괴 방식으로 에뮬레이션하여, 블루팀이 기법 하나하나에 대해 텔레메트리가 수집되고 탐지가 작동한다는 것을 증명할 수 있게 합니다. 또한 발견 사항을 MITRE ATT&CK에 매핑하여 전체 평가 작업에 공통 언어를 제공합니다.

**사전 조건:** 범위 확인을 통과했고, 합의된 기법 목록, 범위 내 호스트/세그먼트, 블루팀 담당자가 `engagement/scope.md`에 기록되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. 책상에서 발견 사항을 ATT&CK에 매핑하는 일은 Tier 1입니다. **모든 에뮬레이션 실행은 Tier 2입니다.** 실행마다 사람의 명시적 승인, 합의된 기법 목록, 블루팀 통보가 필요하며, 실습 환경이나 범위를 신중히 정한 대상에서 비파괴 아토믹만 실행하고 이후 정리해야 합니다. 랜섬웨어, 와이퍼, 실제 데이터 피해, 자격 증명 유출, 남겨 둔 지속성(persistence)은 모든 Tier에서 금지됩니다. 이것은 탐지와 대응의 검증이지, 결코 실제 공격이 아닙니다.

## 에뮬레이션 계획

- 매트릭스 전체가 아니라 위협 정보 기반 프로필(실제로 NZ 정부를 노리는 것)에서 기법을 고릅니다. 각 ATT&CK 기법은 먼저 서면으로 합의합니다.
- 영향 범위를 확인합니다. 실습 환경이나 명시적으로 범위를 정한 비운영 대상을 우선하고, 무엇이든 실행하기 전에 모든 단계의 롤백과 정리 방법을 정해 둡니다.
- 블루팀의 범위를 알립니다. 개별 알림은 미리 알리지 않는 "대응 테스트" 연습이라 하더라도, 승인된 연습이 진행 중이라는 사실은 알고 있어야 합니다.

## 통제된 비파괴 에뮬레이션 실행

- 팀이 실행하는 예시 도구: MITRE CALDERA(조율되고 기록되는 에뮬레이션)와 Invoke-Atomic을 통한 Atomic Red Team(작고 검토 가능한 기법별 아토믹). 도구와 버전, 실행한 정확한 기법 ID를 기록합니다.
- 비파괴 아토믹만 실행합니다. 실행 전에 하나하나 읽고, 데이터를 손상시키거나 서비스를 저하시키거나 지속성을 남기는 것은 건너뜁니다.
- 참고: PowerSploit 같은 오래된 공격 도구 모음은 보관(archive) 상태이며 유지 관리되지 않습니다. 정리 루틴이 있는, 유지 관리되는 통제된 에뮬레이션 프레임워크를 우선하십시오.
- 실행할 때마다 흔적을 정리하고 대상이 기준선 상태로 복원되었는지 확인합니다.

## 탐지 검증과 결과 매핑

- 각 기법에 대해 `detection-and-logging-coverage`와 함께 로그 소스가 이를 수집했는지, 탐지가 작동하고 분류(triage)되었는지 확인합니다. 이것이 실제 목표입니다.
- 에뮬레이션 결과와 평가의 다른 모든 발견 사항을 ATT&CK 전술과 기법에 매핑하여, 공백을 글이 아닌 커버리지 히트맵으로 표현합니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 어떤 기법인지, 어디인지(마스킹된 호스트/세그먼트, ATT&CK ID), 증거(기록되었는지, 알림이 발생했는지, 탐지까지 걸린 시간), 비즈니스 영향, 개선 방안(텔레메트리 추가, 탐지 조정, 통제 항목 강화), 프레임워크 참조(MITRE ATT&CK, NIST CSF 2.0 Detect 및 Respond, PTES / OSSTMM 방법론)를 포함합니다. 수집된 비밀 정보는 `safety-ruleset`에 따라 처리합니다.

## Axoltek으로 실행하기

Axoltek은 CALDERA나 Atomic Red Team을 대신 실행하지 않습니다. 대신 작은 내장 Tier 3 탐지 점검 두 가지, 무해하다고 분명히 표시된 동작으로 이루어진 재생(replay) 계획, 그리고 보고서 안의 ATT&CK 매핑 공격 그래프를 제공합니다. Axoltek은 이 내장 점검을 **Tier 3**(서로 다른 두 명의 승인자, 변경 티켓, 롤백 계획)으로 취급하며, 이는 이 스킬이 팀 실행 에뮬레이션에 요구하는 Tier 2보다 더 엄격합니다.

**GUI 경로 (`tools/easy-run.ps1 -Gui`로 대시보드를 시작합니다):**

1. 카드 **"02 · 실행 Tier & 거버넌스"**(레이블 `gui.card_tier`, 도움말 `tier`): Tier 3을 선택합니다.
2. **"승인하는 Tier-3 작업 (기본적으로 승인된 항목 없음)"**(레이블 `gui.legend_t3`, 두 작업 목록의 도움말은 `tier.tasks`): 합의된 항목만 체크합니다.
   - `T3-PURPLE-TELEMETRY-01`: Axoltek을 실행하는 컴퓨터에서 무해한 탐색 명령(`whoami /groups`)을 실행하고, 로컬 로깅과 Defender/Sysmon이 동작 중인지 확인합니다. SOC를 위한 상관 ID를 출력합니다.
   - `T3-TELEMETRY-REPLAY-01`: 재생 **계획**만 작성합니다. 대신 실행되는 것은 없습니다.
3. **"Tier-3 이중 승인 거버넌스 & 감사 기록"**(레이블 `gui.tier3_heading`, 도움말 `tier.tier3`): 서로 다른 두 명의 승인자, 변경 티켓, 롤백 계획. 먼저 `scope.json`의 `tier3Governance`도 직접 편집해야 합니다.
4. 카드 **"보안 도구"**(레이블 `gui.card_tools`, 도움말 `tools`)에서 MITRE CALDERA와 Atomic Red Team을 설치할 수 있습니다. 승인된 용도로만 사용하라는 경고와 함께 제공되며, 실행은 이 스킬의 Tier 2 규칙에 따라 팀이 직접 수행하는 단계로 남습니다.
5. 카드 **"04 · 산출물 & 경영진 허브"**(레이블 `gui.card_deliverables`, 도움말 `deliverables`): HTML 대시보드에 공격 그래프와 각 발견 사항의 ATT&CK ID가 표시됩니다.

**CLI:**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

재생 동작은 `test_account`(최대 4시간의 엄격한 만료 시간이 있는 표시된 계정이며, 어떤 그룹에도 추가되지 않음), `dns_canary`와 `owned_endpoint`(`scope.inScopeDomains`에 있는 조직 소유 이름만), `caller_identity`(최대 20회 호출, 호출 간격 최소 3초)입니다. `verify-cleanup`에서 `--output`은 계획의 사후 점검이 출력한 정확한 텍스트이며, 그 텍스트가 `NOT FOUND`일 때만 받아들여집니다.

**출력 위치 (평가 폴더):**

- `replay/replay-plan-<run>.md`와 `.json`: 작업 시간대에 직접 실행할 계획.
- `replay/replay-results.json`: 동작별 알림 ID와 정리 점검 결과.
- `assets/tier23-validation-results.json`: Tier 3 작업 기록과 증명.
- `assets/attack-graph.json`: 보고서와 함께 만들어지는 공격 그래프.
- `report/`: 생성된 보고서.

**결과 확인 방법 (무엇이 증명되었는지 정직하게 말하십시오):**

- 카나리아 기록은 SOC 결과가 기록될 때까지 `CANARY_EXECUTED_AWAITING_CONFIRMATION`으로 남습니다. 증명이 기록되어야만 `TELEMETRY_VERIFIED`(알림 발생) 또는 `GAP_CONFIRMED`(`-SiemNoAlert`)로 바뀝니다. 로컬 센서가 동작한다고 해서 SIEM이 알림을 냈다는 증거는 **아닙니다**.
- 재생 작업은 운영자가 직접 실행하므로 항상 `NOT_EXECUTED`로 기록됩니다.
- 재생할 때마다 `overdue`를 실행하십시오. 거기에 나열된 실행에는 삭제가 확인되지 않은 채 만료 시간이 지난 테스트 계정이 있습니다. 작업 시간대를 닫기 전에 정리하십시오.

## 안전 수칙

- 실행별 Tier 2 승인, 합의된 기법 목록, 테스트된 정리 계획 없이는 에뮬레이션하지 않습니다. 실행이 승인된 목록에서 벗어나면 멈추고 다시 확인하십시오.
- 파괴적 기법, 실제 랜섬웨어/와이퍼, 데이터 유출, 연습 이후까지 남는 지속성은 절대 실행하지 않습니다. 공백을 증명하는 데 실제 피해는 필요하지 않습니다.
- 범위 내 대상에만 머무르고, 도달 범위를 보여 주려고 다른 시스템으로 이동(pivot)하지 마십시오. 모든 실행을 `activity-log.md`에 기록하고, 확실하지 않은 단계는 `engagement-orchestrator`를 통해 상위에 보고하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | 승인하는 Tier-3 작업 (기본적으로 승인된 항목 없음) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 이중 승인 거버넌스 & 감사 기록 |
| `gui.card_tools` | Security Tools | 보안 도구 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
<!-- labels:end -->
