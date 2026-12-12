<!-- translation: lang=ko source=plugins/security-architecture/skills/zero-trust-architecture-review/SKILL.md source-sha256=60d6c23a98e3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 제로 트러스트 아키텍처 검토 (`zero-trust-architecture-review`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

제로 트러스트는 암묵적인 네트워크 신뢰를 요청마다 이루어지는 지속적인 검증으로 바꿉니다. 이 검토는 기관의 실제 아키텍처를 제로 트러스트의 각 기둥(pillar)에 비추어 정리하고, 기둥마다 성숙도 수준을 매기며, 넓거나 암묵적인 신뢰 때문에 공격자가 내부에 들어온 뒤 자유롭게 움직일 수 있는 곳을 드러냅니다. 이것은 통제 목록이 아니라 아키텍처 평가입니다. 중요한 것은 적용 범위입니다.

**사전 조건:** 범위 확인을 통과했고, 범위에 포함된 아키텍처와 문서가 `engagement/scope.md`에 있으며, `safety-ruleset` 아래에서 작업해야 합니다(설계와 구성 검토는 Tier 1이며, 실제 테스트는 해당 스킬에서 따로 실행합니다).

## 통제를 기둥에 대응시키기

CISA ZTMM v2의 각 기둥(신원, 장치, 네트워크, 애플리케이션 및 워크로드, 데이터)과 공통 역량(가시성 및 분석, 자동화 및 오케스트레이션, 거버넌스)을 평가합니다. 근거가 되는 증거는 다시 만들지 말고 `active-directory-review`, `entra-m365-review`, `internal-network-pentest`, `cloud-posture-review`에서 가져오십시오.

- **보완 통제는 정직하게 인정하십시오.** 기관은 이미 방화벽과 Zscaler 제로 트러스트 접근 브로커를 운영하고 있습니다. 이들이 실제로 요청별 접근을 강제하는 곳에서는 인정하되, 도구가 있다고 해서 완전한 제로 트러스트라고 가정하지 말고 실제 적용 범위(어떤 사용자, 앱, 위치가 그 뒤에 있는지)를 평가하십시오.

## 암묵적 신뢰의 공백 찾기

- 어떤 구간에 도달하기만 하면 그 구간을 신뢰하게 되는 평평한 내부 네트워크.
- 장치에 애플리케이션이 아니라 네트워크 전체를 열어 주는 VPN 방식의 넓은 접근.
- 관리되지 않거나 상태가 증명되지 않은 장치가 민감한 자원에 접근하는 경우.
- 경계를 넘은 뒤에는 자체 권한 확인이 없는 애플리케이션과 데이터.

## 기둥별 성숙도 평가

각 기둥에 ZTMM v2 척도(Traditional, Initial, Advanced, Optimal)의 수준을 매기고, 한 줄 근거와 가장 효과가 큰 다음 단계 하나를 적습니다. 목표 상태 모델은 NIST SP 800-207을 참고하십시오.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 작성합니다. 무엇이, 어디에서(기둥과 영향 범위, 마스킹 처리), 증거(구성/설계 관찰 내용과 그 출처 스킬), 업무 영향, 개선 조치(기둥별로 추가하거나 강화할 통제), 프레임워크 참조(NIST SP 800-207, CISA Zero Trust Maturity Model v2, NZISM, NIST CSF)를 포함합니다. 기둥별 수준은 `maturity-benchmark`에 넘기고, 점수는 `risk-scoring`으로 매기며, 순서는 `engagement-orchestrator`로 정합니다.

## 안전 수칙

- 이것은 설계와 구성 검토(Tier 1)입니다. 어떤 통제의 강제 기능도 작동시키거나 우회하거나 테스트하지 않습니다. 강제한다고 주장하지만 입증되지 않은 경우에는 확인됨이 아니라 `candidate`(그럴듯함)로 기록하십시오.
- 도구가 배포되어 있다고 해서 기둥 전체가 적용된다고 가정하지 마십시오. 라이선스상의 기능과 실제 강제 사이의 차이를 평가하십시오.
- 공격자에게 도움이 될 수 있는 아키텍처 세부 정보는 `safety-ruleset`에 따라 다루고, 검토 내용을 `activity-log.md`에 기록하십시오.

## Axoltek으로 실행하기

Axoltek에는 제로 트러스트 성숙도 계산기가 없습니다. 기둥별 평가는 여러분의 판단이며 직접 작성합니다. Axoltek은 여러 기둥에 대한 증거를 제공합니다.

| 기둥 | Axoltek이 만들 수 있는 증거 |
|---|---|
| 네트워크 | Tier 2 작업 `T2-VLAN-ISOLATION-01`(구간을 넘어 SMB/RDP에 도달할 수 있는가?)과 `T2-EGRESS-POSTURE-01`(서버가 웹훅, 터널, 붙여넣기 사이트, AI API 범주에 도달할 수 있는가? 조직 자체의 카나리아 이름을 사용하며, HTTPS를 선택하지 않으면 DNS 조회만 합니다). |
| 장치 | 자격 증명 기반 강화 규칙(방화벽, 디스크 암호화, LAPS, SMB 서명, SSH 설정). `host-hardening-benchmark`를 참고하십시오. |
| 신원 | `active-directory-review`와 `entra-m365-review`에서 나온 신원 증거. |
| 가시성 | 일반 실행에서 나온 텔레메트리 사전 조건(감사 정책, PowerShell 로깅, Sysmon, 로그 크기, 시간 동기화). |

도달 가능성 작업의 결과는 한계를 정직하게 보여 줍니다. "INCONCLUSIVE"는 테스트가 차단된 포트와 꺼진 호스트를 구분하지 못했다는 뜻입니다. 결론이 나지 않은 결과로 구간 분리를 인정하지 마십시오.

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`). **02 · 실행 Tier & 거버넌스**(`gui.card_tier`, 도움말 ID `tier`)에서 Tier 2를 선택하고 **승인하는 Tier-2 작업**(`gui.legend_t2`, 도움말 ID `tier.tasks`) 아래의 `T2-VLAN-ISOLATION-01`을 체크한 다음, **보안 평가 실행**(`gui.btn_run`, 도움말 ID `run.controls`)을 누릅니다. 결과는 **04 · 산출물 & 경영진 허브**(`gui.card_deliverables`, 도움말 ID `deliverables`)에서 확인합니다.

**CLI.** 저장소 루트에서 실행합니다. `python -m axoltek...` 명령 전에 PowerShell에서는 `$env:PYTHONPATH='tools'`, bash에서는 `PYTHONPATH=tools`를 설정하십시오.

| 작업 | 명령 |
|---|---|
| 구간 분리 작업을 승인한 Tier 2 실행 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-VLAN-ISOLATION-01` |
| 실행 안의 외부 통신(egress) 작업 (명령줄 전용, 먼저 SOC에 알리십시오) | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -Execute -ApproveTask T2-EGRESS-POSTURE-01 -ApprovedBy "<approver name>" -SocDeconflictionTicket <ticket id>` |
| 외부 통신 상태 테스트만 따로 실행 (범위에 포함된 조직 소유 카나리아 이름이 있는 `<eng>/egress/egress-config.json` 필요) | `python -m axoltek.egress --engagement <eng>`. 조직 자체의 HTTPS 카나리아에 TCP 연결도 열어 보려면 `--https`를 붙입니다(데이터는 보내지 않음) |
| 보고서 다시 만들기 | `python -m axoltek.report.cli render <eng> --frameworks NIST-CSF-2.0` |

외부 통신 작업은 아직 GUI에서 제공되지 않습니다. 대시보드가 수집하지 않는 SOC 충돌 방지(deconfliction) 티켓이 필요하기 때문입니다. 티켓이 없으면 실행이 이 작업을 거부합니다.

**결과 위치.** Tier 2 작업 기록: `<eng>/assets/tier23-validation-results.json`. 외부 통신 결과: `<eng>/findings/egress-posture.json`. 텔레메트리 점검: `<eng>/findings/telemetry-prereqs.json`. 강화: `<eng>/findings/f-harden-*.md`. 여러분의 기둥 평가와 발견 사항: `<eng>/findings/`. 보고서: `<eng>/report/`.

**Tier.** 아키텍처 검토 자체는 Tier 1입니다. 도달 가능성 및 외부 통신 작업과 자격 증명 기반 수집은 Tier 2입니다.

**확인 방법.** 각 작업 기록에는 `outcome`이 있습니다: `CONTROL_VERIFIED`, `GAP_CONFIRMED`, `INCONCLUSIVE`, `NOT_EXECUTED`. 통제를 인정할 근거가 되는 것은 `CONTROL_VERIFIED`뿐입니다. 기둥 평가가 이 결과들과 일치하도록 유지하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 작업 승인 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
<!-- labels:end -->
