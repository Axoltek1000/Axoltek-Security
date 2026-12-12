<!-- translation: lang=ko source=plugins/resilience-and-response/skills/backup-and-ransomware-resilience/SKILL.md source-sha256=65c4762fe0c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 백업과 랜섬웨어 복원력 (`backup-and-ransomware-resilience`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

랜섬웨어 복원력을 정직하게 재는 유일한 기준은 기관이 공격자가 닿을 수 없는 사본에서 충분히 빠르게 복원할 수 있는지입니다. 이 스킬은 백업 설계, 적용 범위, 그리고 가장 중요한 복원이 실제로 테스트되었다는 증거를 검토하여 그 복구 능력을 평가합니다. 한 번도 복원해 보지 않은 백업은 통제가 아니라 희망일 뿐입니다.

**사전 조건:** 범위 확인을 통과했고, 범위에 포함된 백업 시스템, 핵심 시스템 목록, 복원 테스트 기록이 `engagement/scope.md`에 명시되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. 백업 구성, 문서, 복원 테스트 증거 검토는 Tier 1(읽기 전용, 자율)입니다. **복원력은 검토로만 평가합니다.** 랜섬웨어를 모의 실행하거나, 실제 데이터를 암호화하거나 삭제하거나, 테스트용 악성 코드를 배포하거나, 환경에 파괴적인 이벤트를 일으키는 것은 모든 Tier에서 금지되며 예외는 없습니다.

## 3-2-1-1-0 기준으로 백업 설계 평가

구성과 문서를 증거로 하여 설계를 검토합니다.

- **사본 3개, 매체 2종, 외부 보관 1개** — 데이터 사본이 최소 3개 있고, 두 가지 다른 매체에 있으며, 하나는 외부에 보관됩니다. 공급업체 안내서가 아니라 구성에서 확인하십시오.
- **오프라인/변경 불가 1개** — 최소 한 개의 사본이 네트워크에서 분리(air-gap)되어 있거나 변경 불가(WORM / object-lock)여서, 도메인 접근 권한을 가진 공격자도 암호화하거나 삭제할 수 없어야 합니다.
- **복원 오류 0** — 복원을 테스트했고 문제없이 완료되었습니다. 가장 중요한 숫자이며 가장 자주 빠져 있는 숫자입니다.

## 적용 범위, 목표, 백업 시스템 보호 평가

- **적용 범위.** 다루기 쉬운 파일 서버만이 아니라 업무가 의존하는 핵심 시스템과 데이터(신원, 주요 애플리케이션, 데이터베이스, 구성, 클라우드 데이터)가 실제로 백업에 포함되는지 확인합니다.
- **RPO/RTO와 실제 필요.** 복구 시점 목표와 복구 시간 목표를 업무가 밝힌 허용 수준과 비교합니다. 한 시간도 잃을 수 없는 시스템의 RPO가 24시간이라면, 백업이 다른 면에서 아무리 좋아도 발견 사항입니다.
- **백업 시스템 자체 보호.** 백업은 랜섬웨어의 주요 표적입니다. 별도의 자격 증명을 쓰는지, 백업 인프라가 보호 대상과 같은 AD에 도메인 가입되어 있지 않은지, 백업 콘솔에 MFA가 있는지, 네트워크 접근이 제한되어 있는지 확인하십시오. 공격자는 암호화하기 전에 백업을 삭제합니다.

## 복원 테스트 평가 (결정적 증거)

- 실제로 수행한 복원의 증거를 요구합니다: 날짜, 범위, 수행자, 걸린 시간, RTO 충족 여부. 단일 파일 표본 확인보다 격리된 환경에서의 전체 시스템 복구 훈련을 우선합니다.
- 테스트한 절차가 IR 계획이 가정하는 내용과 일치하는지 확인합니다. 이는 복구가 수명 주기 단계인 `incident-response-readiness`와 직접 연결됩니다.
- 팀이 수행하는 예시 접근 방식: 백업 제품 보고서, 변경 불가 및 object-lock 설정, 복원 훈련 기록을 검토합니다. 어떤 도구도 무언가를 폭파하거나 암호화하지 않으며, 복원력 결론은 구성과 증거에서 나옵니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 작성합니다. 무엇이, 어디에서(마스킹된 시스템/저장소 참조), 증거(구성 발췌, 변경 불가 설정, 복원 테스트 기록. 모의 공격 결과는 절대 사용하지 않음), 업무 영향(복구할 수 없는 데이터, RTO 위반, 침입자가 삭제할 수 있는 백업), 개선 조치, 프레임워크 참조(ASD Essential Eight "Regular Backups"(성숙도 수준 0-3), NIST CSF 2.0 Recover, CIS Control 11(Data Recovery), NZISM, NZ PSR)를 포함합니다. 근본 원인별로 중복을 제거하고, 확인되지 않은 항목은 `candidate`(그럴듯함)로 표시하십시오.

## 안전 수칙

- 랜섬웨어를 모의 실행하거나, 실제 데이터를 암호화하거나 삭제하거나, 파괴적인 이벤트를 일으키지 마십시오(모든 Tier에서 금지). 복원력은 설계, 구성, 복원 테스트 증거로 판단하며, 여기서는 아무것도 폭파하지 않습니다.
- 처음부터 끝까지 읽기 전용입니다. 평가 중에 운영 환경을 덮어쓰는 복원을 시작하거나, 백업 일정을 바꾸거나, 보존 기간을 변경하지 마십시오.
- 백업 데이터를 외부로 내보내지 마십시오. 보고서와 합의된 마스킹 표본으로 작업하고, 수집된 비밀 정보는 `safety-ruleset`에 따라 다루십시오. 검토 단계를 `activity-log.md`에 기록하십시오.
- 복구 단계는 `incident-response-readiness`와 연결됩니다. 점수는 `risk-scoring`으로 매기고, 벤치마크는 `maturity-benchmark`로 하며, `engagement-orchestrator`에 보고하십시오.

## Axoltek으로 실행하기

**방법론만 제공하며 백업 검토 자체를 위한 내장 자동화는 없습니다.** 현재 Axoltek에는 백업 제품, 변경 불가나 object-lock 설정, 복원 테스트 기록을 읽는 수집기가 없습니다. Tier 2 자격 증명 기반 점검(`credentialed-host-collection`)은 Windows와 Linux 컴퓨터의 업데이트 및 보안 설정을 읽을 뿐, 백업 작업은 살펴보지 않습니다. 이 검토는 위의 단계에 따라 직접 수행한 다음, Axoltek으로 결과를 기록하고 매핑하고 전달하십시오.

**증거 얻기.** 사용자에게 백업 콘솔을 직접 열어 작업, 적용 범위, 변경 불가, 복원 훈련 보고서를 파일로 내보내 달라고 요청하십시오. 백업 콘솔이나 서비스 계정의 비밀번호를 공유해 달라고 요청하지 말고, 명령에 비밀번호를 입력하지 마십시오. 보고서에 비밀 정보나 개인 정보가 보이면 `engagement/evidence/`에 넣기 전에 마스킹하십시오.

**GUI 경로.** GUI를 열고(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`) **04 · 산출물 & 경영진 허브** 카드(레이블 키 `gui.card_deliverables`, 도움말 ID `deliverables`)로 이동합니다.

1. **보고서의 프레임워크**(`wiz.fw_title`, 도움말 ID `frameworks`)에서 백업을 다루는 프레임워크(예: ASD Essential Eight(Regular backups), NIST CSF 2.0(Recover), CIS Controls v8(Control 11))를 체크한 다음 **프레임워크 선택 저장**(`wiz.fw_save`)을 누릅니다. 이는 발견 사항을 통제 항목에 매핑할 뿐이며, 인증이나 준수 판정이 아닙니다.
2. **감사인 증거 패키지**(`wiz.pack_title`, 도움말 ID `auditorpack`)에서 **감사인 증거 패키지 만들기**(`wiz.pack_build`)를 눌러 변조 여부를 알 수 있는 지문과 함께 복원 테스트 증거를 감사인에게 제공합니다. **증거 파일 포함**은 감사인이 필요로 하고 공유가 허용된 경우에만 체크하십시오.

**CLI.** `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| 백업 프레임워크를 포함한 보고서 | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| 이사회용 또는 보험사용 버전 | `--variant board` 또는 `--variant insurer`를 추가합니다(보험사는 복원 테스트 여부를 묻습니다) |
| 감사인 증거 패키지 | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| 로그 보존 점검표 (IR과 공유) | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**결과 위치.** 여러분의 발견 사항은 `engagement/findings/`에, 근거 자료로 내보낸 파일은 `engagement/evidence/`에 둡니다. 보고서는 `engagement/report/posture-report.html`(및 `.md`)에, 패키지는 `engagement/report/auditor-evidence-pack.zip`에, 보존 점검표는 `engagement/response/log-retention-assessment.json`에 작성됩니다.

**Tier.** Tier 1입니다. 구성과 문서만 검토합니다. 여기서는 아무것도 복원, 암호화, 삭제하거나 공격을 모의하지 않습니다.

**확인 방법.** 보고서를 열어 각 백업 발견 사항이 Essential Eight / CSF / CIS 매핑과 올바른 신뢰도와 함께 표시되는지 확인하십시오(증거를 본 복원은 확인됨이고, 복원 기록이 없는 주장은 `candidate`로 남습니다). 증거 패키지를 열어 목록(manifest)에 추가한 복원 테스트 파일이 나열되는지 확인하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.fw_save` | Save framework choice | 프레임워크 선택 저장 |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
| `wiz.pack_build` | Build auditor evidence pack | 감사인 증거 패키지 만들기 |
<!-- labels:end -->
