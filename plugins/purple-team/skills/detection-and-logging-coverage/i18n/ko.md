<!-- translation: lang=ko source=plugins/purple-team/skills/detection-and-logging-coverage/SKILL.md source-sha256=c1f18898290f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 탐지 및 로깅 커버리지 (`detection-and-logging-coverage`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

예방은 언젠가 실패하므로, 진짜 질문은 공격자가 내부에 들어왔을 때 환경이 그것을 볼 수 있느냐입니다. 이 스킬은 탐지를 정직하게 측정합니다. 어떤 로그 소스가 있고 어떤 것이 없는지, SIEM/EDR이 실제로 그것을 수집하고 알림을 내는지, ATT&CK 매트릭스 중 얼마나 많은 부분이 라이선스만이 아니라 실제로 커버되는지를 확인합니다.

**사전 조건:** 범위 확인을 통과했고, 범위 내 로그 소스, SIEM/EDR 테넌트, 탐지 저장소가 `engagement/scope.md`에 명시되어 있으며, `safety-ruleset` 아래에서 작업해야 합니다. 로깅 설정, 파이프라인, 탐지 콘텐츠를 검토하는 일은 Tier 1(읽기 전용, 자율)입니다. 탐지를 테스트하려고 실제 텔레메트리를 만드는 일은 침해적이며 Tier 2(사람의 명시적 승인)로 `adversary-emulation-and-attack-mapping`에 속합니다. 로깅 비활성화, 로그 삭제, 파괴적 동작이나 유출 동작은 어떤 경우에도 하지 않습니다(모든 Tier에서 금지).

## 로그 소스 목록 작성과 공백 찾기

- 영역별로 소스를 나열합니다. 엔드포인트(EDR, Sysmon, PowerShell/스크립트 블록), Active Directory와 ID(DC 보안 로그, Entra 로그인/감사), 클라우드(컨트롤 플레인과 데이터 플레인 감사), 네트워크(방화벽, DNS, 프록시, NetFlow).
- 각 소스가 활성화되어 있고, 전달되고, 파싱되며, 쓸모 있는 기간 동안 보관되는지 확인합니다. 로컬에만 기록되고 SIEM에 도달하지 않는 소스는 사각지대입니다.
- 흔한 공백을 표시합니다. 명령줄/프로세스 로깅 없음, PowerShell 로깅 꺼짐, DNS와 프록시 미수집, 클라우드 감사 기록이 꺼져 있거나 보관 기간이 짧음.

## SIEM/EDR과 탐지 규칙 품질 평가

- 수집된 데이터가 실제로 들어와 조회 가능한지 확인하고, 필드가 원시 덩어리가 아니라 사용 가능한 형태가 되도록 파싱을 점검합니다. 파싱이 깨지면 좋은 규칙도 조용히 무력화됩니다.
- 탐지 콘텐츠의 커버리지와 품질을 검토합니다. 규칙이 ATT&CK 기법에 매핑되어 있는지, 오탐에 맞춰 조정되었는지, 모니터링되는 대기열로 알림을 보내는지 확인합니다.
- "규칙이 존재한다"와 "규칙이 작동하고 분류(triage)될 것이다"를 구분합니다. 알림 피로와 모니터링되지 않는 대기열은 그 자체로 발견 사항입니다.

## ATT&CK 기준으로 커버리지 점수 매기기

- 환경과 관련된 ATT&CK 전술/기법 전반에 걸쳐 커버리지 히트맵을 만들되, 단순 개수가 아니라 예상되는 공격자 행동에 가중치를 둡니다.
- 팀이 실행하는 예시 도구: Sigma / sigma-cli(이식 가능하고 검토 가능한 탐지 규칙), MITRE ATT&CK Navigator(커버리지 히트맵), DeTT&CT(데이터 소스와 탐지 점수), Wazuh(참고 텔레메트리를 위한 오픈 SIEM/XDR). 도구와 버전을 기록합니다. 이 도구들은 검토를 돕는 것이며 아무것도 공격하지 않습니다.
- `adversary-emulation-and-attack-mapping`과 짝을 이룹니다. 기법을 에뮬레이션한 다음, 여기서 로그 소스가 이를 수집했는지, 탐지가 작동했는지 확인합니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지, 어디인지(마스킹된 소스/호스트 수, 테넌트), 증거(설정 발췌, 커버리지 점수, 또는 도구 ID와 메모), 비즈니스 영향(공격자가 보이지 않게 할 수 있는 일), 개선 방안(소스 활성화, 전달/파싱 수정, 탐지 추가 또는 조정), 프레임워크 참조(MITRE ATT&CK 기법 ID, NIST CSF 2.0 Detect, CIS Controls 8 "Audit Log Management"와 13 "Network Monitoring and Defense", NZISM 이벤트 로깅 및 감사)를 포함합니다.

## Axoltek으로 실행하기

Axoltek은 세 가지 방식으로 돕습니다. 보고서를 만들 때 모든 발견 사항에 대한 탐지 규칙 초안을 작성하고, 무해한 명령이 기록되고 알림이 나는지 확인하는 Tier 3 카나리아가 있으며, 선택한 프레임워크에 발견 사항을 매핑합니다. SIEM이나 EDR에 연결하지 않으며 규칙을 배포하지도 않습니다.

**GUI 경로 (`tools/easy-run.ps1 -Gui`로 대시보드를 시작합니다):**

1. 카드 **"04 · 산출물 & 경영진 허브"**(레이블 `gui.card_deliverables`, 도움말 `deliverables`) → **"기술 마크다운 보고서"**(레이블 `gui.deliv_md`): 발견 사항 옆에 생성된 Sigma 및 SIEM 탐지 규칙이 포함됩니다.
2. **"Frameworks in the report"**(보고서의 프레임워크, 레이블 `wiz.fw_title`, 도움말 `frameworks`): 발견 사항을 매핑할 프레임워크를 선택합니다. 발견 사항이 통제 항목과 어떻게 관련되는지 보여 줄 뿐이며, 인증, 감사, 컴플라이언스 판정이 아닙니다.
3. **"Auditor evidence pack"**(감사인 증거 패키지, 레이블 `wiz.pack_title`, 도움말 `auditorpack`): 범위, 방법, 매핑된 발견 사항, 변조를 드러내는 증거 지문을 담은 감사인용 zip 파일입니다.
4. 로깅이 처음부터 끝까지 실제로 작동하는지 테스트하려면 Tier 3 작업 `T3-PURPLE-TELEMETRY-01`(카드 **"02 · 실행 Tier & 거버넌스"**, 도움말 `tier.tasks`)을 사용합니다. 이 단계는 `adversary-emulation-and-attack-mapping`에 속합니다.
5. 카드 **"보안 도구"**(레이블 `gui.card_tools`, 도움말 `tools`)에서 위에 나온 검토 도구(sigma-cli, ATT&CK Navigator, DeTT&CT, Wazuh)를 설치할 수 있습니다.

**CLI:**

```powershell
# Build the report; this also writes the detection rules and the attack graph
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Auditor evidence pack for the mapped findings
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

내장 Agentic Intrusion 규칙 팩과 AI 스캐너 로그 지문 식별은 `detection-as-code-and-sigma`에서 다룹니다.

**출력 위치 (평가 폴더):**

- `assets/detections/sigma/<finding-id>.yml`: 발견 사항마다 하나씩 만들어지는 이식 가능한 Sigma 규칙.
- `assets/detections/sentinel/<finding-id>.kql`과 `assets/detections/splunk/<finding-id>.spl`: 같은 규칙을 Microsoft Sentinel과 Splunk 쿼리로 만든 것.
- `assets/remediation/`: 실행 전에 검토해야 하는 수정 스크립트(자동으로 실행되지 않음).
- `report/auditor-evidence-pack.zip`: 감사인 패키지(기본 경로).

**Tier:** 보고서, 규칙, 패키지를 만드는 일은 Tier 1입니다(대상에 아무것도 닿지 않음). 실제 텔레메트리 생성은 Axoltek에서 Tier 3입니다.

**결과 확인 방법:**

- `assets/detections/sigma/`의 파일 수를 셉니다. 발견 사항마다 하나씩 있어야 합니다.
- 생성된 모든 규칙은 **초안**으로 취급하십시오. 누구든 배포하기 전에 읽고, 비운영 SIEM 작업 공간에서 테스트하고, 조정하십시오. 생성된 규칙은 커버리지가 존재한다는 증거가 아닙니다.
- 실제로 배포되었고, 테스트에서 작동했으며, 모니터링되는 대기열에 도달한 규칙에 대해서만 커버리지를 보고하십시오.

## 안전 수칙

- 처음부터 끝까지 읽기 전용입니다. 설정과 콘텐츠를 검토하되, 평가 중에 운영 환경의 로깅을 끄거나, 로그를 삭제하거나, 탐지 규칙을 수정하지 마십시오.
- 원시 로그를 외부로 내보내지 마십시오. 현장에서 작업하거나 합의된 마스킹 샘플로 작업하고, 수집된 비밀 정보는 `safety-ruleset`에 따라 처리합니다(마스킹하고, 절대 붙여 넣지 않음).
- 테스트 텔레메트리 생성은 Tier 2이므로 `adversary-emulation-and-attack-mapping`에 넘기십시오. 모든 동작을 `activity-log.md`에 기록하고, 확실하지 않은 단계는 `engagement-orchestrator`를 통해 상위에 보고하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `gui.deliv_md` | Technical Markdown Report | 기술 마크다운 보고서 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `gui.card_tools` | Security Tools | 보안 도구 |
<!-- labels:end -->
