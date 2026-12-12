<!-- translation: lang=ko source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 성숙도 벤치마크 (`maturity-benchmark`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

발견 사항 목록은 무엇이 고장 났는지 알려 줍니다. 벤치마크는 경영진에게 **조직이 인정된 표준에 비해 어디에 있으며 그 차이를 메우려면 무엇이 필요한지** 알려 줍니다. 경영진이 실행하고 시간에 따라 추적할 수 있는 내용입니다.

## 매핑할 프레임워크

조직에 맞는 프레임워크를 사용하십시오. 뉴질랜드 정부 기관이라면 처음 두 개를 앞세우십시오.

- **NZISM**(NZ Information Security Manual) — 뉴질랜드 정부 정보 보안 통제의 기준선.
- **NZ PSR**(Protective Security Requirements) — 거버넌스, 인적, 물리, 정보 보안 의무.
- **CIS Controls v8** — 18개 통제로, 구체적이고 우선순위가 정해진 기술 기준선에 적합합니다(구현 그룹 IG1–IG3).
- **ASD Essential Eight** — 0–3 성숙도 모델을 갖춘 8가지 완화 조치. 이사회가 이해하기 쉬운, 직설적이고 훌륭한 점수표입니다(패치, MFA, 애플리케이션 통제, 관리자 권한 제한, 매크로/오피스 강화, 백업).
- **NIST CSF 2.0** — 경영진 수준의 설명을 위한 여섯 가지 기능(Govern, Identify, Protect, Detect, Respond, Recover).

모든 발견 사항을 사용 중인 프레임워크의 통제 ID 하나 이상에 매핑하십시오(발견 사항의 `framework_refs`에 기록). 없다는 사실도 중요합니다. 표준이 요구하는데 증거를 찾지 못한 통제는 그 자체로 공백입니다.

### 프레임워크 공백 보기 (정합성 지표이며 인증이 아님)

영역별 성숙도 점수와 별도로, Axoltek은 발견 사항과 점검 결과를 프레임워크의 통제 항목에 매핑하고 각각에 대해 **공백 보기**(gap view)를 보여 줄 수 있습니다. 정확한 프레임워크 키는 다음과 같습니다.

| 키 | 프레임워크 |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022 (Annex A와 4-10항) |
| `SOC2-TSC` | SOC 2 Trust Services Criteria |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0 (다른 프레임워크를 연결하는 "허브" 역할도 함) |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 (개인 정보 원칙은 `NZISM-NZPA`에서 이곳으로 옮겨짐) |
| `GDPR` | EU GDPR |
| `MX-LFPDPPP-2025` | 멕시코 LFPDPPP 2025 |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA Security Rule |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | NZ Protective Security Requirements |

각 통제 행에는 정확히 하나의 상태가 붙습니다. 사용자에게 쉬운 말로 설명하십시오.

- **Gap observed**(공백 관찰됨): 발견 사항이나 실패한 점검이 이 통제를 직접 가리킵니다.
- **No gap observed in tested scope**(테스트한 범위에서 공백이 관찰되지 않음): 매핑된 점검이 실행되었고 통과했습니다. 조직 전체에서 통제가 "충족"되었다는 뜻은 아닙니다.
- **Technical evidence only**(기술적 증거만 있음): 통제의 일부만 테스트할 수 있고 그 부분은 통과했습니다. 나머지는 사람, 정책, 문서가 필요합니다.
- **No finding recorded (coverage unknown)**(기록된 발견 사항 없음, 적용 범위 알 수 없음): 점검이 매핑되어 있지만 실행되었다는 기록이 없습니다.
- **Not assessed**(평가되지 않음): 이번 실행에서 이를 테스트한 것이 없습니다.
- **Outside technical scan, organisation to evidence**(기술 스캔 범위 밖, 조직이 증거 제출): 스캐너로 테스트할 수 없습니다(예: 정책이나 물리적 잠금장치).
- **Not evaluated: no in-scope host is tagged as cardholder data environment**(평가되지 않음: 카드 소지자 데이터 환경으로 표시된 범위 내 호스트 없음, PCI 전용): 범위 내 호스트 가운데 카드 소지자 데이터 환경의 일부로 표시된 것이 없습니다(`scope.json` `reporting.cde`).

도구가 강제하며 여러분의 설명에서도 지켜야 하는 정직성 규칙:

- 상태는 **직접적인** 증거로만 정해집니다. "Possibly related (via NIST CSF hub)"(관련 가능성 있음, NIST CSF 허브 경유) 행은 맥락을 위해 표시될 뿐 상태를 바꾸지 않습니다.
- **준수율(퍼센트)은 없습니다.** 유일한 숫자는 *기술적 적용 범위*, 즉 기술적으로 테스트할 수 있는 통제 가운데 실제로 테스트한 비율입니다.
- "compliant"(준수), "certified"(인증됨), "attestation"(증명), "SOC 2 report", "ASV scan", "SoA"라고 쓰지 마십시오. 공백 보기는 정합성 지표이며 감사, 인증, 준수 판정이 아닙니다. PCI 보기에는 ASV 스캔이나 QSA 평가가 아니라는 문구도 표시됩니다.
- 통제 제목과 규칙 텍스트는 현재 영어 데이터입니다. 번역된 제목은 데이터 파일에서 통제별로 준비할 예정이며, 그때까지 보고서는 번역된 화면 요소 옆에 영어 제목을 표시합니다.

## 영역별 성숙도 점수

각 영역을 간단하고 설명 가능한 0–5 척도로 평가합니다(적합한 경우 Essential Eight의 0–3을 재사용). 점수를 재현할 수 있도록 채점 기준을 보고서에 함께 두십시오.

| 수준 | 의미 |
|---|---|
| 0 | 없음 — 통제가 없습니다. |
| 1 | 초기 — 임시적이고 일관성이 없으며 문서화되지 않았습니다. |
| 2 | 발전 중 — 일부만 배포되었고 공백이 남아 있습니다. |
| 3 | 정의됨 — 환경 대부분에 구현되고 문서화되었습니다. |
| 4 | 관리됨 — 일관되게 적용되고 측정되며 예외가 추적됩니다. |
| 5 | 최적화됨 — 지속적으로 개선되고, 테스트되며(예: 레드/퍼플팀), 자동화되었습니다. |

권장 영역: 신원 및 접근, 네트워크 및 구간 분리, 취약점 및 패치 관리, 엔드포인트 및 장치, 클라우드 및 SaaS, 외부 노출 및 DDoS/봇 복원력, 로깅/탐지 및 대응, 백업 및 복구, 거버넌스 및 정책. 각 영역의 점수는 그 영역의 발견 사항(Critical이 있으면 영역 점수의 상한이 낮아짐)과 제대로 작동하는 통제의 긍정적 증거에서 도출합니다.

## 산출물

1. **점수표** — 영역 × 현재 수준 × 목표 수준 표, 그리고 Essential Eight 0–3 행과 CIS IG 적용 범위. 경영진이 분기마다 추적하는 벤치마크입니다.
2. **엔터프라이즈 수준에 이르기 위한 주요 공백** — 가장 낮은 영역을 끌어올리는 구체적이고 우선순위가 정해진 조치로, 이를 뒷받침하는 발견 사항과 프레임워크 통제에 연결합니다. "신원 영역을 2→3으로 올리려면 X, Y, Z를 하십시오"처럼 표현하십시오.
3. **좋은 상태란 무엇인가** — 약한 영역마다 목표 상태를 짧게 기술하여 팀이 다음 단계뿐 아니라 목적지도 알 수 있게 합니다.

## 규칙

- 적용 범위에 대해 정직하십시오. 평가에서 실제로 평가한 영역만 점수를 매기고, 나머지는 "평가되지 않음"으로 표시하며, 뒷받침할 수 없는 점수를 암시하지 마십시오.
- 벤치마크는 특정 시점의 스냅숏입니다. 날짜를 적고 반영된 범위를 기록하여 다음 평가와 공정하게 비교할 수 있게 하십시오.
- 권장하는 모든 개선 사항을 통제와 발견 사항에 연결하십시오. 팀이 증거로 거슬러 올라갈 수 없는 일반적인 조언은 피하십시오.
- 자격 증명 기반 결과(Tier 2, WinRM 또는 SSH 로그인으로 수집)는 배너 추정보다 강한 증거입니다. *confirmed (credentialed)*로 표시된 발견 사항은 영역 점수의 상한을 정할 수 있습니다. *potential*(버전 배너) 일치는 확인되거나 배제될 때까지 "가능성 있음"으로 설명해야 합니다.

## Axoltek으로 실행하기

- **GUI:** 성숙도 점수표는 모든 보고서에 포함됩니다. 평가를 실행한 뒤(`gui.btn_run`, "보안 평가 실행", 도움말 ID `run.controls`) `gui.card_deliverables` 카드("04 · 산출물 & 경영진 허브", 도움말 ID `deliverables`)를 엽니다. 어떤 프레임워크에 공백 보기를 만들지 고르려면 같은 카드의 `wiz.fw_title` 섹션("보고서의 프레임워크", 도움말 ID `frameworks`)에서 프레임워크를 체크하고 `wiz.fw_save`("프레임워크 선택 저장")를 누른 다음, 보고서를 실행하거나 다시 만듭니다. 선택은 `scope.json`에 `reporting.frameworks`로 저장됩니다. 범위에 서명한 뒤에는 GUI가 이를 바꾸지 않습니다. 서명 전에 프레임워크를 고르거나, 명령줄에서 `--frameworks`를 넘기십시오.
- **CLI** (PowerShell, 저장소 루트에서, `$env:PYTHONPATH = 'tools'` 설정 후):

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  알 수 없는 프레임워크 키를 넘기면 명령이 종료 코드 2로 멈추고 그 키를 알려 줍니다.
- **결과 위치:** `report/posture-report.html` 및 `.md`(점수표, Essential Eight 행, 프레임워크별 공백 보기), `report/report-model.json`(`maturity_scorecard`, `gap_views`, `selected_frameworks`).
- **Tier:** 필요 없습니다. 점수 산정은 평가 폴더에 이미 있는 파일만 읽으며 대상에 절대 접속하지 않습니다.
- **결과 확인:** `report/report-model.json`을 열어 이번 실행에서 테스트하지 않은 영역의 점수가 null("Not assessed")인지, 각 공백 보기에 "Alignment indicator, not certification"(정합성 지표이며 인증이 아님) 레이블이 있는지, `selected_frameworks`에 요청한 항목이 나열되는지 확인하십시오.
- **알려진 한계:** `tools/Compare-Engagement.ps1`은 아직 `report/maturity.json`에서 성숙도를 읽는데, 현재 보고서 생성기는 이 파일을 만들지 않습니다. 이 문제가 고쳐질 때까지 비교 결과의 분기별 성숙도 줄은 "n/a"로 표시됩니다. 대신 `report/report-model.json`의 성숙도를 인용하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.fw_save` | Save framework choice | 프레임워크 선택 저장 |
<!-- labels:end -->
