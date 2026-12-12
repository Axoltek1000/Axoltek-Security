<!-- translation: lang=ko source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 준수 프레임워크 매핑 (`compliance-framework-mapping`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

이 스킬은 어떤 발견 사항이 어떤 프레임워크 통제와 관련되는지, 그리고 스캔으로는 아무것도 말할 수 없는 통제가 무엇인지를 쉬운 말로 설명합니다. 프레임워크에 대해 통과나 실패 판정을 내리지 않으며, 통제가 충족되었다고 말하지 않습니다. 그런 의견은 공인된 감사인(PCI DSS의 경우 QSA 또는 ASV)만 낼 수 있습니다.

모든 출력에는 **"Alignment indicator, not certification"**(정합성 지표이며 인증이 아님)이라는 레이블이 붙습니다. 사용자에게 결과를 요약할 때도 이 표현을 유지하십시오.

## 정직하게 말할 수 있는 것

- "이 발견 사항들은 이 통제들과 관련됩니다"(매핑).
- "이 통제에 대해 평가에서 공백이 관찰되었습니다" 또는 "테스트한 범위에서는 공백이 관찰되지 않았습니다".
- "스캔으로는 이 통제를 테스트할 수 없습니다. 조직이 이에 대한 증거를 제시해야 합니다."
- "이 통제는 이번 평가에서 평가되지 않았습니다."

## 절대 말하면 안 되는 것

- "준수(compliant)", "통과(passed)", "충족(met)", "인증됨(certified)", "증명됨(attested)", "감사 준비 완료(audit-ready)", "SOC 2 보고서", "적용성 보고서(Statement of Applicability)", "ASV 스캔", "QSA 평가".
- 준수율(퍼센트). 공백 보기에는 **기술적 적용 범위** 수치가 있습니다. 기술적으로 테스트할 수 있는 통제 가운데 실제로 테스트한 비율입니다. 항상 레이블과 함께 제시하고, 이것이 점수가 아니라고 설명하십시오.

## 기본 제공 프레임워크

카탈로그는 `data/controls/`에 있습니다(스키마 `axoltek.control-catalog/2`, CIS v8, Essential Eight, NZ PSR, AI 카탈로그는 `/1`). 각 카탈로그에는 통제 ID와 **Axoltek이 직접 쓴 짧은 제목**(최대 90자)이 들어 있습니다. ISO, AICPA, PCI SSC, CIS의 텍스트는 포함되지 않습니다. 사용자에게 공식 문구가 필요하면, 사용자가 라이선스를 가진 표준 사본을 직접 읽어야 합니다.

| 프레임워크 키 (정확히 사용) | 내용 | 참고 |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022, Annex A 통제 93개 전체와 4-10항 | 조항은 참조 표시일 뿐입니다(스캔으로 테스트할 수 없음) |
| `SOC2-TSC` | AICPA SOC 2 Trust Services Criteria (2017, 2022년 중점 사항 개정) | 준비 상태 증거일 뿐, SOC 2 보고서가 절대 아님 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | 많은 통제가 카드 소지자 데이터 환경에만 적용됩니다(아래 참고). 일부 요구 사항 번호에는 *(reference to be verified)*(참조 확인 필요) 표시가 있습니다 |
| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | 다른 모든 카탈로그가 가리키는 **허브** |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020: IPP1-13, IPP3A, Part 6 침해 의무 | 침해 의무 ID는 조항 번호가 확인될 때까지 `ref_status: "verify"`를 가집니다 |
| `GDPR` | EU GDPR의 보안, 책임성, 침해, 이전 조항 | 32(1)(d)조는 `partial`뿐입니다. 한 번의 평가는 정기적인 절차가 아니라 한 번의 테스트이기 때문입니다 |
| `MX-LFPDPPP-2025` | 멕시코 LFPDPPP (DOF 2025-03-20), 원칙 기반 ID | 조항 번호는 아직 확인이 필요합니다. 2010년 법률과 이름이 같으므로 항상 DOF 날짜를 함께 인용하십시오 |
| `NZISM-NZPA`, `NZ-PSR`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8` | 공백 보기가 있는 기타 프레임워크 | CIS 행에는 번호와 Axoltek이 쓴 짧은 이름만 들어 있습니다 |

`ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`, `MITRE-ATLAS`, `Google-SAIF`는 AI 거버넌스 카탈로그입니다. 이들에는 `ai-governance-admin-pack` 스킬을 사용하십시오.

**번역.** 통제 제목은 현재 영어 데이터입니다. 로캘별 제목 대응표는 이후 릴리스에서 카탈로그 파일에 추가할 예정입니다. 그때까지는 사용자를 위해 설명은 번역하되 통제 ID와 프레임워크 키는 영어로 유지하십시오.

## 매핑 방식

1. **점검-통제 대응표**(`data/check-control-map.json`, 스키마 `axoltek.check-control-map/2`). 각 점검 ID(정확한 값 또는 `vuln-osv-*` 같은 글롭)는 증거를 제공하는 통제를 프레임워크별로 `direct` 또는 `supporting`으로 나열합니다. 모든 항목은 NIST CSF 2.0에 매핑되며, ISO, SOC 2, PCI에도 매핑되거나 정직한 `na` 사유를 제시합니다.
2. **직접 증거만 상태를 정합니다.** `supporting` 매핑과 "possibly related (via NIST CSF hub)"(관련 가능성 있음, NIST CSF 허브 경유)일 뿐인 통제는 맥락을 위해 표시되며 상태를 바꾸지 않습니다.
3. **매핑되지 않은 발견 사항은 매핑되지 않음으로 나열됩니다.** 도구는 통제를 추측하지 않습니다.

### 공백 보기 상태 (통제당 하나, 처음 일치하는 규칙)

| 상태 | 쉬운 의미 |
|---|---|
| `not_assessable` | 스캔으로 테스트할 수 없습니다(정책, 사람, 계약). 조직이 증거를 제시해야 합니다. |
| `out_of_cde_scope` | PCI 전용: 카드 소지자 데이터 환경에 적용되는데, 범위 내 호스트 가운데 그 일부로 표시된 것이 없습니다. |
| `gap_observed` | (아직 열려 있는) 발견 사항이나 실패한 점검이 이 통제에 직접 매핑됩니다. |
| `partial_evidence` | 점검은 통과했지만, 스캔은 이 통제의 일부만 다룰 수 있습니다. |
| `no_gap_observed` | 실행된 모든 직접 매핑 점검이 통과했습니다. "준수"가 **아닙니다**. 테스트한 것만 다룹니다. |
| `coverage_unknown` | 점검이 매핑되어 있지만 어느 것도 결과 기록을 남기지 않았습니다. |
| `not_assessed` | 직접 매핑이 없거나, 매핑된 점검이 오류가 났거나 건너뛰어졌습니다. |

### PCI DSS: 카드 소지자 데이터 환경(CDE)

CDE 전용으로 표시된 통제는 범위 파일에서 범위 내 호스트를 CDE로 표시하지 않는 한 `out_of_cde_scope`로 나타납니다. 어떤 호스트가 카드 데이터를 저장, 처리, 전송하는지 사용자에게 묻고, 사용자가 이를 `scope.json`의 `reporting.cde.hosts`(IP 주소) 또는 `reporting.cde.cidrs`에 기록하게 하십시오. CDE 호스트는 범위에도 포함되어 있어야만 계산됩니다. 어떤 호스트가 CDE인지 절대 추측하지 마십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 열고(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`) 평가를 고른 다음 **산출물** 카드(레이블 키 `gui.card_deliverables`, 도움말 ID `deliverables`)로 갑니다. **보고서의 프레임워크**(`wiz.fw_title`, 도움말 ID `frameworks`)에서:

1. 사용자가 따르는 프레임워크를 체크합니다. 목록에는 각 카탈로그의 버전과 스캔으로 테스트할 수 있는 통제 수가 표시됩니다.
2. **프레임워크 선택 저장**(`wiz.fw_save`)을 누릅니다. 이는 평가의 `scope.json`에 `reporting.frameworks`만 기록합니다.
3. 평소처럼 보고서를 생성합니다. 이제 고른 프레임워크마다 공백 보기 섹션이 생깁니다.

사용자가 아무것도 저장하지 않으면 보고서는 조직 프로필(`data/org-profiles.json`)의 기본값을 사용하거나, 프레임워크 섹션을 표시하지 않습니다.

**CLI.** `tools/` 폴더(Python 가져오기 루트)에서 실행하거나, 저장소 루트에서 `PYTHONPATH=tools`를 설정하십시오.

| 작업 | 명령 |
|---|---|
| 선택한 프레임워크의 공백 보기가 포함된 보고서 | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| 같은 작업을 다른 언어로 | `--lang de`를 추가합니다(en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant) |
| 이사회용이나 규제 기관용 화면도 함께 | `--variant board` 또는 `--variant regulator`를 추가합니다 |
| 관리자용: 검토할 새 매핑 제안 | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

`--frameworks` 키는 불러온 카탈로그(위 표)와 정확히 일치해야 하며, 그 밖의 값은 거부됩니다. `suggest_mappings`는 NIST CSF 허브를 통해 찾은 후보의 검토용 CSV만 작성합니다. `data/check-control-map.json`을 절대 수정하지 않습니다. 사람이 각 행을 검토하고 대응표를 직접 수정합니다.

**결과 위치.** 공백 보기는 `<engagement>/report/posture-report.html`과 `.md`(그리고 모든 버전 파일) 안에 있습니다. 프레임워크 선택은 `scope.json`에 있습니다.

**Tier.** Tier 1입니다. 로컬 파일(카탈로그, 대응표, 보고서 모델, 점검 결과)만 읽습니다. 네트워크나 대상에 절대 접근하지 않습니다.

**결과 확인 방법.** 보고서의 프레임워크 섹션을 열어 다음을 확인하십시오. "Alignment indicator, not certification" 레이블이 있는지, 스캔으로 테스트할 수 없는 통제가 `not_assessable`로 표시되는지, 적용 범위 수치에 레이블이 있는지, 매핑이 없는 발견 사항이 있으면 "Findings not mapped to a framework control"(프레임워크 통제에 매핑되지 않은 발견 사항) 목록이 나타나는지 확인합니다.

## 규칙

- 매핑은 Axoltek 자체의 표현으로 된 안내입니다. 결과가 고객, 감사인, 이사회로 갈 때마다 그렇다고 밝히십시오.
- 사용자가 라이선스를 가진 사본이라 하더라도, 표준의 텍스트를 발견 사항, 매핑, 카탈로그, 채팅 답변에 복사하지 마십시오. 대신 통제 ID를 인용하십시오.
- *(reference to be verified)*는 정직하게 다루십시오. ID가 아직 바뀔 수 있다고 사용자에게 알리십시오.
- 공식 의견이 필요하면 공인된 감사인(ISO 27001 인증 기관, SOC 2는 CPA 법인, PCI DSS는 QSA 또는 ASV, 개인 정보 보호법은 개인 정보 전문 변호사)을 안내하십시오.
- 감사인에게 증거를 넘기려면 `auditor-evidence-pack` 스킬을 사용하십시오.
- 평가 데이터 자체에 관한 개인 정보 요청에는 `privacy-dsar-pii-retention` 스킬을 사용하십시오.

자세한 내용: `docs/COMPLIANCE.md`와 `docs/COMPLIANCE-AND-CERTIFICATIONS.md`.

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
<!-- labels:end -->
