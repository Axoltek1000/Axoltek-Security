<!-- translation: lang=ko source=plugins/ai-adversary-defense/skills/ai-governance-admin-pack/SKILL.md source-sha256=d53018a57df9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# AI 거버넌스 관리자 패키지 (`ai-governance-admin-pack`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

작성용 템플릿은 `docs/templates/`에 있습니다(색인: `docs/templates/ADMIN-PACK.md`). 이 스킬은 사용자가 템플릿을 고르고, 상황에 맞게 고치고, 진행 상황을 추적하도록 돕습니다. 문서만 작성하며 시스템은 절대 바꾸지 않습니다.

## 규칙

- **인증이 아니라 정합성입니다.** 여러분이 만드는 모든 문서와 대응표(crosswalk)에 이를 밝혀야 합니다. 사용자에게 "준수한다"거나 "인증되었다"고 절대 말하지 마십시오.
- 템플릿은 쉬운 말로 된 출발점입니다. 채택하기 전에 법무 / 개인 정보 / 인사 검토를 권하고, 규제 기관과 고객 통지에 대해서는 반드시 그렇게 말하십시오.
- 자리 표시자(`[[...]]`)는 사용자가 알려 준 사실로만 채우십시오. 모르는 것은 자리 표시자로 남기고 끝에 목록으로 정리하십시오. 이름, 숫자, 기한을 지어내지 마십시오.
- 통지 기한은 법적 의무입니다. 침해 통지 기한 템플릿을 안내하고, 법률 자문으로 확인하라고 사용자에게 말하십시오.

## 조직 프로필에 따른 템플릿 선택

`tools/axoltek/profiles.py`(`get_profile(id)["adminPack"]`)를 사용합니다.

| 프로필 | 시작할 템플릿 |
|---|---|
| home | AI 허용 사용, 비밀 정보, 딥페이크 대비 회신 전화 |
| small-office | + MSP/RMM 접근, ClickFix 점검표 |
| smb, msp, enterprise, regulated | 전체 패키지: `policies/`, `tabletops/`, `comms/` |

## 공백을 문서에 대응시키기

| 발견 사항 / 공백 | 템플릿 |
|---|---|
| 와일드카드 MCP 도구, 버전이 고정되지 않은 MCP 서버, 저장소 안의 에이전트 훅 (C14) | `policies/ai-agent-mcp-governance.md`, 도상 훈련 3 |
| 유출된 AI 또는 클라우드 키, 지출 한도 없음 (C13) | `policies/secrets-and-api-key-management.md`, 도상 훈련 2 |
| KEV / 경계 장비의 느린 패치 (C02, C03) | `policies/vulnerability-sla-policy.md`, `policies/poc-handling-policy.md`, 도상 훈련 4 |
| 피싱에 강한 MFA가 없는 관리자 (C06, C08) | `policies/privileged-access.md`, 도상 훈련 1 |
| 전화한 사람의 말만 듣고 하는 헬프데스크 재설정, 딥페이크 위험 (C15) | `comms/helpdesk-identity-verification.md`, `comms/deepfake-callback-protocol.md`, 도상 훈련 5 |
| ClickFix / 명령 붙여넣기 유도 (C15) | `comms/clickfix-endpoint-controls-checklist.md` |
| 제한 없는 서버 외부 통신, 알 수 없는 프로세스의 AI API 사용 (C10, C12) | `policies/egress-policy.md` |
| 제3자 / RMM 접근 (C06) | `policies/msp-rmm-third-party-access.md` |
| 접근 가능하고 테스트되지 않은 백업 (C19) | 도상 훈련 6 |
| 취약점 신고 창구 없음 | `policies/vulnerability-disclosure-policy.md`, `policies/security.txt.sample` |
| 느린 격리 시간 (C16) | 도상 훈련 1과 `tabletops/README.md` 채점 |

## 통제 대응표

`tools/axoltek/governance/crosswalk.py`를 사용합니다: `controls_for_counter("C14")`, `controls_for_check("F-INJECTION-PROBE")`, `build_ai_compliance_rows(report_model)`. 카탈로그는 `data/controls/`에 있으며, 각 통제에는 `confidence`(`high`, `medium`, `unverified`)가 있습니다. `medium`과 `unverified` 매핑은 그 레이블과 함께 표시하십시오.

## 도상 훈련 진행

`docs/templates/tabletops/README.md`를 따르십시오: RACI, 상황 주입 시점, 0-2 채점, 탐지 / 결정 / 격리까지 걸린 시간. 도상 훈련은 토론만 하며 운영 중인 시스템은 절대 건드리지 않습니다.

## 프레임워크와 감사인 증거 패키지

AI 거버넌스 카탈로그(NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, OWASP Agentic Threats, MITRE ATLAS, Google SAIF, NZ PSR)는 `build_ai_compliance_rows`를 통해 보고서의 AI 준수 행에 반영됩니다. NZ PSR을 제외하면 이들은 보고서 프레임워크 공백 보기의 키가 **아닙니다**. 공백 보기에서는 일반 프레임워크만 고를 수 있습니다(예: ISO-27001-2022, SOC2-TSC, PCI-DSS-4.0.1, NIST-CSF-2.0, NZ-PSR, GDPR). 사용자가 "ISO 42001 공백 보기"를 요청하면 이를 설명하고, 대신 AI 준수 행과 해당 정책 템플릿을 제안하십시오.

감사인이 증거를 요청하면 사용자에게 감사인 증거 패키지를 안내하십시오. 패키지에는 범위와 허가 기록, 점검 수행 방법, 선택한 프레임워크에 매핑된 발견 사항, 나중의 변경을 탐지할 수 있는 증거 파일 지문이 들어 있습니다. 변조 여부를 알 수 있는 인계 자료이며, **감사 의견이나 인증이 아닙니다**. 증거 파일(개인 정보가 들어 있을 수 있음)은 기본적으로 제외됩니다. 감사인이 필요로 하고 사용자가 공유할 수 있는 경우에만 `--include-evidence`로(허가 문서는 `--include-authorization-doc`로) 추가하십시오.

## Axoltek으로 실행하기

**Tier:** Tier 1입니다. 템플릿을 고르고 채우는 일과 도상 훈련은 운영 중인 시스템을 절대 건드리지 않습니다. 템플릿을 대신 채워 주는 GUI 카드는 없습니다. 그 부분은 **방법론만 제공하며 내장 자동화는 없습니다**(템플릿은 `docs/templates/`에 있습니다).

**GUI 경로** (`tools/easy-run.ps1`로 GUI를 시작합니다):

| 내용 | 카드 > 레이블 | 도움말 ID (`data-help`) |
|---|---|---|
| 조직 프로필 (어떤 템플릿으로 시작할지 결정) | AI 공격자 방어 > 조직 프로필 | `aad.profile` |
| 보고서가 발견 사항을 매핑할 프레임워크 | 04 · 산출물 & 경영진 허브 > 보고서의 프레임워크 | `frameworks` |
| 감사인 패키지 만들기 | 04 · 산출물 & 경영진 허브 > 보고서의 프레임워크 > 감사인 증거 패키지 | `auditorpack` |
| 이사회용과 규제 기관용 보고서 버전 | AI 공격자 방어 > 대상 독자별 보고서 버전 | `aad.variants` |

**CLI** (저장소 루트에서, PowerShell에서는 `$env:PYTHONPATH='tools'`, bash에서는 `PYTHONPATH=tools` 설정 후):

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings`는 사람이 검토할 후보 매핑을 제안할 뿐이며, 점검 매핑을 스스로 바꾸지 않습니다.

**결과 위치:** 채운 문서는 사용자가 정책을 보관하는 곳에 둡니다(정책은 평가보다 오래 남으므로 평가 폴더 밖의 폴더를 권하십시오). AI 준수 행은 `report/posture-report.html`에, 패키지는 `report/auditor-evidence-pack.zip`에, 프로필 선택은 평가 폴더의 `org-profile.json`에 있습니다(`scope.json`에는 절대 넣지 않음).

**확인 방법:** 채운 각 문서에서 남아 있는 `[[...]]` 자리 표시자를 찾아 사용자에게 목록으로 알려 주십시오. 보고서에서 모든 `medium` 또는 `unverified` 매핑에 그 레이블이 붙어 있는지 확인하십시오. 템플릿과 대응표 테스트는 `python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`로 실행합니다.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
<!-- labels:end -->
