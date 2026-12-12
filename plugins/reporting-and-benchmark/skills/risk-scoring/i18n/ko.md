<!-- translation: lang=ko source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 위험 점수 산정 (`risk-scoring`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

핵심은 일관성입니다. 같은 약점은 어느 작업 흐름이나 어느 세션에서 발견했든 같은 등급을 받아야 합니다. 모든 발견 사항을 같은 방식으로 점수 매기고 같은 스키마로 기록해야 최종 보고서가 하나의 비교 가능한 목록으로 순위를 매길 수 있습니다.

## 평가 방법: 기술적 심각도 × 업무 맥락

**1. 기술적 심각도 (CVSS로 시작).** 평가마다 **하나의** CVSS 버전으로 취약점 점수를 매기고 어떤 버전인지 기록합니다. 기본은 CVSS v3.1입니다(대부분의 공급업체 권고와 NVD 데이터가 아직 이 버전을 게시합니다). 평가 전체가 v4.0을 사용할 때만 v4.0을 쓰십시오. 같은 벡터라도 숫자가 달라지므로 하나의 등록부에서 버전을 섞지 마십시오. 규칙:

- **벡터 문자열**과 `cvss_version`을 기록합니다. 점수는 공식 FIRST 계산기(또는 이를 재현하는 코드)로 벡터에서 계산하며, 직접 입력하거나 심각도 단어로 추측하지 않습니다.
- 해당 CVE에 공급업체나 NVD 벡터가 있으면 그것을 사용하고 출처를 밝힙니다. 없으면 직접 벡터를 작성하고 확실하지 않은 지표를 설명합니다.
- 벡터를 만들 수 없다면(예: 구성이나 절차의 공백) `cvss: n/a (not scored)`와 `cvss_version: n/a`라고 쓰고, 3단계의 정의로 발견 사항을 평가합니다. 기본값 5.0으로 정하지 마십시오.

기본 점수는 설명 가능한 시작 구간을 줍니다.

| CVSS 기본 점수 | 시작 구간 |
|---|---|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.1–3.9 | Low |

**2. 업무 맥락에 따라 조정** (한 구간 올리거나 내리고, 발견 사항에 근거를 적습니다):

- **노출** — 인터넷에 노출되었거나 모든 직원이 접근할 수 있음 → 올림. 소수만 접근할 수 있는 분리된 관리 VLAN에 격리됨 → 내림.
- **데이터/기능 민감도** — 개인 정보, 재무 시스템, 공식 토지/기록 데이터, 국가적으로 중요한 시스템과 관련됨 → 올림.
- **현재 악용 가능성** — 공개 익스플로잇이 있음, 인증이 필요 없음, CISA Known Exploited Vulnerabilities 카탈로그(KEV)에 있음, 또는 EPSS 확률이 높음 → 올림. KEV 상태, EPSS 점수/백분위, 스냅숏 날짜를 기록하십시오(`threat-intel-and-vuln-prioritisation` 참고). 위협 인텔리전스는 금방 낡습니다.
- **보완 통제** — 구간 분리, MFA, WAF, Zscaler 제로 트러스트 중개, EDR, 이를 잡아낼 모니터링으로 실제로 완화됨 → 내림(통제가 무엇인지, 그리고 실제로 적용되는지 어떻게 확인했는지 적으십시오).
- **공격 경로 연결** — Critical 공격 경로의 중간 고리 역할을 하는 Medium은 상호 참조와 함께 그 경로의 심각도로 보고합니다.

**3. 정의와 대조하여 점검:**

- **Critical** — 아주 쉽게 악용할 수 있고 영향이 크며 도메인/테넌트/데이터 장악으로 이어질 가능성이 높음. 지금 수정(긴급 변경).
- **High** — 심각하며 적당한 노력이나 조건으로 악용 가능. 며칠 안에 수정.
- **Medium** — 실제 약점이지만 연결 고리나 조건이 필요함. 몇 주 안에 수정.
- **Low** — 경미함 / 심층 방어 / 강화. 기회가 될 때 수정.
- **Info** — 직접적인 위험 없음. 참고용으로 기록.

**4. SSVC 방식으로 대응 결정** (CVE 기반 발견 사항): 악용 상태(활발함 / PoC / 없음), 노출, 임무 영향을 결합하여 `ssvc_decision`을 **Act**, **Attend**, **Track\***, **Track** 중 하나로 정합니다(결정하지 않았다면 `not assessed`라고 씁니다). 결정은 개선 일정을 이끌고, 심각도 구간은 순위를 정합니다. `ssvc` 키를 쓰는 이전 발견 사항도 `build-report.ps1`이 여전히 읽지만(이전 별칭), 새 발견 사항에는 `ssvc_decision`을 쓰십시오.

최종 심각도가 CVSS 시작 구간과 다르면, 그렇게 바꾼 업무 맥락 요소를 밝힌 근거를 글로 적어야 합니다. 이를 `severity_rationale`(한 줄)에 넣으면 보고서가 위험 맥락 옆에 표시합니다.

## 발견 사항 스키마 (`engagement/findings/`에 발견 사항당 파일 하나)

`tools/ConvertTo-Findings.ps1`이 작성하고 `tools/build-report.ps1`이 표시하는 `tools/templates/finding.template.md`와 같은 계약입니다. 키 이름을 정확히 그대로 사용하십시오. 보고서가 모르는 키는 표시되지 않습니다. 각 값은 한 줄에 둡니다.

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

스키마의 키와 값은 영어 그대로 둡니다. 설명 텍스트(`description`, `business_impact`, `remediation` 등)는 보고서 언어로 작성해도 됩니다.

### 확인됨과 잠재적 (자격 증명 기반 점검)

약점이 존재한다고 얼마나 확신하는지는 그것이 얼마나 심각한지와 별개입니다. 둘 다 유지하십시오.

- **potential**(잠재적): 네트워크에서 본 버전 배너로 일치시킨 것입니다(`nvd-banner`). 백포트와 공급업체 패치 때문에 배너가 틀리는 경우가 많으므로 "가능성 있음"으로 취급하십시오.
- **likely (credentialed version)**(가능성 높음, 자격 증명 기반 버전): 로그인으로 정확한 설치 버전을 읽었지만 권고 데이터로는 확실히 말할 수 없는 경우입니다.
- **confirmed (credentialed)**(확인됨, 자격 증명 기반): 권위 있는 출처(Microsoft 업데이트 데이터, OSV를 통한 배포판 패키지 권고, endoflife.date, 강화 규칙)와 설치된 버전이 일치합니다.

자격 증명 기반 수집(로그인을 사용하는 WinRM 또는 SSH)은 **Tier 2**입니다. 서명된 승인, 첫 접속 전에 GUI에서 승인한 SSH 호스트 키, 그리고 사용자가 GUI나 자신의 컴퓨터의 환경 변수에만 입력하는 로그인 정보가 필요합니다(Linux는 비밀번호가 아니라 SSH 키를 사용). 채팅에서 사용자에게 비밀번호, 키, 토큰을 요청하지 마십시오.

자격 증명 기반 점검이 잠재적 발견 사항을 확인하면, 보고서는 둘을 하나의 발견 사항으로 병합합니다. 권위 있는 데이터가 수정 사항이 이미 설치되었음을 보여 주면, 잠재적 발견 사항은 배제되고 출처와 데이터 날짜와 함께 따로 나열됩니다. 발견 사항이 확인되었다고 심각도를 올리지 말고, 잠재적일 뿐이라고 내리지도 마십시오. 신뢰도는 표현과 재테스트의 긴급성을 바꿀 뿐 CVSS 벡터를 바꾸지 않습니다.

**아직 공급업체 수정이 없는** 패키지 수정 누락도 발견 사항입니다(가장 심각한 CVE로 평가하고, 개선 조치는 완화와 모니터링입니다).

### 피드의 최신성

KEV, EPSS, Microsoft 업데이트 데이터, OSV 권고, endoflife.date는 스냅숏입니다. `kev`와 `epss`에는 항상 스냅숏 날짜를 쓰고, 보고서를 만들 때 데이터가 얼마나 오래되었는지 말하십시오. 며칠 이상 지난 데이터의 KEV 상태는 틀릴 수 있습니다. "no (not in KEV)"에 의존하기 전에 데이터를 새로 고치십시오.

## 규칙

- 상태를 정직하게 유지하십시오. **candidate** = 분석가 검증을 기다리는 도구의 원시 신호나 휴리스틱, **validated** = 결정론적인 읽기 전용 관찰, **confirmed** = 분석가가 확인하고 악용/관찰 경로를 설명함. 자동화는 `candidate`나 `validated`만 기록하며, `confirmed`는 분석가만 기록합니다. 심각도를 올리려고 발견 사항의 상태를 올리지 마십시오. 자동 스캐너 탐지, 휴리스틱, 증거에 "unconfirmed"로 표시된 모든 것은 `candidate`로 시작합니다. 합성/데모 데이터(`synthetic: true`)는 실제 보고서에서 절대 발견 사항이 되지 않습니다.
- 모든 Critical/High에는 증거와 담당자가 바로 실행할 수 있는 구체적인 개선 조치가 필요합니다. 팀이 조치할 수 없는 발견 사항은 절반짜리 발견 사항일 뿐입니다.
- 중복을 제거하십시오. 40개 호스트에 걸친 같은 근본 원인은 40개의 발견 사항이 아니라 영향 개수가 표시된 하나의 발견 사항입니다. 중복 제거 때문에 어떤 호스트도 개선 대상에서 빠지지 않도록, 영향받는 모든 자산을 나열하십시오(또는 전체 목록을 가리키며 개수를 세십시오).

## Axoltek으로 실행하기

- **GUI:** 점수 산정은 실행(`gui.btn_run`, "보안 평가 실행", 도움말 ID `run.controls`) 중에 자동으로 이루어집니다. `wiz.cw_vuln_title` "이 컴퓨터의 취약점 데이터" 섹션(도움말 ID `vulndata`)에서 취약점 데이터를 최신으로 유지하십시오. 자격 증명 기반 결과는 `wiz.cw_res_title` "자격 증명 기반 점검 결과"(도움말 ID `cred.results`) 아래에 나타납니다. 점수가 매겨진 목록은 `gui.card_deliverables` 카드(도움말 ID `deliverables`)에서 읽습니다.
- **CLI** (PowerShell, 저장소 루트에서, `$env:PYTHONPATH = 'tools'` 설정 후):

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  CVSS 도우미는 `(base score, severity, impact, exploitability)`를 출력합니다. 예: `(9.8, 'Critical', 5.87, 3.89)`.
- **결과 위치:** `findings/`의 발견 사항 파일(발견 사항당 하나), `report/report-model.json`의 보강된 사실(`in_cisa_kev`, `epss_score`, `epss_percentile`, `confidence_badge`, `disproved_findings`), 그리고 `lifecycle/triage.json`의 분석가 상태, SLA 기한, 수정 소요 시간.
- **Tier:** 점수 산정 자체에는 필요 없습니다(파일만 읽음). *confirmed* 발견 사항의 근거가 되는 자격 증명 기반 증거는 Tier 2에서 수집되었습니다.
- **결과 확인:** `report/report-model.json`의 모든 Critical/High에 증거와 개선 조치가 있고, `kev`와 `epss`에 스냅숏 날짜가 있으며, `confidence: potential`인 발견 사항이 확인된 것으로 설명되지 않고, `lifecycle.store metrics`가 예상한 기한 초과 건수를 보여 주는지 확인하십시오.

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | 이 컴퓨터의 취약점 데이터 |
| `help.vulndata.title` | Vulnerability data | 취약점 데이터 |
| `wiz.cw_res_title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `help.cred.results.title` | Credentialed results | 자격 증명 기반 점검 결과 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
<!-- labels:end -->
