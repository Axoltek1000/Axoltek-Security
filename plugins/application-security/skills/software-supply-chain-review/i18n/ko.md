<!-- translation: lang=ko source=plugins/application-security/skills/software-supply-chain-review/SKILL.md source-sha256=1386717a8f78 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 소프트웨어 공급망 검토

기관이 실행하는 코드의 대부분은 다른 사람이 작성했습니다. Log4Shell은 깊숙이 묻힌 전이 의존성 하나가
그것을 가져다 쓰는 모든 서비스에 걸쳐 구조적인 위험이 될 수 있음을 보여 주었습니다. 이 스킬은 기관의
애플리케이션이 실제로 무엇에 의존하는지 목록으로 만들고, 그 구성 요소를 알려진 취약점과 대조하며,
소프트웨어가 어떻게 빌드되는지 검토해, 침해되었거나 패치되지 않은 의존성이 악용되기 전에 찾아냅니다.
이것은 읽기 전용 분석입니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 저장소/산출물/빌드 시스템이 `engagement/scope.md`에
나열되어 있으며, `safety-ruleset`에 따라 작업합니다. SBOM 생성, CVE 대조, 파이프라인 구성 검토는 모두
읽기 전용이며 Tier 1입니다. 여기에는 침투적인 단계가 없습니다. 빌드를 수정하거나 구성 요소를
익스플로잇하는 작업은 이 스킬의 범위 밖입니다(다른 곳에서 Tier 2/3).

## 인벤토리 만들기

1. **SBOM을 생성하십시오.** 애플리케이션/이미지별로 CycloneDX 또는 SPDX 자재 명세서를 만들어, 직접 및
   전이 구성 요소 전체를 버전과 라이선스와 함께 목록으로 확보합니다. 목록에 없는 것은 평가할 수
   없습니다.
2. **알려진 취약점을 대조하십시오.** SBOM을 취약점 데이터베이스와 교차 확인해 CVE가 공개된 구성
   요소를 찾아냅니다. 원시 CVSS가 아니라 CISA KEV, 도달 가능성, 노출로 우선순위를 정하십시오.
3. **전이 의존성의 깊이를 추적하십시오.** 가장 위험한 의존성은 대개 개발자가 직접 고른 적이 없는
   것입니다. 의존성 트리를 그려, 세 단계 아래에서 끌려 들어온 Log4j 같은 구성 요소도 보이고 출처를
   알 수 있게 하십시오.
4. **건강하지 않은 구성 요소를 표시하십시오.** 오래되었거나, 유지 관리되지 않거나, 버려졌거나,
   관리자가 한 명뿐인 패키지, 그리고 타이포스쿼팅과 비슷한 이름은 현재 CVE가 없어도 공급망
   위험입니다.

## 빌드와 파이프라인 무결성 검토

검토 수준에서 SLSA에 비추어 출처를 평가합니다. 검증 가능한 빌드 프로세스가 있는지, 산출물이 신뢰할
수 있고 변조에 강한 파이프라인에서 만들어지는지, 의존성이 고정되고 무결성이 확인되는지, 각 산출물을
소스까지 추적할 수 있는지 확인합니다. 현재 SLSA 수준과 다음 수준까지의 격차를 기록하십시오.

## 도구 (팀이 실행, 예시)

Syft(CycloneDX/SPDX SBOM 생성), Grype와 OWASP Dependency-Check(알려진 취약 구성 요소 대조),
Trivy(SBOM + 취약점 + 구성), OWASP Dependency-Track(지속적인 SBOM 모니터링). 도구, 버전, 권고 피드
날짜를 기록하십시오. 모두 읽기 전용입니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지(구성 요소 +
버전), 어디인지(어떤 앱/이미지/서비스인지, 직접인지 전이인지), 증거(CVE ID와 SBOM 경로, 또는 유지
관리 상태), 비즈니스 영향, 조치 방법(수정된 버전으로 업그레이드, 버려진 패키지 교체, 고정 및 검증),
프레임워크 참조(SLSA 빌드 수준, NTIA/EO 14028 SBOM 최소 요소 지침, CIS Controls v8 (16 Application
Software Security, 2 Software Asset Inventory), NZISM, NIST CSF 2.0)를 포함합니다. 근본 원인별로
중복을 제거하십시오. 서비스 12개에 걸친 취약한 구성 요소 하나는 영향받는 개수가 붙은 하나의 발견
사항입니다.

## 안전장치

- 읽기 전용 분석만 합니다. 목록을 만들고 평가하되, 수정을 "증명"하려고 빌드를 수정하거나 그 자리에서
  업그레이드하지 마십시오.
- SBOM은 구성 요소를 나열합니다. 포함된 비밀 정보를 발견하면 `secrets-and-exposure-scanning`의 문제로
  다루고 마스킹하십시오.
- 분석한 산출물을 `activity-log.md`에 기록하십시오. 범위는 `asset-discovery`에서 가져오고,
  이미지/런타임 문제는 `container-and-kubernetes-security`와 조율하고, 점수는 `risk-scoring`으로
  매기고, `engagement-orchestrator`에 보고하고, 도구는 `tool-installer`로 설치하십시오.

## Axoltek으로 실행하기

**Tier:** Tier 1. OSV-Scanner와 Trivy는 가드를 통해 범위 안의 로컬 폴더와 이미지에 대해 실행되며,
빌드 시스템에는 아무것도 보내지 않습니다. Syft를 이용한 SBOM 생성, Grype 대조, Dependency-Track은
**방법론만 제공합니다.** Axoltek은 이들을 "보안 도구" 카드에 나열하지만 실행하거나 해석하지 않습니다.
SLSA 출처 검토도 방법론만 제공합니다.

**GUI 경로:** 아직 전용 카드는 없습니다. "보안 도구" 카드(`gui.card_tools`, help id `tools`)는
OSV-Scanner, Trivy, Syft, Grype가 설치되어 있는지 보여 줍니다. 스캔은 아래 CLI로 실행하고, 이 부분은
현재 명령줄 전용이라고 사용자에게 알리십시오.

**CLI:** `scope.json` `inScopePaths`에 폴더를(그리고 `inScopeImages`에 이미지를) 나열한 다음:
- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (또는 `-ToolArgs image`, 기존 SBOM 파일에는 `-ToolArgs sbom`).

**결과 저장 위치:** JSON은 `evidence/defensive/osv-scanner/`와 `evidence/defensive/trivy/`, 발견 사항은
`findings/`, 보고서는 `report/posture-report.html`. 증거를 추가한 뒤에는 발견 사항과 보고서를 다시
만드십시오: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` 다음에
`tools/build-report.ps1 -EngagementDir <engagement>`.

**가드로 실행한 도구 결과에 대해 (알려진 빈틈).** 가드는 각 도구의 JSON을
`evidence/defensive/<tool>/` 아래에 저장하지만, 현재 `tools/ConvertTo-Findings.ps1`은 `evidence/`
최상위에서만, 그리고 파일 이름에 도구 이름이 들어 있을 때만 도구 JSON을 읽습니다(예:
`evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`,
`evidence/testssl-host.json`). 이 문제가 고쳐질 때까지는 파일을 한 단계 위로 복사하되 이름에 도구
이름을 유지하고, 그다음 발견 사항과 보고서를 다시 만드십시오. 이렇게 했다는 사실을 사용자에게
알리고 숨기지 마십시오. 이동하지 말고 복사하십시오. `evidence/defensive/<tool>/` 아래의 원본이
매니페스트에 기록된 증거로 남습니다. 복사본과 그 SHA-256(`Get-FileHash`)을 `activity-log.md`에
기록하십시오.

**확인 방법:** OSV-Scanner는 권고당 발견 사항 하나를 만들고(파일당 가장 심각한 30개), Trivy는 Critical과
High 취약점을 발견 사항으로 만들고 나머지는 범위 메모로 나열합니다. 둘 다 도달 가능한 코드가 아니라
선언된 버전을 대조하므로 `candidate`로 시작합니다. 운영 체제 업데이트 누락을 확인됨으로 표시할 수
있는 Axoltek의 로그인 기반 호스트 점검(network-assessment의 `vulnerability-content-and-correlation`
참조)과 혼동하지 마십시오. 이 스킬의 의존성 발견 사항은 그 자체로는 절대 "확인됨"이 아닙니다.

발견 사항을 ISO 27001, SOC 2, PCI DSS, 개인정보 보호법에 대응시키려면 "04 · 산출물 & 경영진 허브"
카드(`gui.card_deliverables`, help id `deliverables`)의 "보고서의 프레임워크"(`wiz.fw_title`, help id
`frameworks`)를 사용하십시오. 감사인을 위해서는 "감사인 증거 패키지"(`wiz.pack_title`, help id
`auditorpack`)를 만들거나, `tools` 폴더에서
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`을
실행합니다. 이 대응은 안내일 뿐이며, 절대 인증이나 준수라고 설명하지 마십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_tools` | Security Tools | 보안 도구 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->
