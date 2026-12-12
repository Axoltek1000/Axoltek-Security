<!-- translation: lang=ko source=plugins/application-security/skills/secrets-and-exposure-scanning/SKILL.md source-sha256=fc4147f7ca04 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 비밀 정보와 노출 스캔

커밋된 AWS 키나 데이터베이스 비밀번호 하나만으로도 다른 모든 통제 항목이 무력해질 수 있습니다. 비밀
정보는 git 기록, 잊힌 구성 파일, CI 로그, 컨테이너 레이어에 새어 들어가며, 눈에 보이는 파일을
"고친" 뒤에도 오래 남습니다. 이 스킬은 기관 자체의 저장소와 저장 공간을 훑어 비밀 정보를 찾아, 다른
누군가가 사용하기 전에 교체할 수 있게 합니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 저장소/공유/레지스트리/CI 시스템이
`engagement/scope.md`에 나열되어 있으며, `safety-ruleset`에 따라 작업합니다. 소유한 코드, 공유,
이미지를 스캔하는 것은 Tier 1이며 자율입니다. 발견한 자격 증명이 유효한지 검증하는 것(그 자격 증명을
사용한 호출을 하는 것)은 Tier 2(사람의 승인)입니다. 최소한의 유효성 확인을 넘어 발견한 자격 증명으로
데이터에 접근하거나 데이터를 옮기는 것은 모든 Tier에서 금지입니다.

## 원본 스캔

1. **HEAD만이 아니라 기록을 스캔하십시오.** 현재 파일에서 제거된 비밀 정보도 git 기록에 남아 있으며,
   교체하기 전까지는 여전히 유효합니다. 전체 기록과 모든 브랜치를 스캔하십시오. 파일 공유, 구성
   저장소, IaC, CI/CD 변수와 로그, 컨테이너 이미지도 다룹니다.
2. **패턴 일치보다 검증된 결과를 우선하십시오.** 엔트로피와 정규식 결과는 잡음이 많습니다. 비밀
   정보가 유효한지 검증하는 도구를 우선해, 만료되었거나 예시인 값보다 실제 노출을 앞에 두십시오.
3. **피해 범위로 분류하십시오.** 운영 클라우드 키, 도메인 서비스 계정, 서명 키는 오래된 개발 토큰보다
   우선합니다. 비밀 정보가 어디에 대한 접근을 주는지, 아직 유효한지 기록하십시오.

## 도구 (팀이 실행, 예시)

TruffleHog(기록을 스캔하고 제공업체에 대해 유효한 자격 증명을 검증), Gitleaks(기록 전체에서 빠른
패턴 + 엔트로피 탐지), 비밀 모드의 Trivy(저장소, 파일 시스템, 컨테이너 이미지). 도구, 버전, 규칙 세트
날짜를 기록하십시오. 이미지 발견 사항은 `container-and-kubernetes-security`로 넘기십시오.

## 발견한 비밀 정보 다루기

`safety-ruleset`에 따라: 메모와 보고서의 모든 비밀 정보를 마스킹하고(예: `AKIA****`, 마지막 네
자리만), 전체 비밀 정보를 어디에도 절대 붙여 넣지 말고, 값이 아니라 위치와 유형으로 발견 사항을
증명하십시오. 유효성 확인은 Tier 2이며 최소한이어야 합니다. 자격 증명을 사용한 메타데이터/ID 호출 한 번, 그
이상은 안 됩니다. 활성 상태의 유효한 운영 키는 보고서를 기다리지 말고 즉시 평가 책임자에게 알려 별도
경로로 교체하게 하십시오.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지(비밀 정보
유형, 마스킹), 어디인지(저장소 + 경로 + 커밋, 또는 공유/이미지), 증거(탐지기 이름, 검증됨/검증되지
않음, 마스킹된 일치), 비즈니스 영향(무엇을 열 수 있는지), 조치 방법(먼저 자격 증명을 교체한 다음
기록을 정리하고 비밀 관리자로 옮김), 프레임워크 참조(CIS Controls v8 (3 Data Protection, 5 Account
Management, 6 Access Control), NZISM 키/자격 증명 관리, NIST CSF 2.0 Protect)를 포함합니다. 근본
원인별로 중복을 제거하십시오. 교체한 키는 무효화된 뒤에만 종료됩니다.

## 안전장치

- 해결책은 삭제가 아니라 교체입니다. 파일을 지워도 기록과 유효한 접근은 그대로 남습니다.
- 유효한 비밀 정보를 평문으로 저장하거나, 붙여 넣거나, 전송하지 마십시오. 모든 산출물에서
  마스킹하십시오. 유효성 검증은 Tier 2이며, 그 이상은 금지입니다.
- 스캔한 모든 원본을 `activity-log.md`에 기록하십시오. 범위는 `asset-discovery`에서 가져오고, 점수는
  `risk-scoring`으로 매기고, `engagement-orchestrator`에 보고하고, 도구는 `tool-installer`로
  설치하십시오.

## Axoltek으로 실행하기

**Tier:** 범위 안의 폴더와 저장소를 gitleaks, trufflehog, Trivy(비밀 모드)로 스캔하는 것은 가드를 통한
Tier 1입니다. 가드는 trufflehog에 `--no-verification`을 추가해 실시간 비밀 확인을 끕니다. 발견한 비밀
정보가 아직 유효한지 확인하려면 세 가지가 모두 필요합니다: Tier 2, `scope.json`의
`liveSecretVerification.enabled = true`, 그리고 정확한 명령에 묶인 승인. 사용자에게 이 채팅에서 비밀
정보나 비밀번호를 입력하거나 공유하라고 절대 요청하지 마십시오. 마스킹된 값과 발견 위치만
보고하십시오.

**GUI 경로:** 아직 비밀 스캔용 GUI 카드는 없습니다. GUI는 일반 평가만 실행합니다("보안 평가 실행",
`gui.btn_run`, help id `run.controls`). 아래 CLI를 사용하고, 이 부분은 현재 명령줄 전용이라고 사용자에게
분명히 알리십시오.

**CLI:** 스캔해도 되는 폴더를 `scope.json`의 `inScopePaths`에 나열합니다(로컬 경로만 가능하며, URL과
네트워크 공유는 거부됨). 그다음 가드를 통해 실행합니다.
- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (가드가 `--redact`와 JSON 출력을 추가함).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (trufflehog는 JSON 줄을 콘솔에 쓰므로, `-OutputFile`로 발견 사항 단계가 읽는 위치에 둡니다. 가드는
  `Raw`와 `RawV2` 비밀 필드를 비웁니다).
- 파일에는 `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`,
  또는 `inScopeImages`에 나열된 이미지에는 `-ToolArgs image`.

**결과 저장 위치:** gitleaks와 Trivy JSON은 `evidence/defensive/<tool>/`, trufflehog 파일은
`-OutputFile`이 가리키는 위치. 모든 실행은 `activity-log.md`와 해시 체인
`evidence/evidence-manifest.jsonl`에 기록됩니다. 발견 사항에는 규칙이나 탐지기, 파일, 줄만 기록되며,
비밀 값은 절대 저장되지 않습니다. 증거를 추가한 뒤에는 발견 사항과 보고서를 다시 만드십시오:
`tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` 다음에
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

**확인 방법:** 각 비밀 정보 발견 사항에는 도구, 규칙, 위치가 명시되고, 도구가 유효하다고 보고했는지
적혀 있습니다. 발견 사항은 자격 증명이 교체되고 이전 값이 더 이상 동작하지 않을 때까지 열린
상태로 남습니다. 파일 삭제는 해결책이 아닙니다. 유효한 운영 자격 증명은 보고서와 별도로 즉시 평가
책임자에게 알리십시오.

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
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->
