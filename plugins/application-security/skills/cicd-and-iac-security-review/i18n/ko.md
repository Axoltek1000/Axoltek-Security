<!-- translation: lang=ko source=plugins/application-security/skills/cicd-and-iac-security-review/SKILL.md source-sha256=129b9f7eea06 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# CI/CD 파이프라인, IaC 및 개발자 환경 보안 검토

오늘날의 공격자는 엔지니어링 파이프라인과 개발자 워크스테이션을 노립니다. 침해된 GitHub Action 하나,
오염된 Terraform 상태 파일 하나, 도난당한 `.kube/config` 토큰 하나만으로 운영 클라우드 인프라 전체에
대한 관리자 권한을 얻을 수 있기 때문입니다.

**사전 조건:** `scope-and-authorization`을 통과했고 `safety-ruleset`에 따라 작업합니다.

## Tier 1 — 자율 읽기 전용 파이프라인, IaC 및 워크스테이션 감사
1. **CI/CD 워크플로와 파이프라인 상태 (OWASP CI/CD Top 10):**
   - `.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml`, `Jenkinsfile` 정의를
     검사합니다.
   - 신뢰할 수 없는 포크 코드를 체크아웃하는(`actions/checkout`에 PR head ref 사용)
     `pull_request_target` 워크플로, 또는 신뢰할 수 없는 입력을 `run:` 셸 블록에 바로 전달하는
     워크플로(명령 주입)를 표시합니다.
   - 변경 불가능한 40자 전체 커밋 SHA 대신 변경 가능한 태그(`@main`, `@v3`)에 고정된 타사 GitHub
     Actions를 표시합니다.
   - 워크플로의 `permissions:` 블록이 최소 권한을 강제하는지 확인합니다(모든 쓰기 권한을 가진
     `GITHUB_TOKEN`이 아니라 기본값 `contents: read`).
   - 자체 호스팅 러너를 감사합니다. 공개 저장소와 비공개 저장소가 함께 쓰는 지속형 자체 호스팅
     러너를 표시합니다.
2. **코드형 인프라(IaC) 정적 상태 (`trivy config` / `checkov` / `semgrep`):**
   - Terraform(`.tf`), Bicep, ARM, CloudFormation, Dockerfile, Kubernetes YAML 매니페스트에서 공개
     스토리지 버킷, 와일드카드 IAM 정책, 암호화되지 않은 디스크, 누락된 네트워크 정책, `root`로
     실행되는 컨테이너(`privileged: true`)를 스캔합니다.
   - Terraform 상태 백엔드(`terraform.tfstate`)가 상태 잠금이 있는 암호화된 원격 저장소에 있고,
     Git에 커밋되거나 일반 개발자가 읽을 수 없는지 확인합니다.
3. **개발자 엔드포인트의 자격 증명 관리 상태:**
   - 로컬 개발자 환경 상태를 감사합니다(읽기 전용 메타데이터 점검). `~/.aws/credentials`,
     `~/.azure/`, `~/.config/gcloud/`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, `.env` 파일에 평문으로
     저장된 자격 증명, 또는 암호화되지 않은 SSH 개인 키(암호 문구 없는 `id_rsa`, `id_ed25519`)를
     탐지합니다.

## Tier 2 — 운영자가 승인한 파이프라인 검증
`approvals.json`에 운영자의 명시적 승인이 필요합니다.
1. **브랜치 보호와 비밀 마스킹 확인:**
   - 저장소 API 설정을 (읽기 전용 토큰으로) 조회해, 운영 배포 브랜치에 필수 풀 리퀘스트 검토, 서명된
     커밋, 상태 점검, 환경 승인 관문이 있는지 확인합니다.

## Tier 3 — 엄격히 제한된 파이프라인 텔레메트리 및 카나리 확인
관리자 + CISO의 이중 서명, SOC 통지, 변경 기간이 필요합니다.
1. **카나리 비밀과 CI/CD 허니토큰 확인:**
   - 격리된 테스트 워크플로에서 무해한 카나리 토큰 읽기를 일으켜, SIEM/GitGuardian/Defender 경보가
     SLA 안에 울리는지 확인합니다.

## 프레임워크 참조
- **OWASP Top 10 CI/CD Security Risks:** CICD-SEC-1 (Insufficient Flow Control), CICD-SEC-2 (Inadequate Identity & Access Management), CICD-SEC-4 (Poisoned Pipeline Execution - PPE), CICD-SEC-6 (Insufficient Credential Hygiene), CICD-SEC-8 (Ungoverned Usage of 3rd Party Services)
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 & NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## Axoltek으로 실행하기

**Tier:** 정적 읽기는 Tier 1입니다. 두 가지가 자동화되어 있습니다.
1. AI 에이전트 구성 스캐너가 저장소에서 위험한 에이전트 및 편집기 설정을 읽습니다(예:
   `.claude/settings*.json`, MCP 구성, `.vscode/tasks.json`, `.github/copilot*`, devcontainer와
   compose 파일). 파일을 해석만 하며, 읽은 내용을 절대 실행하지 않습니다.
2. Trivy `config` 모드가 가드를 통해 Terraform, CloudFormation, Dockerfile, Kubernetes YAML, Helm을
   점검합니다.

워크플로 검토(`pull_request_target`, 고정되지 않은 액션, `permissions:`), Checkov, Semgrep, 브랜치 보호
점검은 **방법론만 제공합니다.** `T2-APPSEC-SCAN-01`은 nuclei 웹 결과를 보고하며 파이프라인을 검토하지
않습니다. `T3-APPSEC-CANARY-01`은 `deception/`에 허니토큰을 계획만 합니다. 운영자가 이를 심고 SOC
결과를 기록할 때까지 `NOT_EXECUTED`로 남습니다.

**GUI 경로:** 아직 저장소 스캔용 카드는 없습니다. 에이전트 구성 스캔은 `scope.json`의
`aiConfigScan.paths`에 폴더가 나열되어 있거나 이 컴퓨터가 범위에 있을 때 일반 평가("보안 평가 실행",
`gui.btn_run`, help id `run.controls`) 중에 실행됩니다. 스캔은 `aiConfigScan.paths`에 나열된 폴더를
읽습니다. 또한 `aiConfigScan.userProfile`이 `true`이거나, 이 설정이 없고 이 컴퓨터 자체가 범위에
있으면 이 컴퓨터의 사용자별 에이전트 구성도 읽습니다. 건너뛰려면 `aiConfigScan.userProfile`을
`false`로 설정하십시오. 그 밖의 경우에는 CLI를 사용하십시오.

**CLI** (Python은 `tools` 폴더에서 실행):
- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>`
  (저장소마다 `--path`를 반복하고, 이 컴퓨터의 사용자별 에이전트 구성도 읽으려면 `--user-profile`
  추가).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (폴더는 `inScopePaths`에 나열되어 있어야 함).

**결과 저장 위치:** 에이전트 구성 스캔은 `findings/ai-config-scan.json`(평문 자격 증명은 키 이름과
짧은 지문으로만 나타남), Trivy JSON은 `evidence/defensive/trivy/`, 보고서는
`report/posture-report.html`. 증거를 추가한 뒤에는 발견 사항과 보고서를 다시 만드십시오:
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

**확인 방법:** `findings/ai-config-scan.json`을 여십시오. 각 항목에는 경로, 문제, 짧게 가려진 증거
줄이 있습니다. 나열되지 않은 폴더는 스캔되지 않았으며, 실행 로그에 "not assessed"라고 표시됩니다.
전체를 다 확인한 것처럼 말하지 말고 이 사실을 전달하십시오.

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
