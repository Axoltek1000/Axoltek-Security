<!-- translation: lang=ko source=plugins/application-security/skills/container-and-kubernetes-security/SKILL.md source-sha256=e747d3bd4405 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 컨테이너 및 Kubernetes 보안

클라우드 보안 상태 검토는 컨트롤 플레인에서 멈춥니다. 컨테이너와 Kubernetes 계층은 기관의 워크로드가
실제로 실행되는 곳이며, 나름의 방식으로 실패합니다. 특권 파드, 와일드카드 RBAC 역할, 분리되지 않은
파드 네트워크, 이미지에 박힌 비밀 정보가 그 예입니다. 이 스킬은 기관이 소유한 이미지와 클러스터를
공인된 벤치마크에 비추어 검토해, 공격자가 이를 통해 피벗하기 전에 런타임 빈틈을 찾아냅니다. 이것은
클러스터에 대한 공격이 아니라 읽기 전용 검토입니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 레지스트리/클러스터/네임스페이스가
`engagement/scope.md`에 나열되어 있으며, `safety-ruleset`에 따라 작업합니다. 최소 권한 감사 계정으로
하는 읽기 전용 검토(이미지 스캔, 클러스터 개체의 `get`/`list`, 벤치마크 점검)는 Tier 1이며
자율입니다. 테스트 워크로드 배포, 리소스 변경, 잘못된 구성의 익스플로잇은 Tier 2(사람의 승인)입니다.
DoS, 파괴적인 작업, 데이터 유출은 모든 Tier에서 금지입니다.

## 이미지 검토

1. **취약점과 잘못된 구성.** 이미지에서 OS/라이브러리 CVE와 나쁜 관행(root로 실행, 고정된 다이제스트
   없음, 지나치게 큰 기본 이미지, 포함된 비밀 정보)을 스캔합니다. 의존성 심층 검토는
   `software-supply-chain-review`로 넘기십시오.
2. **IaC.** Dockerfile, Kubernetes 매니페스트, Helm 차트를 코드로 검토합니다: 최소 권한
   `securityContext`, 제거된 capability, 읽기 전용 루트 파일 시스템, 리소스 제한.

## 클러스터 검토

1. **RBAC 최소 권한.** 역할/바인딩에서 와일드카드 동사나 리소스, 무분별하게 퍼진 `cluster-admin`,
   필요 이상의 권한을 가진 서비스 계정을 열거합니다.
2. **위험한 파드 상태.** `privileged` 컨테이너, `hostPath`, `hostNetwork`/`hostPID`, 권한 상승 허용을
   표시하고, Pod Security Standards / 승인 제어로 강제합니다.
3. **네트워크 정책.** 모든 곳에 도달할 수 있는 평면 파드 네트워크가 아니라, 네임스페이스 사이에 기본
   거부가 적용되어 있는지 확인합니다.
4. **비밀 정보와 승인 제어.** 비밀 정보가 어떻게 저장되고 마운트되는지(외부 비밀 관리자인지 일반
   Kubernetes Secret인지), etcd 암호화, 그리고 승인 컨트롤러(예: OPA/Gatekeeper, Kyverno)가 정책을
   강제하는지 확인합니다.

## 도구 (팀이 실행, 읽기 전용, 예시)

Trivy(이미지, IaC, Kubernetes, KBOM, 비밀 스캔. 지원이 중단된 kube-hunter를 대체), kube-bench(CIS
Kubernetes Benchmark 점검), Falco(모니터링 용도의 런타임 탐지). 도구, 버전, 벤치마크 버전을
기록하십시오. CIS Kubernetes 및 CIS Docker Benchmark와 NSA/CISA Kubernetes Hardening Guide에 비추어
평가합니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 클러스터/네임스페이스/이미지), 증거(매니페스트 경로 또는 `kubectl`/API 읽기 + 실패한
벤치마크 점검), 비즈니스 영향, 조치 방법(구체적인 매니페스트, RBAC, 정책 변경), 프레임워크 참조(CIS
Kubernetes/Docker Benchmark 통제 ID, NSA/CISA Kubernetes Hardening Guide, CIS Controls v8 (4 Secure
Configuration, 6 Access Control), NZISM, NIST CSF 2.0)를 포함합니다. 근본 원인별로 중복을
제거하고(파드 30개에 걸친 잘못된 기본 이미지 하나는 영향받는 개수가 붙은 하나의 발견 사항), 검증되지
않은 결과는 확인될 때까지 `candidate`(그럴듯함)로 표시하십시오.

## 안전장치

- 기본적으로 읽기 전용입니다. 영향을 보여 주려고 증명용 파드를 배포하거나, RBAC를 바꾸거나, 잘못된
  구성을 익스플로잇하지 마십시오. Tier 2를 위해 멈추고 읽기 전용 증명을 우선하십시오.
- 노출을 증명하려고 컨테이너나 볼륨에서 실제 데이터를 복사해 내지 마십시오(금지). 구성으로
  설명하십시오.
- 발견한 비밀 정보는 마스킹하고 `secrets-and-exposure-scanning`으로 넘기십시오. 감사 자격 증명은
  `safety-ruleset`에 따라 다루고 절대 붙여 넣지 마십시오.
- 접촉한 모든 클러스터/레지스트리를 `activity-log.md`에 기록하십시오. 주변 클라우드 컨트롤 플레인은
  `cloud-posture-review`와 연결하고, 점수는 `risk-scoring`으로 매기고, `engagement-orchestrator`에
  보고하고, 도구는 `tool-installer`로 설치하십시오.

## Axoltek으로 실행하기

**Tier:** 범위 안의 이미지와 IaC 폴더를 Trivy로 스캔하는 것은 가드를 통한 Tier 1입니다.
`T2-K8S-BENCH-01`은 Tier 2 작업이지만 아직 벤치마크를 실행하지 않습니다. kubescape나 Trivy가
설치되어 있는지만 기록하고 `TOOL_MISSING` 또는 `NOT_EXECUTED`를 기록하며, 통과나 실패는 절대 기록하지
않습니다. kube-bench, kubescape 클러스터 스캔, RBAC 검토, Falco는 현재 **방법론만 제공합니다.**
`T3-K8S-CANARY-01`(Tier 3)에는 자동 프로브가 없습니다. 운영자가 승인된 테스트를 실행하고 SOC 결과를
기록합니다.

**GUI 경로:** Tier 2 기록을 위해: "02 · 실행 Tier & 거버넌스" 카드(레이블 키 `gui.card_tier`, help id
`tier`)에서 "통제된 능동 검증"(`gui.tier2_desc`)을 선택한 다음, "승인하는 Tier-2 작업 (기본적으로
승인된 항목 없음)"(`gui.legend_t2`, help id `tier.tasks`) 아래에서 `T2-K8S-BENCH-01`에 체크합니다.
"보안 평가 실행"(`gui.btn_run`, help id `run.controls`)을 누릅니다. 이미지와 IaC 스캔용 카드는 아직
없으므로 아래 CLI를 사용하십시오.

**CLI:**
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (먼저 `scope.json` `inScopeImages`에 이미지를 나열).
- Dockerfile, Kubernetes YAML, Helm 차트에는
  `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  (폴더는 `inScopePaths`에 나열).
- Tier 2: `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`.

**결과 저장 위치:** Trivy JSON은 `evidence/defensive/trivy/`, Tier 2/3 기록은
`assets/tier23-validation-results.json`, 발견 사항은 `findings/`, 보고서는 `report/posture-report.html`.
증거를 추가한 뒤에는 발견 사항과 보고서를 다시 만드십시오:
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

**확인 방법:** Trivy 발견 사항에는 이미지나 파일, 점검 ID가 표시됩니다. `T2-K8S-BENCH-01`의
`NOT_EXECUTED` 또는 `TOOL_MISSING` 결과는 클러스터가 **평가되지 않았다**는 뜻입니다. 이를 분명히
말하고, 클러스터가 보안 강화되었다고 보고하지 마십시오.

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `gui.tier2_desc` | Controlled Active Validation | 통제된 능동 검증 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 작업 승인 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->
