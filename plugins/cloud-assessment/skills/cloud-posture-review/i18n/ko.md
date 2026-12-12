<!-- translation: lang=ko source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 클라우드 보안 상태 검토

대부분의 클라우드 침해는 교묘한 익스플로잇이 아니라 구성에서 시작됩니다. 열린 버킷, 권한이 과도한
역할, 공개된 데이터베이스, 꺼진 로깅이 그 예입니다. 이 스킬은 기관 자체의 구독/계정/프로젝트의
*컨트롤 플레인과 구성*을 검토해, 다른 누군가가 찾기 전에 그런 빈틈을 찾습니다. 이것은 공격이 아니라
읽기 전용 기준 검토입니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 계정/구독/프로젝트가 `engagement/scope.md`에 나열되어
있으며, `safety-ruleset`에 따라 작업합니다. 최소 권한 감사 역할(예: AWS
`SecurityAudit`/`ViewOnlyAccess`, Azure `Reader`/`Security Reader`, GCP `roles/viewer` +
`securityReviewer`)로 하는 읽기 전용 구성/API 검토는 Tier 1이며 자율입니다. 리소스를 바꾸거나 발견
사항을 익스플로잇하는 것은 Tier 2(사람의 승인)입니다. DoS, 파괴적인 작업, 데이터 유출은 모든
Tier에서 금지입니다. 제공업체 자체의 침투 테스트 정책을 따르십시오. AWS, Azure, GCP는 각각 테스트
규칙을 공개하며 일부 테스트는 사전 통지가 필요합니다. 수동 구성 검토에는 대개 필요하지 않지만, 능동
단계 전에는 확인하십시오.

## 컨트롤 플레인 검토

1. **ID와 접근 (최소 권한).** IAM/RBAC를 열거합니다: 권한이 과도한 역할, 와일드카드(`*`)
   작업/리소스, 사용되지 않거나 수명이 긴 액세스 키, 오래된 주체, 계정 간 신뢰, 권한 상승 경로. 루트/
   비상 계정과 모든 특권 ID에 MFA가 있는지 확인하고, Just-In-Time이어야 하는 상시 관리자를
   표시하십시오.
2. **공개 노출.** 열린 스토리지(공개 S3 버킷 / Azure blob 컨테이너 / GCS 버킷), 공개 디스크
   스냅샷/AMI/이미지, `0.0.0.0/0`에 열린 보안 그룹 / NSG / 방화벽 규칙, 인터넷에서 도달할 수 있는
   데이터베이스나 관리 포트.
3. **암호화와 키 관리.** 스토리지/볼륨/DB의 저장 시 암호화와 전송 중 암호화, 고객 관리 키와 제공업체
   관리 키, 키 교체, 볼트 접근 정책(KMS / Key Vault / Cloud KMS).
4. **로깅과 모니터링.** 모든 계정과 리전에서 CloudTrail / Azure Monitor + Activity Log / Cloud
   Logging이 켜져 있는지, 로그 무결성/보존, 그리고 발견 사항이 기본 보안 상태 서비스에 나타나는지.
5. **네트워크 세그멘테이션.** VPC/VNet 설계, 서브넷/계층 격리, 피어링과 외부 송신 경로, 그리고 민감한
   워크로드가 적절히 분리되어 있는지.
6. **비밀 정보와 메타데이터.** 인스턴스 user-data/메타데이터, 시작 템플릿, 환경 구성, IaC에 포함된
   비밀 정보, 인스턴스 메타데이터 서비스 상태(예: IMDSv2 강제).

## 도구 (팀이 실행, 읽기 전용, 예시)

ScoutSuite나 Prowler 같은 멀티 클라우드 감사 도구와 클라우드 기본 보안 상태 서비스(AWS Security Hub,
Microsoft Defender for Cloud, GCP Security Command Center)를 감사 역할로 실행합니다. 결과를 해당 CIS
클라우드 벤치마크(AWS/Azure/GCP Foundations)에 대응시켜 기준과의 차이를 측정하십시오. 보고서를 위해
도구, 버전, 벤치마크 버전을 기록하십시오. 이 모든 작업은 읽기 전용(Tier 1)입니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 계정/리소스 식별자), 증거(API 호출 또는 콘솔 경로 + 실패한 벤치마크 점검), 비즈니스
영향, 조치 방법(구체적인 구성 변경), 프레임워크 참조(CIS 클라우드 벤치마크 통제 ID와 CIS Controls
v8 3 (Data Protection), 4 (Secure Configuration), 5 (Account Management), 6 (Access Control), NZISM
클라우드 보안 지침, NZ PSR, NIST CSF 2.0)를 포함합니다. 근본 원인별로 중복을 제거하십시오(리소스
40개에 걸쳐 잘못 구성된 안전장치 하나는 영향받는 개수가 붙은 하나의 발견 사항입니다). 검증되지 않은
결과는 확인될 때까지 `candidate`(그럴듯함)로 표시하십시오.

## 안전장치

- 기본적으로 읽기 전용입니다. 발견 사항을 보여 주려고 리소스를 수정, 비활성화, 삭제하지 마십시오.
  Tier 2 승인을 위해 멈추고 읽기 전용 증명을 우선하십시오.
- 제공업체의 침투 테스트 정책을 지키고 필요한 곳에는 통지하십시오. 수동 검토라는 이유로 이를
  건너뛰어서는 안 됩니다.
- 노출을 증명하려고 스토리지/DB에서 실제 데이터를 추출하거나 복사하지 마십시오(금지). 대신 구성으로
  노출을 설명하십시오.
- 감사 역할 자격 증명은 `safety-ruleset`에 따라 다루고 어디에도 붙여 넣지 마십시오. 접촉한 모든
  계정/프로젝트를 `activity-log.md`에 기록하십시오.
- 인터넷 노출은 `external-exposure-and-ddos-resilience`로 넘기고, ID 심층 검토는
  `identity-assessment`에서, 범위는 `asset-discovery`에서 가져오고, 점수는 `risk-scoring`으로
  매기고, 진행 상황은 `engagement-orchestrator`에 보고하십시오.

## Axoltek으로 실행하기

Axoltek은 **AWS**와 **Microsoft Azure**에 대해 이 검토의 읽기 전용 수집 부분을 자동화하고, **Entra
ID**와 **Google Cloud**에는 기본 로그인 프로브를 제공합니다. 수집기에 대한 자세한 설명(각 수집기가
무엇을 읽는지, 한계, 문제 해결 방법)은 `cloud-control-plane-collection` 스킬에 있습니다. 위의 판단
단계(최소 권한 설계, 세그멘테이션, 벤치마크 대응, 근본 원인별 중복 제거)는 여전히 당신의 몫입니다.

**Tier.** 클라우드 수집은 읽기만 하지만 **Tier 2** 자격 증명 기반 점검입니다. 다음이 모두 참일 때만
실행됩니다: 실행이 Tier 2 이상이고, 제공업체가 `scope.json`(`credentialedScope.cloudTenants`)에서
승인된 것으로 체크되어 있고, 이번 실행에 해당 제공업체의 읽기 전용 자격 증명이 있습니다. 하나라도
없으면 그 제공업체는 건너뛰고 이유가 기록됩니다. 클라우드 리소스를 절대 바꾸지 않습니다.

**자격 증명.** 사용자에게 클라우드 키, 클라이언트 비밀, 비밀번호를 이 채팅에 입력하거나 붙여 넣으라고
절대 요청하지 말고, 명령줄, 스크립트, 저장소의 파일에도 절대 넣지 마십시오. 사용자는 GUI 입력란(또는
자신의 터미널 세션에서 제공업체 표준 환경 변수)에 입력합니다. 그 실행에만 사용되고 이후 지워집니다.
사용자에게 전용 읽기 전용 ID를 만들도록 요청하십시오: AWS `SecurityAudit` + `ViewOnlyAccess`, Azure
`Reader` + `Security Reader`와 Entra `Global Reader`, GCP `Security Reviewer` + `Cloud Asset Viewer`.

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **01 · 범위 & 평가** (`gui.card_scope`, help id `scope`)에서 평가를 고르거나 만듭니다.
2. **02 · 실행 Tier & 거버넌스** (`gui.card_tier`, help id `tier`)에서 Tier 2를 선택합니다.
3. **컴퓨터 내부 살펴보기(자격 증명 기반 점검)** (`wiz.cw_title`, help id `cred.wizard`)에서 **클라우드 /
   하이브리드 환경 감지됨** (`gui.env_cloud_detected`, help id `cloud.cloud`)을 찾습니다. 사용 중인
   클라우드가 감지되지 않았으면 **내 환경에는 다음도 포함됩니다… (자동 감지되지 않은 경우 수동으로
   표시)** (`gui.env_more_summary`, help id `cloud.manual`)를 열고 **AWS**, **Microsoft Entra /
   Azure**, **Google Cloud** 중에서 체크합니다.
4. **{provider}의 읽기 전용 검색 승인** (`js.cloud_authorize`)에 체크하고, 나타나는 읽기 전용 자격
   증명 입력란을 채웁니다.
5. **보안 평가 실행** (`gui.btn_run`)을 누릅니다.
6. **04 · 산출물 & 경영진 허브** (`gui.card_deliverables`, help id `deliverables`)에서 결과를
   읽습니다. **보고서의 프레임워크** (`wiz.fw_title`, help id `frameworks`)로 클라우드 발견 사항을
   ISO 27001:2022, SOC 2, PCI DSS v4.0.1, NIST CSF 2.0, NZISM에 대응시키고, **감사인 증거 패키지**
   (`wiz.pack_title`, help id `auditorpack`)로 증거를 감사인에게 넘깁니다.

**CLI.** 저장소의 `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| 클라우드 수집을 포함한 전체 안내형 실행 | `./easy-run.ps1 -Tier 2` (자격 증명은 자신의 세션에서 환경 변수로) |
| 기존 평가에서 클라우드 수집만 실행 | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| 데모 표시 (개발자용. 여전히 실제 자격 증명으로 실제 클라우드에 로그인하며, 표시된 F-CPOST 결과는 실제 보고서에서 걸러짐) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| 클라우드 계정이 내 것임을 기록 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| 보고서 다시 만들기 | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| 감사인 증거 패키지 만들기 | `python -m axoltek.report.cli auditor-pack <engagement>` |

CLI를 사용할 때는 먼저 `scope.json`에 테넌트를 추가합니다. 예:
`"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`.

클라우드 수집기에는 오프라인 샘플 데이터 모드가 없습니다. `--demo-mode`는 실제 API 호출을 막지
않습니다. 소유권 기록의 경우 평가 폴더는 `--scope`에서 가져오며, `--cloud-target`의 제공업체
접두사는 `aws`, `azure`, `gcp` 중 하나여야 하고(Entra 테넌트에는 테넌트 ID와 함께 `azure` 사용),
`--recorded-by`는 비어 있으면 안 되며, 명령은 `PASS`를 출력해야 합니다.

**결과 저장 위치** (평가 폴더 안):

- `findings/F-CLOUD-NN.md`: 계정 요약에서 나온 AWS ID 기본 사항(루트 MFA, 루트 액세스 키, MFA가 없는
  IAM 사용자). Entra와 Google Cloud의 경우 기본 프로브는 읽기 전용 로그인이 동작하는지만 확인하며
  그 자체로는 발견 사항을 만들지 않습니다(Entra 심층 검토에는 `entra-m365-review` 사용).
- `findings/F-CPOST-NN.md`: 컨트롤 플레인 보안 상태(Security Hub, Inspector, Config, Defender for
  Cloud, Resource Graph, 인터넷에 열린 보안 그룹 / NSG, Kudu/FTP 게시 자격 증명, 스토리지 공유 키
  접근, 서비스 조건 없는 `iam:PassRole`, 오래된 액세스 키).
- `assets/cloud-tenant-posture.json`: 제공업체별 개수와 수집 오류.
- `assets/inventory.json`: 자산 목록에 병합된 클라우드 리소스.
- `findings/telemetry-prereqs.json`: CloudTrail과 Azure 진단 설정이 켜져 있는지(통과, 실패, 평가되지
  않음).
- `report/`: 렌더링된 보고서와, 만든 경우 `report/auditor-evidence-pack.zip`.

**확인 방법.** 실행 로그는 단계마다 한 줄씩 출력합니다. 예:
`cloud control-plane posture: N finding(s), M asset(s) (...)`. `assets/cloud-tenant-posture.json`을
여십시오. 제공업체의 `errors` 항목은 그 부분이 평가되지 않았다는 뜻이며(CLI 없음, 로그인 실패, 시간
초과), "문제없음"과 같지 않습니다. 보고서에 그렇게 적으십시오. 클라우드 발견 사항은 상태
`candidate`, 신뢰도 `confirmed (credentialed read-only)`로 작성됩니다. 제공업체 API가 해당 상태를
보고했지만, 확인된 발견 사항으로 인정되기 전에 사람이 선별 과정에서 확인합니다. 추론한 내용도
`candidate`로 남습니다. `--demo-mode`로 synthetic 표시된 결과(F-CPOST 발견 사항과 자산만, F-CLOUD는
아님)는 실제 클라우드 계정에서 왔더라도 실제 보고서에서 걸러집니다.

**솔직한 한계.** 기본 CLI 실행기는 실제 클라우드 계정으로 테스트되지 않았으며, 규칙은 기록된 제공업체
응답으로 테스트되었습니다. AWS 점검에는 키 환경 변수가 필요합니다(프로필이나 SSO 로그인만으로는 자격
증명 관문을 통과하지 못함). Azure 명령은 `az` CLI 자체의 로그인 세션을 사용하므로, 먼저 `az`에 읽기
전용 ID로 로그인하십시오. Google Cloud는 기본 프로젝트 프로브만 받으므로(아직 심층 수집기 없음) GCP는
기본 Security Command Center로 검토하십시오. 결과에는 상한이 있으므로(예: Security Hub 발견 사항
200개, 리소스 500개) 아주 큰 환경은 기본 보안 상태 서비스도 함께 사용해야 합니다.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `help.cred.wizard.title` | Look inside your computers | 컴퓨터 내부 살펴보기 |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | 클라우드 / 하이브리드 환경 감지됨 |
| `help.cloud.cloud.title` | Cloud accounts | 클라우드 계정 |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 내 환경에는 다음도 포함됩니다… (자동 감지되지 않은 경우 수동으로 표시) |
| `help.cloud.manual.title` | My environment also includes... | 내 환경에는 다음도 포함됩니다... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | {provider}의 읽기 전용 검색 승인 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->
