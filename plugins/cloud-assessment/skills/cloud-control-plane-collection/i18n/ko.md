<!-- translation: lang=ko source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 클라우드 컨트롤 플레인 수집

클라우드 주소는 계속 바뀌고 NAT 뒤에 있으므로, 클라우드 IP 대역을 스캔하면 느리고 전체 그림의
대부분을 놓칩니다. 그래서 Axoltek은 **읽기 전용** ID로 클라우드 제공업체 자체의 관리 API에 무엇이
구성되어 있는지 묻습니다. 이 스킬은 그 수집기를 다룹니다. `cloud-posture-review`는 더 넓은
방법론(무엇을 찾고 어떻게 판단할지)이고, 이 스킬은 "도구를 실행하고 출력을 읽는 방법"을 다루는 짝
스킬입니다.

**사전 조건:** 범위 관문을 통과했고, 클라우드 계정이나 구독이 `engagement/scope.md`에 나열되어
있으며, `safety-ruleset`에 따라 작업합니다. 수집은 **Tier 2** 자격 증명 기반 점검입니다. 읽기만
하지만 고객의 클라우드에 로그인하므로 사람이 승인합니다. 아무것도 만들거나, 바꾸거나, 삭제하지
않습니다. 발견 사항을 익스플로잇하거나 리소스를 바꾸는 것은 이 스킬의 범위 밖입니다.

## 수집기가 읽는 것

모든 명령은 실행 전에 읽기 전용 허용 목록(`get`, `list`, `describe`, `show`, `query` 동사만)을
통과해야 하며, 쓰기처럼 보이는 것은 모두 거부됩니다.

| 제공업체 | 읽기 전용 원본 | 결과 |
|---|---|---|
| AWS | `sts get-caller-identity`, Security Hub 활성 발견 사항, Inspector2 활성 발견 사항, Config 비준수 규칙, EC2 인스턴스와 보안 그룹, IAM 권한 부여 세부 정보, 최신 IAM 자격 증명 보고서(도구가 생성하지는 않음), CloudTrail 추적과 이벤트 선택기 | `findings/F-CPOST-NN.md`, 클라우드 자산, 텔레메트리 점검 |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md` (루트 MFA, 루트 액세스 키, MFA가 없는 IAM 사용자) |
| Azure ("Microsoft Entra / Azure"에 체크) | `account show`, Defender for Cloud 평가, Resource Graph(리소스, NSG, 웹 앱, 스토리지 계정), 구독 진단 설정 | `findings/F-CPOST-NN.md`, 클라우드 자산, 텔레메트리 점검 |
| Entra ID, Google Cloud | 각각 로그인 프로브 하나 | 접근만 확인하며, 프로브만으로는 발견 사항이 생기지 않음 |

이 데이터에 적용되는 컨트롤 플레인 규칙:

- SCM/Kudu 또는 FTP 기본 게시 자격 증명이 허용된 Azure App Service.
- 공유 키 접근이 꺼져 있지 않은 Azure Storage.
- `iam:PassedToService` 조건 없이 `iam:PassRole`을 허용하는 AWS IAM 정책.
- 90일이 넘은 AWS 액세스 키와 모든 루트 액세스 키.
- 관리 또는 데이터베이스 포트(SSH, RDP, SMB, SQL 등)가 `0.0.0.0/0`에 열린 보안 그룹 / NSG. 발견
  사항과 자산 양쪽에 표시됩니다.

텔레메트리 전제 조건(`pass` / `fail` / `not_assessed` 점검으로 기록):
`D0-AWS-CLOUDTRAIL-MULTIREGION`, `D0-AWS-CLOUDTRAIL-DATA-EVENTS`, `D0-AZ-ACTIVITY-LOG-DIAG`,
`D0-ENTRA-DIAG-SETTINGS`(허용된 읽기 동사로 읽을 수 없으므로 항상 `not_assessed`).

## 자격 증명: 안전한 취급

- **사용자에게 키, 클라이언트 비밀, 비밀번호를 이 채팅에 입력하거나 붙여 넣으라고 절대 요청하지
  마십시오.** 명령줄, 스크립트, `scope.json`, 저장소의 어떤 파일에도 절대 넣지 마십시오. 사용자가
  채팅으로 제공하려 하면 그러지 말라고 말하고, 해당 자격 증명을 교체하도록 권하십시오.
- 전용 읽기 전용 ID를 요청하십시오: AWS `SecurityAudit` + `ViewOnlyAccess`, Azure `Reader` +
  `Security Reader`, Entra `Global Reader`, GCP `Security Reviewer` + `Cloud Asset Viewer`. 소유자나
  관리자 ID는 절대 안 됩니다.
- GUI에서 자격 증명 입력란은 실행할 때 채우며, 제공업체 표준 환경 변수로 실행에 전달되고, 절대
  저장되지 않으며, 실행이 끝나면 지워집니다.
- `scope.json`에는 *어떤* 제공업체가 승인되었는지(`credentialedScope.cloudTenants`)만 저장되며,
  비밀 정보는 절대 저장되지 않습니다.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **01 · 범위 & 평가** (`gui.card_scope`, help id `scope`): 평가를 선택합니다.
2. **02 · 실행 Tier & 거버넌스** (`gui.card_tier`, help id `tier`): Tier 2를 선택합니다. Tier 2
   미만에서는 수집기가 스스로 건너뜁니다.
3. **컴퓨터 내부 살펴보기(자격 증명 기반 점검)** (`wiz.cw_title`, help id `cred.wizard`): **클라우드 /
   하이브리드 환경 감지됨** 패널(`gui.env_cloud_detected`, help id `cloud.cloud`)에 감지된 클라우드가
   나열됩니다. 사용 중인 클라우드가 없으면 **내 환경에는 다음도 포함됩니다… (자동 감지되지 않은 경우
   수동으로 표시)** (`gui.env_more_summary`, help id `cloud.manual`)를 열고 **AWS**, **Microsoft
   Entra / Azure**, **Google Cloud** 중에서 체크합니다.
4. **{provider}의 읽기 전용 검색 승인** (`js.cloud_authorize`)에 체크합니다. 이렇게 하면 승인이
   `scope.json`에 기록됩니다. 나타나는 읽기 전용 자격 증명 입력란(AWS 키 ID, 비밀, 선택 사항인 리전,
   Azure 클라이언트 ID, 테넌트 ID, 비밀, 또는 GCP 서비스 계정 키 파일 경로)을 채웁니다.
5. **보안 평가 실행** (`gui.btn_run`)을 누릅니다.
6. **04 · 산출물 & 경영진 허브** (`gui.card_deliverables`, help id `deliverables`)에서 검토하고,
   **보고서의 프레임워크** (`wiz.fw_title`, help id `frameworks`)로 발견 사항을 대응시키고, **감사인
   증거 패키지** (`wiz.pack_title`, help id `auditorpack`)로 증거를 넘깁니다.

**CLI.** `tools` 폴더에서 실행합니다. 먼저 `scope.json`에 승인을 추가합니다. 예:
`"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}` (제공업체: `aws`, 둘 다 Azure
Defender/Resource Graph 수집기를 실행하는 `azure` 또는 `entra`(`entra`는 Entra 로그인 프로브도 실행),
`gcp`. GUI에서 "Microsoft Entra / Azure"에 체크하면 `entra`가 기록됨). 제공업체 표준 환경 변수는
파일이나 채팅이 아니라 자신의 터미널 세션에서 설정하십시오. Azure의 경우 Azure 명령이 CLI 자체 세션을
사용하므로 `az` CLI에도 읽기 전용 ID로 로그인하십시오.

| 작업 | 명령 |
|---|---|
| 전체 안내형 실행 | `./easy-run.ps1 -Tier 2` |
| 기존 평가에서 수집기만 실행 | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| 데모 표시 (개발자용. 여전히 실제 자격 증명으로 실제 클라우드에 로그인하며, 표시된 F-CPOST 결과는 실제 보고서에서 걸러짐) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| 클라우드 계정이 내 것임을 기록 | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| 보고서 다시 만들기 | `python -m axoltek.report.cli render <engagement>` |
| 저장해 둔 인증서 투명성(CT) 내보내기 파일에서 잊힌 포털 단서 만들기(오프라인, 확인된 도메인만) | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

클라우드 수집기에는 오프라인 샘플 데이터 모드가 없습니다. `--demo-mode`는 실제 API 호출을 막지
않습니다. 소유권 기록의 경우 평가 폴더는 `--scope`에서 가져오며, `--cloud-target`의 제공업체
접두사는 `aws`, `azure`, `gcp` 중 하나여야 하고(Entra 테넌트에는 테넌트 ID와 함께 `azure` 사용),
`--recorded-by`는 비어 있으면 안 되며, 명령은 `PASS`를 출력해야 합니다.

러너는 상관 분석 단계에서 같은 모듈을 호출하며, 실제 Tier 2 이상 실행이고 클라우드 자격 증명 변수가
있을 때만 호출합니다.

**결과 저장 위치** (평가 폴더 안):

- `findings/F-CLOUD-NN.md`와 `findings/F-CPOST-NN.md`: 계정과 리소스 식별자가 마스킹된, 보고서
  스키마의 발견 사항.
- `assets/cloud-tenant-posture.json`: 제공업체별 계정(마스킹), 개수, `errors`.
- `assets/inventory.json`: 자산 목록에 병합된 클라우드 리소스.
- `findings/telemetry-prereqs.json`: 다른 단계가 작성한 호스트 점검과 병합된 D-0 텔레메트리 점검(각
  생성자는 자신의 점검 ID만 대체).
- `assets/cloud-posture.json`: 별도의 오래된 Tier 1 점검으로, `scope.json` `cloudScope`에 나열된 ID에
  대해 이 컴퓨터에 이미 로그인된 클라우드 CLI 세션만 확인합니다. 두 가지를 혼동하지 마십시오.

**확인 방법.**

1. 실행은 `cloud IAM posture: ...`와 `cloud control-plane posture: N finding(s), M asset(s) (...)`를
   출력합니다. `needs Tier 2+; skipped`, `no authorized AWS/Azure tenants in scope; skipped`,
   `skipped (no creds)` 같은 메모는 어떤 관문을 통과하지 못했는지 정확히 알려 줍니다.
2. `assets/cloud-tenant-posture.json`을 여십시오. `errors` 항목(CLI 미설치, 로그인 실패, 시간 초과,
   해석할 수 없는 출력)이 있으면 그 원본은 **평가되지 않음**입니다. 이를 "발견 사항 없음"이 아니라
   범위 적용의 빈틈으로 보고하십시오.
3. 클라우드 발견 사항은 상태 `candidate`, 신뢰도 `confirmed (credentialed read-only)`로 작성됩니다.
   제공업체 API가 해당 상태를 보고했지만, 확인된 발견 사항으로 인정되기 전에 사람이 선별 과정에서
   확인합니다. 데이터를 넘어 추론한 내용도 사람이 확인할 때까지 `candidate`로 남습니다.
4. `synthetic`으로 표시된 발견 사항이나 자산은 `--demo-mode`에서 나온 것이며 실제 보고서에 절대
   나타나서는 안 됩니다. `--demo-mode`는 F-CPOST 발견 사항, 자산, 텔레메트리 점검만 표시합니다.
   F-CLOUD 발견 사항은 `--demo-mode`로 표시되지 않으며, 모든 실행(데모 여부와 관계없이)은 실제
   클라우드 계정을 조회합니다.

## 인증서 투명성 포털 검색 (통제된 스텁)

`axoltek.cloud.ct_portals`는 인증서 투명성(Certificate Transparency) 기록을 잊힌 포털 단서 목록으로 바꿉니다. CT 로그에 스스로 연결하는 일은 없으며, 네트워크 클라이언트도 GUI 버튼도 없습니다. `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>`로 실행하십시오. 파일은 미리 저장해 둔 CT 기록의 JSON 목록(예: CT 검색 웹사이트에서 직접 저장한 내보내기)이며, 각 기록에는 `hostname`, `common_name`, `name_value`와 선택적으로 `first_seen`, `issuer`가 들어갑니다. 유효한 소유 증명(30일 미만, 현재 평가 토큰으로 만든 것)이 있는 도메인에서만 동작하고, 확인된 도메인 밖의 호스트 이름은 버리며, 상태 `assessed` 또는 `not_assessed`로 `assets/ct-portal-candidates.json`을 작성합니다. `--ct-export`가 없거나 증명이 없으면 모든 도메인이 `not_assessed`입니다. 후보는 사람이 검토하고 의도적으로 범위에 추가하는 단서일 뿐이며, 아무것도 이를 스캔하지 않습니다. 내보내기 파일을 얻는 일은 `external-exposure-and-ddos-resilience`에 설명된 수동 CT 탐색입니다.

## 솔직한 한계

- 기본 CLI 실행기는 실제 클라우드 계정으로 검증되지 않았습니다. 규칙은 기록된 제공업체 응답으로
  단위 테스트되었습니다.
- AWS에는 키 환경 변수가 필요합니다. 프로필이나 SSO 로그인만으로는 자격 증명 관문을 통과하지
  못합니다.
- Google Cloud와 Entra는 로그인 프로브만 받습니다. 깊이 있는 점검에는 기본 보안 상태 서비스(Security
  Command Center, Entra ID Protection)와 `entra-m365-review`를 사용하십시오.
- 결과에는 상한이 있습니다(Security Hub 발견 사항 200개, Inspector 발견 사항 100개, 리소스 500개,
  웹 앱 40개, 추적 10개). 큰 환경은 기본 콘솔도 함께 사용해야 합니다.

## 안전장치

- 항상 읽기 전용입니다. 발견 사항을 "증명"하려고 쓰기 명령을 제안하지 마십시오.
- 자격 증명은 GUI 입력란이나 사용자 자신의 터미널 세션으로만 다루고, 절대 이 채팅으로 다루지
  마십시오. 접촉한 계정은 `activity-log.md`에 기록하십시오.
- 각 제공업체의 침투 테스트 정책을 지키십시오.
- 인터넷에 열린 규칙은 `external-exposure-and-ddos-resilience`로, ID 심층 검토는 `entra-m365-review`와
  `non-human-identity-and-oauth-review`로 넘기고, 점수는 `risk-scoring`으로 매기고, 진행 상황은
  `engagement-orchestrator`에 보고하십시오.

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
