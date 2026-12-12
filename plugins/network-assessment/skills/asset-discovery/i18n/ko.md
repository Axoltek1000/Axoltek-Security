<!-- translation: lang=ko source=plugins/network-assessment/skills/asset-discovery/SKILL.md source-sha256=4ef245af7427 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 자산 검색

자신이 무엇을 소유하고 있는지 모르면 평가하거나, 패치하거나, 방어할 수 없습니다. 검색은 이후 모든
스킬이 의존하는 실제 현황, 즉 모든 호스트, 서비스, 노출된 인터페이스를 확인합니다. 서브넷 하나나
잊힌 장비 하나를 조용히 빠뜨린 인벤토리는 자신 있게 틀린 평가를 만들어 냅니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 대역과 클라우드 계정이 `engagement/scope.md`에
나열되어 있으며, `safety-ruleset`에 따라 작업합니다(수동 인벤토리와 안전한 속도의 능동 검색은
Tier 1이며, 침투적인 작업은 모두 Tier 2입니다).

## 수동 방식으로 시작하기: 기록 원본 대조

1. **먼저 공식 저장소를 가져옵니다.** DHCP 임대 정보, 내부 DNS 영역, Active Directory 컴퓨터 개체,
   CMDB를 보면 호스트에 하나도 접촉하지 않고 "있어야 하는 것" 목록을 얻을 수 있습니다.
2. **클라우드 인벤토리를 추가합니다.** AWS Config / Resource Explorer, Azure Resource Graph, GCP
   Asset Inventory, 그리고 모든 SaaS와 컨테이너 레지스트리. 클라우드 자산은 온프레미스 CMDB와 가장
   어긋나기 쉽습니다.
3. **교차 확인하고, 어느 한 원본도 그대로 믿지 마십시오.** 각 저장소는 서로 다른 방향으로
   틀립니다. DHCP는 일시적인 장치를 보여 주고, CMDB는 폐기된 장치를 보여 줍니다. 원본 사이의 차이
   자체가 발견 사항입니다.

## 그다음 능동 검색: 실제로 무엇이 있는지 확인

1. **승인된 속도로 호스트 검색.** 범위 안의 대역에서 활성 호스트를 찾습니다(ICMP, ARP, TCP/UDP
   프로브). 범위 파일의 최대 강도와 변경 동결 기간을 지키십시오.
2. **포트와 서비스 스캔.** 열린 TCP/UDP 포트와 수신 대기 중인 서비스를 열거합니다. 도구(팀이 실행,
   예시): 신중한 서비스/버전 탐지에는 `nmap`, 속도를 제한한 넓고 간략한 스윕에는 `masscan`.
3. **OS와 서비스 버전 식별.** 제품, 버전, 배너 정보를 기록합니다. 이 정보는
   `vulnerability-scanning`과 `patch-and-eol-review`에 바로 쓰이므로 속도보다 정확성이 더
   중요합니다.
4. **관리되지 않는 장치 찾기.** AD/CMDB/클라우드 인벤토리에 없는 활성 호스트는 불법 장치, 섀도 IT,
   또는 잊힌 장치일 수 있으므로 표시하십시오. 실제 노출은 이런 곳에 숨어 있습니다.

## 인벤토리 만들기

통합 인벤토리를 `engagement/assets/`에 기록합니다. 호스트, 발견된 주소(범위 요구에 따라 마스킹),
열린 서비스와 버전, OS 식별 결과, 어떤 기록 원본에 나타났는지, 그리고 관리됨/관리되지 않음/알 수
없음 표시를 포함합니다. 범위 적용 현황을 솔직하게 적으십시오. 어떤 대역에 도달할 수 있었고, 어떤
대역에 도달할 수 없었으며, 그 이유는 무엇인지 기록합니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지, 어디인지
(마스킹된 개수), 증거(어떤 원본이 서로 달랐는지, 스캔 세부 정보), 비즈니스 영향, 조치 방법(관리
대상으로 편입, 폐기, 또는 문서화), 프레임워크 참조(CIS Control 1 "Inventory of Enterprise Assets"와
Control 2 "Inventory of Software Assets", NZISM 자산 관리, NIST CSF Identify에 대응)를 포함합니다.
버전과 EOL 세부 정보는 `vulnerability-scanning`과 `patch-and-eol-review`로, 관리되지 않는 네트워크
거점은 `internal-network-pentest`로 넘기십시오. 범위 조율은 `engagement-orchestrator`를 통해 합니다.

## 안전장치

- 능동 검색은 승인된 속도를 유지하십시오. 취약한 호스트나 링크가 힘들어하면 즉시 속도를
  줄이십시오. 취약한 세그먼트나 OT 세그먼트는 부드럽게, 그리고 승인을 받은 경우에만(Tier 2)
  스캔합니다.
- 수동 수집은 조회 권한이 있는 시스템에만 접촉합니다. 범위에 포함된 계정이나 대역 밖으로 나가지
  마십시오.
- 모든 능동 스윕을 시간, 대역, 속도와 함께 `activity-log.md`에 기록해 어떤 영향이든 추적할 수 있게
  하십시오.
- 범위 적용의 빈틈은 빈틈으로 보고하십시오. 부분적인 인벤토리를 완전한 것처럼 제시하지 마십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **01 · 범위 & 평가** (레이블 키 `gui.card_scope`, help id `scope`): 범위 안의 대역을 입력하고
   권한 부여를 적용합니다. Axoltek은 스스로 범위를 넓히지 않습니다. 범위 밖에서 발견한 활성
   호스트는 **대기 중인 범위 제안** (`gui.proposals_title`, help id `scope.proposals`) 아래에
   나타나며, 사람이 수락하기 전에는 스캔하지 않습니다.
2. **스캔 속도 프로필** (`gui.lbl_scan_profile`, help id `ai.profile`)을 고릅니다: Quick,
   Standard(기본값), Deep. Deep이 가장 완전한 서비스 및 버전 정보를 제공합니다.
3. **보안 평가 실행** (`gui.btn_run`, help id `run.controls`)을 누릅니다. 같은 줄의 긴급 중지
   버튼은 모든 스캔을 멈춥니다.
4. **더 깊은 인벤토리(선택 사항, Tier 2).** **컴퓨터 내부 살펴보기(자격 증명 기반 점검)** 카드
   (`wiz.cw_title`, help id `cred.wizard`)는 소유자가 서면으로 승인한 Windows와 Linux 호스트에
   로그인해 설치된 소프트웨어와 보안 설정을 읽습니다. 이 카드는 환경에 필요할 때만 유용한 것으로
   표시됩니다. 도메인이 없는 가정용 네트워크에는 대신 간단한 안내가 나타납니다.
   `credentialed-host-collection`을 참조하십시오.

**CLI.** 저장소 루트에서 실행합니다. `python -m` 모듈은 `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| 안내형 Tier 1 실행 (검색, 서비스 스캔, 발견 사항, 보고서) | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| 스캔 없이 미리 보기 | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| 러너 직접 실행 | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| 보호된 명령 하나 실행 | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| 범위 제안 결정 | `./tools/Resolve-ScopeProposal.ps1` |
| 환경 분류 (오프라인) | `python -m axoltek.discovery.environment_profile ../engagement` |
| 라우터, 프린터, 카메라, NAS 식별 (오프라인) | `python -m axoltek.patch.device_fingerprint ../engagement` (선택 사항 `--oui <file>`) |

**결과 저장 위치 (평가 폴더).**

- `assets/inventory.json`: 이후 모든 단계가 읽는 정규화된 호스트 및 서비스 인벤토리.
- `assets/environment-profile.json`: 가정, 도메인, 클라우드, 하이브리드 중 무엇인지와 그 이유.
- `assets/software-inventory.json`과 `assets/host-config.json`: 자격 증명 기반 실행 후에만 생성되며,
  WinRM과 SSH 항목은 IP 주소 기준으로 병합됩니다.
- `evidence/`: 원시 스캐너 출력(예: nmap XML)과 `evidence/evidence-manifest.jsonl`.
- `scope-proposals.json`, `activity-log.md`, 그리고 네트워크 장치용 `findings/F-DEV-*.md`.

**Tier.** 수동 인벤토리와 안전한 속도의 검색은 Tier 1입니다. 호스트 로그인(자격 증명 기반 수집)은
Tier 2이며 `scope.json`에 서면 승인 기록이 필요합니다. 사용자에게 채팅에 비밀번호, 키, 암호
문구를 입력하라고 절대 요청하지 마십시오. GUI 마법사는 로그인 정보를 한 번의 실행에만 사용하며
절대 저장하지 않습니다.

**확인 방법.** `assets/inventory.json`을 열어 호스트 수를 기록 원본과 비교하십시오. 모든 스윕(시간,
대역, 속도)은 `activity-log.md`에서 확인합니다. 보고서에는 범위 적용의 빈틈이 나열됩니다. 도달할 수
없었던 대역은 반드시 빈틈으로 표시되어야 하며, 문제없음으로 표시되어서는 안 됩니다.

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
| `gui.proposals_title` | PENDING SCOPE PROPOSALS | 대기 중인 범위 제안 |
| `help.scope.proposals.title` | Pending Scope Proposals | 대기 중인 범위 제안 |
| `gui.lbl_scan_profile` | Scan Speed Profile | 스캔 속도 프로필 |
| `help.ai.profile.title` | Scan Speed Profile | 스캔 속도 프로필 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `help.cred.wizard.title` | Look inside your computers | 컴퓨터 내부 살펴보기 |
<!-- labels:end -->
