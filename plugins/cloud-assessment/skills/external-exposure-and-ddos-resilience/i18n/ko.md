<!-- translation: lang=ko source=plugins/cloud-assessment/skills/external-exposure-and-ddos-resilience/SKILL.md source-sha256=e0786a7d1de3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 외부 노출과 DDoS 복원력

인터넷에 노출된 것이 공격자가 가장 먼저 보는 것입니다. 이 스킬은 기관 자체의 외부 공격 표면을
비침투적으로 파악한 다음, 경계가 대용량 공격이나 애플리케이션 계층 공격을 *견딜 수* 있는지
평가합니다. 평가는 부하를 발생시키지 않고 전적으로 아키텍처와 구성 검토로 합니다.

**사전 조건:** 범위 관문을 통과했고, 범위 안의 도메인/IP 대역/서비스가 `engagement/scope.md`에
나열되어 있으며, `safety-ruleset`에 따라 작업합니다. 수동 정찰과 읽기 전용 구성/아키텍처 검토는
Tier 1(자율)입니다. 수동 정찰을 넘어서는 모든 능동 조사(포트 스캔, 서비스 질의)는 Tier 2(사람의
승인)이며 제공업체의 테스트 정책을 지켜야 합니다. **DDoS 복원력은 설계와 구성 검토로만
평가합니다.** 서비스 거부 공격을 실행하거나 시뮬레이션하는 것, 장애가 날 때까지의 부하 테스트, 환경에
대한 실시간 스트레스/플러드는 모든 Tier에서 예외 없이 금지입니다.

## 외부 공격 표면 파악 (비침투)

1. **먼저 수동 검색.** OSINT, 인증서 투명성 로그, 수동 DNS, WHOIS, 공개 검색으로 도메인, 하위 도메인,
   호스트를 열거해, 잊히거나 숨겨진 자산을 건드리지 않고 찾아냅니다.
2. **노출된 서비스.** 수동/등록 정보 원본에서 공개되어서는 안 되는 인터넷 노출 서비스, 포트, 관리
   인터페이스를 목록으로 만듭니다. 확인을 위한 능동 포트/서비스 스캔은 Tier 2입니다. 승인을 받고
   AWS/Azure/GCP 테스트 규칙을 지키십시오(일부 스캔은 제공업체에 사전 통지가 필요합니다).
3. **TLS/DNS/이메일 상태.** TLS 버전/암호 스위트/인증서 관리, DNSSEC, 그리고 이메일 인증(SPF, DKIM,
   DMARC 정렬과 정책).

## DDoS 복원력 평가 (아키텍처 검토, 공격 없음)

구성과 문서로 뒷받침되는 *설계*를 검토합니다.

- **상위 단계 흡수.** 오리진 앞에 CDN / WAF / 관리형 DDoS 보호 서비스(예: 클라우드 기본 DDoS 보호,
  스크러빙 제공업체)가 있는지와 그 적용 범위, 애니캐스트 분산.
- **오리진 보호.** 오리진 숨김(오리진을 직접 이름 확인하거나 라우팅할 수 없음), CDN/스크러버로의 IP
  허용 목록, 오리진으로 직접 가는 경로가 새어 나가는지.
- **탄력성과 여유 용량.** 자동 확장 정책, 용량 여유, 7계층 속도 제한 / 연결 제한.
- **프로세스.** 사고 런북, 제공업체 SLA와 에스컬레이션 경로, 테스트된 장애 조치. 복원력은 예방만이
  아니라 대응/복구입니다.

## 봇과 애플리케이션 계층 방어 평가

WAF 규칙 적용 범위, 요청 속도 제한, 크리덴셜 스터핑과 스크래핑 방어, CAPTCHA / JS 챌린지 상태.
기존 통제 항목은 보완 요소로 기록하십시오. 경계 방화벽과 내부 앱 앞에 있는 제로 트러스트 접근
브로커(예: Zscaler)는 직접 노출을 줄이므로, 실제로 적용되는 경우 인정해야 합니다.

## 발견 사항 기록

각 발견 사항을 `risk-scoring` 스키마에 따라 `engagement/findings/`에 기록합니다. 무엇인지,
어디인지(마스킹된 자산/도메인), 증거(수동 원본 또는 구성/아키텍처 참조. 공격 출력은 절대 아님),
비즈니스 영향, 조치 방법, 프레임워크 참조(NZISM, CIS Controls v8 12 (Network Infrastructure
Management)와 13 (Network Monitoring and Defense), NIST CSF 2.0 Protect/Detect/Respond/Recover
(복원력), NZ PSR)를 포함합니다. 근본 원인별로 중복을 제거하고, 검증되지 않은 항목은
`candidate`(그럴듯함)로 표시하십시오.

## 안전장치

- 장애가 날 때까지의 부하 테스트, 실시간 DoS/스트레스/플러드, 봇넷이나 증폭 공격 시뮬레이션은 절대
  하지 않습니다(금지). 복원력에 대한 결론은 설계와 구성에서 나옵니다.
- 기본적으로 수동 방식을 유지하십시오. 모든 능동 조사는 Tier 2이며 제공업체의 침투 테스트 정책을
  따르고, 필요한 곳에는 통지합니다.
- 발견된 엔드포인트에 양식, 자격 증명, 데이터를 절대 제출하지 마십시오. 능동 단계는
  `activity-log.md`에 기록하십시오.
- 컨트롤 플레인 노출은 `cloud-posture-review`와 함께 진행하고, 인벤토리는 `asset-discovery`에서
  가져오고, 점수는 `risk-scoring`으로 매기고, `engagement-orchestrator`에 보고하십시오.

## Axoltek으로 실행하기

Axoltek은 노출 파악의 일부를 자동화합니다. **DDoS와 봇 복원력은 방법론만 제공하며 기본 제공 자동화는
없습니다.** Axoltek은 부하를 절대 발생시키지 않으며, 스트레스나 플러드 기능이 없습니다.

**1. 먼저 소유권을 증명하십시오.** Axoltek은 운영자가 소유권을 증명하기 전까지 어떤 Tier에서도 공개
인터넷 주소나 도메인을 건드리지 않습니다. 증명은 DNS TXT 레코드 `axoltek-verify=<token>`(또는 호스트
하나의 `/.well-known/axoltek-verify.txt` 파일)이며 30일 동안 유효합니다. 이것은 도구가 다른 사람의
시스템에 사용되는 것을 막는 가드입니다. 우회 방법을 절대 제안하지 마십시오.

- GUI: **AI 공격자 방어** (`aad.title`, help id `aad`) → **소유권 확인 (공개 대상)**
  (`aad.own_title`, help id `aad.ownership`). **토큰 만들기 (없는 경우)** (`aad.own_new_token`)를
  누르고, TXT 레코드를 게시한 다음 **지금 DNS TXT 확인** (`aad.own_verify`)을 누릅니다.
- CLI, `tools` 폴더에서:
  `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json`, 그다음
  `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json`, 그리고 대상 하나가
  허용되는지 보려면
  `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>`.
- 출력: 평가 폴더의 `ownership/ownership-verification.json`.

**2. 자동으로 실행되는 것.**

- `inScopeDomains`의 도메인에 대한 *이메일과 DNS 상태*(SPF, DMARC, DKIM 일반 선택자, MTA-STS,
  DNSSEC), Tier 1. 자세한 내용과 빈틈은 `email-and-domain-security`를 참조하십시오.
- *인터넷에 열린 클라우드 방화벽 규칙*(관리 또는 데이터베이스 포트에 `0.0.0.0/0`을 허용하는 AWS 보안
  그룹과 Azure NSG)은 읽기 전용 클라우드 수집기에서 나오며 Tier 2입니다.
  `cloud-control-plane-collection`을 참조하십시오.
- 범위 안의 공개 대상에 대한 *포트와 서비스 검색*은 소유권이 증명되면 일반 평가 실행에 포함됩니다.
  Axoltek은 소유한 대상에 대해 이를 Tier 1로 허용하지만, 이 스킬은 위의 더 엄격한 규칙을 유지합니다.
  공개 주소로 스캔을 돌리기 전에 사람의 명시적 승인을 받고, 클라우드 제공업체의 테스트 정책을
  따르십시오.

**3. 자동화되지 않은 것.** 잊힌 포털을 찾는 인증서 투명성 검색은 기본 제공 네트워크 클라이언트와
GUI나 CLI 진입점이 없는 통제된 라이브러리 함수로만 존재하며, `cloud-control-plane-collection`에
설명되어 있습니다. 수동 DNS, WHOIS, OSINT, 경계의 TLS 암호 스위트 검토, WAF와 봇 관리 검토, 그리고
DDoS 아키텍처 검토 전체는 위의 섹션에서 설명한 대로 수동으로 남습니다.

**Tier.** 소유권 증명과 수동 검토: Tier 1. 클라우드 수집: Tier 2(자격 증명 기반). 소유한 대상에 대한
일반 스캔을 넘어서는 능동 조사: 사람이 승인한 Tier 2. 모든 부하 또는 플러드 테스트: 금지.

**실행을 위한 GUI 경로.** **01 · 범위 & 평가** (`gui.card_scope`, help id `scope`) → **02 · 실행
Tier & 거버넌스** (`gui.card_tier`, help id `tier`) → **보안 평가 실행** (`gui.btn_run`) →
**04 · 산출물 & 경영진 허브** (`gui.card_deliverables`, help id `deliverables`)에서 결과 확인.

**실행을 위한 CLI.** `tools` 폴더에서 `./easy-run.ps1 -Tier 1`(가벼운 첫 실행에는 `-ScanProfile Quick`
추가)을 실행한 다음, `./build-report.ps1 -EngagementDir <engagement>`로 보고서를 다시 만듭니다.

**결과 저장 위치.** `ownership/ownership-verification.json`, `assets/inventory.json`(발견된 호스트와
포트), `assets/email-domain-posture.json`, `findings/`(발견 사항당 Markdown 파일 하나),
`report/posture-report.html`.

**확인 방법.** `python -m axoltek.ownership.verify status --scope <engagement>/scope.json`은 각 증명을
`VALID` 또는 `INVALID/EXPIRED`로 나열합니다. 유효한 증명이 없는 공개 대상은 스캔 가드가 거부합니다
(거부 내용은 실행 로그에 표시됨). 거부된 대상은 평가되지 않은 것이므로, 절대 "문제없음"으로 보고하지
마십시오. DDoS 검토 증거(아키텍처 다이어그램, 제공업체 설정, 런북)는 직접 `engagement/findings/`에
기록하십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `aad.title` | AI-Adversary Defence | AI 공격자 방어 |
| `help.aad.title` | AI-Adversary Defence | AI 공격자 방어 |
| `aad.own_title` | Ownership verification (public targets) | 소유권 확인 (공개 대상) |
| `help.aad.ownership.title` | Ownership verification | 소유권 확인 |
| `aad.own_new_token` | Create token (if missing) | 토큰 만들기 (없는 경우) |
| `aad.own_verify` | Check DNS TXT now | 지금 DNS TXT 확인 |
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
<!-- labels:end -->
