<!-- translation: lang=ko source=plugins/network-assessment/skills/remote-patch-and-rollout-rings/SKILL.md source-sha256=769266c94f31 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 원격 패치와 배포 링

무엇이 빠졌는지 아는 것은 일의 절반입니다. 나머지 절반은 업무를 망가뜨리지 않고 패치하는 것입니다.
작은 그룹부터 시작하고, 기다리고, 확인한 뒤 넓히며, 합의된 유지 보수 기간 안에서, 되돌릴 방법을
갖추고 진행합니다. 이 스킬은 그 계획을 세웁니다. 계획을 실행하지는 않습니다.

**사전 조건:** 범위 관문을 통과했고, 패치 발견 사항이 있으며(`patch-and-eol-review`,
`vulnerability-scanning`, 또는 `credentialed-host-collection`에서 나옴), `safety-ruleset`에 따라
작업합니다. 계획은 Tier 1입니다. 시스템을 바꾸는 모든 작업은 Tier 2(절대 자동 변경 금지 자산은
Tier 3)이며 사람의 승인 경로를 거칩니다.

## 측정

1. **이 컴퓨터:** 로컬 OS 패치 수준, 마지막 업데이트 이후 경과 일수, 대기 중인 업데이트.
2. **다른 Windows 호스트:** 자격 증명 기반 WinRM 수집으로 빌드, 마지막 핫픽스, 대기 중인 Windows
   업데이트를 읽습니다(Windows Update는 *검색*만 하고 절대 설치하지 않음). Tier 2이며
   `credentialed-host-collection`을 참조하십시오. Linux 호스트는 같은 방식으로 SSH를 통해 패키지
   버전을 보고합니다.

## KEV 신속 처리로 우선순위 지정

- 범위 안 자산의 알려진 악용(CISA KEV) CVE는 SLA 시계가 붙은 긴급 항목이 됩니다. 랜섬웨어 사용이
  알려진 경우 24시간, 인터넷 노출 48시간, 내부 7일입니다(가장 짧은 기한이 적용되며, 소유자가 바꿀
  수 있습니다). 시계는 항목이 처음 발견된 시점부터 시작하며 다시 실행해도 유지됩니다.
- 공개된 개념 증명(PoC)만으로는 우선순위가 올라가지 않습니다.
- 절대 자동 변경 금지 자산(도메인 컨트롤러, 백업 서버, 하이퍼바이저, OT)은 모든 항목에 표시됩니다.

## 배포 계획

- **링.** 기본 링은 `pilot`(24시간 관찰, 실패 허용 안 함), `broad`(48시간 관찰, 95% 성공),
  `prod`입니다. 자산은 명시적 선택, 태그, 자산 분류에 따라 링에 들어가며, 해당하지 않으면 마지막
  링에 들어갑니다.
- **유지 보수 기간.** 각 링에는 기간이 있습니다(기본값은 매일 02:00 UTC부터 3시간). 시간대가 없거나
  알 수 없으면 닫힌 기간으로 간주합니다.
- **항목별 결정.**
  - `auto_eligible`는 다음이 **모두** 참일 때만 해당합니다: KEV 또는 위험도 critical, 자산 분류가
    운영자의 허용 목록에 있음(기본값은 비어 있으므로 누군가 저위험 분류를 지정하기 전까지는 어떤
    항목도 자동 대상이 아님), 기간이 열려 있음, 자산이 절대 자동 변경 금지가 아님. 그래도 AI의
    결정으로는 절대 실행되지 않으며, 서명된 정책 승인과 함께 Tier 2 러너를 통해서만 실행됩니다.
  - `approval_required`: 그 밖의 모든 항목. 이름이 지정된 사람이 Tier 2에서 승인하며, 절대 자동
    변경 금지 자산은 변경 티켓과 두 번째 서명이 있는 Tier 3에서 승인합니다.
  - `blocked`: 선택한 카탈로그 명령을 안전하게 사용할 수 없습니다(카탈로그가 서명되지 않았거나
    변경됨, 매개변수가 잘못됨, 또는 롤백 단계를 준비할 수 없음). 사유가 나열됩니다. 카탈로그 명령이
    없는 항목에는 대신 공급업체 권고 기반의 서면 안내가 작성됩니다.
- **모든 단계는 미리 작성되어 있습니다.** 스냅샷 또는 복원 지점, 사전 점검, 시험 실행, 명령, 사후
  점검, 롤백은 서명된 조치 카탈로그에서 가져옵니다. 사후 점검이 실패하면 롤백합니다. 링은 관찰
  시간과 성공률을 충족한 뒤에만 다음 단계로 승격됩니다.

## 발견 사항 기록과 인계

패치 누락은 `risk-scoring` 형식의 발견 사항으로 남습니다. 배포 계획은 소유자의 변경 프로세스가
사용하는 부록입니다. 각 항목의 링, 기간, 승인자를 명시하고, 아무것도 설치되지 않았다는 사실을
분명히 적으십시오. 승인된 변경은 `remediation-plans-and-change-tickets`로 넘기고, Essential Eight
"Patch Applications"와 "Patch Operating Systems", 그리고 CIS Control 7에 대응시키십시오.

## 안전장치

- 계획은 시스템을 절대 바꾸지 않습니다. 설치, 재부팅, 롤백은 정확한 명령에 묶인 이름이 지정된 승인이
  필요한 Tier 2이며, 절대 자동 변경 금지 자산은 Tier 3이 필요합니다.
- 승인은 만료되며(24시간, Tier 3은 4시간), 승인 후 명령이나 카탈로그가 바뀌면 무효가 됩니다.
- 서명되지 않았거나 변경된 카탈로그도 서면 안내는 제공하지만, 모든 실행 경로는 거부합니다.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

- **패치 및 업데이트 상태** (레이블 키 `gui.patch_title`, help id `patch`): 이 컴퓨터에 대해
  **지금 내 패치 상태 확인** (`gui.patch_check`).
- 다른 호스트(Tier 2)에는 **컴퓨터 내부 살펴보기(자격 증명 기반 점검)** (`wiz.cw_title`, help id
  `cred.wizard`).
- **04 · 산출물 & 경영진 허브** (`gui.card_deliverables`, help id `deliverables`): **개선 계획
  (Tier 1 & 2)** (`gui.deliv_remediation`)이 수정 단계를 보여 줍니다.
- 링 계획용 **GUI 버튼은 아직 없습니다**. GUI 서버에 이를 위한 읽기 전용 엔드포인트가 있지만 이를
  사용하는 카드가 없습니다. 아래 CLI를 사용하십시오.

**CLI.** 저장소 루트에서 실행합니다. `python -m` 모듈은 `tools` 폴더에서 실행합니다.

| 작업 | 명령 |
|---|---|
| 이 컴퓨터의 패치 상태 | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| WinRM을 통한 Windows 호스트 (Tier 2, 로그인 정보는 GUI 실행 경로에서) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| CISA KEV와 기타 위협 인텔리전스 새로 고침 | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| SLA 시계가 붙은 KEV 긴급 항목 (오프라인) | `python -m axoltek.intel.kev_fastlane ../engagement` (새로 추가된 KEV 항목만 보려면 `--delta-only` 추가) |
| 링 계획 미리 보기 (JSON 출력, 계획 파일은 쓰지 않음) | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| 서명된 조치 명령 목록 보기 | `python -m axoltek.remediation list` |
| 카탈로그 서명 확인 | `python -m axoltek.remediation verify --engagement ../engagement` |

링, 기간, 자동 패치 허용 목록을 바꾸려면 평가 폴더에 `patch/rings.json`을 작성합니다. 예:
`{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`.
형식이 잘못된 파일은 안전한 기본값으로 돌아가며, 계획에 그렇게 표시됩니다.

**결과 저장 위치 (평가 폴더).**

- `assets/patch-posture.json`, `assets/remote-patch-results.json`, `findings/F-PATCH-*.md`,
  `findings/f-patch-remote-*.md`.
- `intel/kev-emergency.json`(긴급 항목과 SLA 시계)과 `intel/kev-version-checks.json`.
- `patch/rings.json`(사용자 설정), `patch/remediation-map.json`(선택 사항: 어떤 카탈로그 명령이
  어떤 CVE를 고치는지 사람이 선택), `patch/rollout-plan.json`(계획을 저장한 경우에만),
  `patch/rings-audit.jsonl`(해시 체인 로그). 참고: 미리 보기도 이 로그에 `plan_generated` 줄 하나를
  추가합니다.
- `approvals.json`: Tier 2와 Tier 3 승인.

**Tier.** 이 컴퓨터 측정, KEV 신속 처리, 계획은 Tier 1입니다. 자격 증명 기반 수집은 Tier 2입니다.
패치, 재부팅, 롤백 실행은 이름이 지정된 승인이 필요한 Tier 2이며, 절대 자동 변경 금지 자산은
Tier 3입니다. 사용자에게 채팅에 비밀번호를 입력하라고 절대 요청하지 마십시오.

**확인 방법.** 계획은 `REVIEW-BEFORE-RUN` 배너와 요약(`auto_eligible`, `approval_required`,
`blocked`, `never_auto_touch`)으로 시작합니다. 모든 절대 자동 변경 금지 자산이 `required_tier: 3`을
표시하는지, 누군가 변경을 승인하기 전에 `catalogue_signed`가 true인지, 그리고
`patch/rings-audit.jsonl`에 각 계획이 기록되는지 확인하십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | 패치 및 업데이트 상태 |
| `help.patch.title` | Patch & Update Status | 패치 및 업데이트 상태 |
| `gui.patch_check` | Check my patch status now | 지금 내 패치 상태 확인 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | 컴퓨터 내부 살펴보기(자격 증명 기반 점검) |
| `help.cred.wizard.title` | Look inside your computers | 컴퓨터 내부 살펴보기 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | 개선 계획 (Tier 1 & 2) |
<!-- labels:end -->
