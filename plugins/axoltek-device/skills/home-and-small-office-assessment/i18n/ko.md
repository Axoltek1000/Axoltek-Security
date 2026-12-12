<!-- translation: lang=ko source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 가정 및 작은 사무실 평가 (`home-and-small-office-assessment`)

> 기계 번역이며 원어민 검토를 기다리고 있습니다. 기준이 되는 내용은 영어 `SKILL.md`입니다. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다. GUI의 정확한 표시 이름은 끝에 있는 "GUI 레이블" 표를 참고하십시오. 본문과 표가 다르면 표를 따르십시오.

여기에는 두 가지 일이 있습니다.

1. **가정이나 작은 사무실에 맞춘 보안 점검.** 짧고, Tier 1(읽기 전용)이며, 일상적인 말로 설명하고, 긴 기술 목록 대신 분명한 해결 방법 몇 가지를 제시합니다.
2. **Smart Home Assist.** Axoltek 휴대 장치는 사용자 자신의 TV, 프로젝터, 선풍기, 조명, 히트 펌프용 리모컨으로 쓸 수 있습니다. 이 스킬은 그 작동 방식과, 무엇보다 신호 송신에 관한 안전 규칙을 설명합니다.

**사전 조건:** `scope-and-authorization`을 통과했고(사용자가 그 집이나 사무실을 소유하거나 서면 허가를 받음), `safety-ruleset` 아래에서 작업해야 합니다. 그곳에 살거나 일하는 사람들에 관한 정보를 요청하거나 저장하지 마십시오. 여러분이 작성하는 모든 것(발견 사항, 예시, 테스트, 문서)에는 "Home 1", "Lounge", "TV 1" 같은 일반 이름을 쓰고, 실제 이름, 주소, 네트워크 이름, 누군가의 가정에 대한 묘사는 절대 쓰지 마십시오.

## 1부: 가정 또는 작은 사무실 점검

### 1단계: 프로필 고르기

`data/org-profiles.json`과 함께 `tools/axoltek/profiles.py`(`recommend_profile(seats, ...)`)를 사용하고, 사용자와 선택을 확인합니다.

| 프로필 | 언제 | 보고서 버전 | 프레임워크 | 스캔 |
|---|---|---|---|---|
| `home` | 가정 | `home-plain-language`, `it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | 약 1-20석 | `executive`, `it-admin-monday` | NIST CSF 2.0, ASD Essential Eight, CIS Controls v8 | Quick |

두 프로필 모두 외부 커넥터가 전부 꺼져 있으며(SIEM, EDR, 티켓 시스템, 알림 없음) 기본적으로 Tier 1에 머뭅니다. 자동 패치는 승인된 시간대 안에서 워크스테이션과 노트북에만 적용되며, 격리와 기만 기법은 사용할 수 없습니다.

### 2단계: 점검 실행 (전문 스킬로 넘기기)

| 영역 | 넘길 곳 | 가정 | 작은 사무실 |
|---|---|---|---|
| 네트워크에 무엇이 있는지 (스마트 홈 장치 포함) | `asset-discovery` | 예 | 예 |
| Wi-Fi와 공유기 설정 | `wifi-assessment`, 장치가 있으면 `axoltek-device-and-rf-assessment` | 예 | 예 |
| 알려진 약점과 누락된 업데이트 | `vulnerability-scanning`, `patch-and-eol-review` | 예 | 예 |
| 스마트 TV, 카메라, 스마트 플러그 등 IoT | `ot-ics-and-iot-security` (IoT 부분) | 예 | 예 |
| 이메일 도메인 (SPF, DKIM, DMARC) | `email-and-domain-security` | 가정이 도메인을 소유한 경우 | 예 |
| 유출된 비밀 정보와 비밀번호 | `secrets-and-exposure-scanning`, `password-and-credential-audit` | 예 | 예 |
| 사용 중인 AI 도구와 에이전트 | `ai-llm-and-agentic-posture` | 예 | 예 |
| Microsoft 365 / Google 계정 | `entra-m365-review` | 선택 | 예 |
| 인터넷에서 보이는 것 | `external-exposure-and-ddos-resilience` | 선택 | 예 |
| 백업과 랜섬웨어 | `backup-and-ransomware-resilience` | 선택 | 예 |
| 외부 IT 도우미와 앱 | `third-party-and-saas-risk` | 아니요 | 예 |

점검하지 않은 것은 통과가 아니라 **"Not assessed"**(평가되지 않음)로 보고합니다.

### 3단계: 쉬운 말로 보고하기

가정에는 `home-plain-language` 버전을, 작은 사무실에는 `executive` 버전을 만들고, 각각 수정 작업을 맡을 사람을 위한 `it-admin-monday`를 함께 만듭니다(`report-cli-and-variants`, `posture-report-generator`). 가장 중요한 해결 방법 3~5가지를 앞에 두고, 각각 시간이 얼마나 걸리는지 말하며, 전문 용어는 피하십시오. 사용자가 장치를 사용했다면 보고서에 Smart Home Assist 섹션(2부 5단계)도 포함됩니다.

## 2부: Smart Home Assist (홈 리모컨)

장치 펌웨어는 독점 소프트웨어이며 이 저장소에 없습니다(공개되지 않았으며 Apache License 2.0의 적용을 받지 않음). 아래 내용은 모두 `tools/axoltek/home/`의 공개 플랫폼 쪽과 장치 가이드 페이지 `docs/axoltek-tutorial/<lang>/infrared.md`에 관한 것입니다. PC 쪽은 절대 신호를 보내지 않습니다. 확인하고, 준비하고, USB로 업로드할 뿐이며, **모든 송신은 장치에서 휠을 실제로 누르는 동작입니다**.

### 1단계: 안전 규칙 (항상 사용자에게 알리십시오)

이 규칙들은 장치에서 강제되며, PC에서는 `home/txgate.py`(`policy`, `pair_gate`), `home/region.py`, `home/raw_policy.py`가 같은 규칙을 적용합니다. 이를 피하는 방법을 제안하지 말고, 우회 방법을 설명하지 마십시오.

- **절대 불가: 보안과 출입.** 경보기, 생명 안전 장비, 대문, 차고 문, 잠금장치, 차량에는 절대 송신하지 않으며 절대 페어링하지 않습니다. 이들의 리모컨은 보안 등급으로 분류되며, 원시 신호는 절대 저장하거나 공유하지 않습니다.
- **난방 장치: 해당 가전 페이지 외에는 OFF만 가능.** GUI, 장면(scene), 일괄 전송(sweep), 그 밖의 모든 경로에서 히터, 가스 난로, 전기담요, 조리 기구, 전기 주전자, 의류 건조기, 다리미는 검증된 개별 OFF 코드로 **끄기만** 할 수 있습니다. 켜려면 그 가전을 볼 수 있는 사람이 장치에서 그 가전 전용 페이지로 가서 휠을 실제로 눌러야 합니다. 온수기, 전기차 충전기, 펌프는 모든 송신에 그런 물리적 누름이 필요합니다.
- **히트 펌프 / 에어컨**은 "climate" 등급입니다. 전체 상태(모드, 설정 온도 16-31 C)는 장치의 히트 펌프 리모컨 화면에서 물리적으로 눌러야만 보낼 수 있습니다. 일괄 전송과 장면은 OFF만 가능합니다. ON 타이머와 일정은 없으며, 장치 자체의 OFF 타이머만 있습니다.
- **눌러서 송신.** 이번 릴리스에는 일정, LAN, MQTT, Home Assistant, 웹 리모컨, 중계기 송신이 없습니다. GUI에서 입력해 보내는 송신은 직접 입력하는 확인이 필요합니다.
- **무선 수신기와의 페어링**은 이 빌드에서 꺼져 있으며, 켜더라도 경고, 직접 입력하는 확인, 가전의 PROG / 학습 버튼을 거친 뒤 에어컨, 선풍기, 조명, 콘센트, 블라인드, 초인종에만 가능합니다.
- **송신 지역.** Sub-GHz 송신은 지역의 대역 목록과 대조합니다(예: 뉴질랜드에서는 315 MHz가 거부됨). 지역 변경은 USB 케이블로만 합니다. 지역 이름을 입력한 다음 장치에서 휠을 누릅니다. 거주 국가와 다른 지역은 보고서에 Medium 항목으로 표시됩니다.
- 사용자 자신의 장비에만 사용하십시오. 첫 송신 전에 사용자와 함께 `docs/LEGAL.md` 3절을 읽으십시오.

### 2단계: 리모컨 추가

장치를 USB로 연결한 상태에서 GUI의 **홈 리모컨 (내 코드 찾기, 가져오기, 설치된 리모컨)** 패널에서:

- **내 코드 찾기:** 가전과 브랜드(또는 "브랜드를 모름")를 고르고 **장치에서 시작**을 누릅니다. 장치는 후보를 한 번에 하나씩 보여 주며, 사용자가 휠을 눌러 보내고 장치에서 YES 또는 NO로 답합니다. 장치가 스스로 다음으로 넘어가는 일은 없습니다. YES를 누르면 리모컨 전체가 저장됩니다.
- **파일에서 코드 가져오기:** **형식**, **가전 종류**, **파일 출처**, **이름**을 고르고, 코드 파일(최대 512 KB)을 선택한 다음 **파일 검사**, 이어서 **장치에 설치**를 누릅니다. 검사와 설치는 아무것도 송신하지 않습니다. 에어컨(climate) JSON 파일은 학습용으로만 저장되므로, 대신 장치의 히트 펌프 리모컨을 사용하십시오.
- **히트 펌프 / 에어컨:** 장치에서 `5. Infrared > 2. Universal Remote > Heat pump / AC > Full remote set-up`으로 가서 브랜드를 고른 다음, 모델 계열마다 OFF 테스트를 한 번씩 합니다. 맞는 것이 없으면 Learn a remote(리모컨 학습)를 사용하십시오(학습한 히트 펌프 버튼도 OFF만 가능).
- **방과 도달 거리:** 리모컨을 방(Lounge, Bedroom, Office 등)에 배정하고 **적외선 도달 거리 테스트 (1, 3, 5 m)**로 사용자가 앉는 자리에서 신호가 닿는지 확인합니다.

### 3단계: 라이선스와 코드 출처

`home/bundle.py`가 무엇을 공유하거나 배포할 수 있는지 결정합니다.

- **IRDB CSV**에는 별도의 제한적인 라이선스가 있습니다. 사용자는 "I obtained this file myself and will use it on my own devices only"(이 파일을 직접 얻었으며 내 장치에만 사용하겠습니다)를 체크해야 합니다. IRDB 데이터는 절대 배포, 내보내기, 공유되지 않습니다.
- 출처를 알 수 없는 파일("user import")은 사용자의 PC와 장치에만 남습니다. 사용자가 장치에서 학습한 코드는 사용자 자신의 것으로 간주합니다.
- `tools/axoltek/home/data/universal/`에 함께 제공되는 범용 리모컨 라이브러리는 `PROVENANCE.csv`와 `NOTICE.txt`에 모든 세트의 출처와 라이선스를 나열합니다.

### 4단계: 관리자 도구 (아무것도 내려받지 않음)

- `python -m axoltek.home.libdata --check`는 함께 제공되는 라이브러리의 릴리스 점검을 실행합니다.
- `python -m axoltek.home.libbuild --out <dir> ...`는 관리자가 만든 로컬 git 복제본에서 라이브러리를 다시 만듭니다. 소스는 신뢰할 수 없는 데이터로 읽으며, `--exclude-licence GPL-3.0-only`를 쓰면 허용적 라이선스만으로 빌드합니다.
- `python -m axoltek.home.pack verify <file.axopack>`는 서명된 라이브러리 팩을 확인합니다(`build`와 `keygen`은 관리자 전용이며, 개인 키는 오프라인에 보관됩니다). 관리자가 릴리스 키를 만들기 전까지 장치는 모든 팩을 거부하며, 팩에는 난방이나 보안 가전 등급이 절대 들어 있지 않습니다.
- `python -m axoltek.home.menu_manifest`는 장치 메뉴 표가 `home/menu_manifest.json`과 일치하는지 확인합니다.

### 5단계: 보고서에 들어가는 것

`home/report_log.py`는 `<engagement>/assets/home-assist-log.jsonl`에 행을 기록합니다: 지역 변경, 페어링, 거부된 송신(개수만), 장치 저장 공간 상태, 설정되지 않은 장치 시계. 모든 행은 먼저 `raw_policy.sanitize_record()`를 거치므로, 원시 신호 타이밍은 로그나 보고서에 절대 들어가지 않습니다. 보고서 모델은 이를 Smart Home Assist 섹션으로 보여 줍니다. 장치 캡처 판정은 `axoltek-device-and-rf-assessment`를 거칩니다.

## Axoltek으로 실행하기

- **GUI 경로:** 조직 프로필 선택(`home` 또는 `small-office`) 후 일반 스캔과 보고서 흐름을 따릅니다. Smart Home Assist는 무선 탭의 **홈 리모컨** 패널(`home.title`)을 사용합니다.
- **장치 가이드:** `docs/axoltek-tutorial/<lang>/infrared.md`(내 코드 찾기, 가져오기, 홈 리모컨, 히트 펌프 / 에어컨, 방).
- **출력:** 평가 발견 사항과 보고서, `assets/home-assist-log.jsonl`.
- **Tier:** 점검은 Tier 1입니다. 각 송신은 장치에서 사용자가 하는 동작이며 절대 자동화되지 않습니다.
- **법적 사항:** `docs/LEGAL.md` 3절(무선과 송신)과 9절(장치와 펌웨어 라이선스).

---

**언어.** 사용자가 한국어로 쓰면 한국어로 답하십시오. 이 파일은 `SKILL.md`의 한국어판입니다. 여기에 있는 표현과 아래 표의 정확한 GUI 레이블을 사용하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로 둡니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | 홈 리모컨 (내 코드 찾기, 가져오기, 설치된 리모컨) |
<!-- labels:end -->
