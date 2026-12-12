<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sub-GHz 무선(리모컨)

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

메뉴 2는 대문, 차고, 경보기, 콘센트에 쓰이는 무선 리모컨(315, 433.92, 868, 915 MHz)을 다룹니다. 리모컨이 쉽게 복제되는지 알려 줍니다.

<!-- feature: subghz-band -->
## 대역 바꾸기

**메뉴 위치:** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### 하는 일

Sub-GHz 무선을 다음 대역(433.92, 315, 868.35, 915 MHz)으로 옮기고 그곳의 잡음 수준을 보여 줍니다.

<!-- section: when -->
### 언제 쓰나요

다른 대역을 쓰는 리모컨을 캡처하기 전에. 뉴질랜드와 호주에서는 대부분의 리모컨이 433.92 MHz를 씁니다.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 수신기 주파수만 맞춥니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 2. Sub-GHz를 열고 1. Cycle Band (NZ/AU)를 선택한 뒤 휠을 누릅니다.
2. 원하는 대역이 카드에 나올 때까지 반복합니다.
3. 휠이나 OK를 눌러 카드를 닫습니다.

![대역 바꾸기: 선택된 메뉴 항목](../images/subghz-band-menu.png)

<!-- section: result -->
### 결과의 의미

"Live Noise Floor"가 -100 dBm 안팎이면 조용한 대역입니다. 빨간 "RADIO FAULT: CC1101 missing"은 무선 모듈이 작동하지 않는다는 뜻입니다.

노이즈 플로어는 안정된 4회 측정값의 범위("Noise floor A..B dBm (4x)")로 표시됩니다. "RSSI floor stuck"은 무선이 실제로 수신하지 않는다는 뜻이니 자가 진단을 실행하세요.

<!-- section: next -->
### 다음에 할 일

대역을 모르면 리모컨을 누르면서 2. Freq Hopper Sweep을 쓰세요.

<!-- feature: subghz-hopper -->
## 주파수 훑기

**메뉴 위치:** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### 하는 일

315, 433.92, 868, 915 MHz를 차례로 듣고(대역마다 1초씩 2회, 모두 8초) 가장 강한 신호를 알려 줍니다.

<!-- section: when -->
### 언제 쓰나요

리모컨의 대역을 찾을 때. 훑는 동안 리모컨을 계속 누르세요.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 수신만 합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 2. Sub-GHz를 열고 2. Freq Hopper Sweep을 선택한 뒤 휠을 누릅니다.
2. 훑는 동안 장치 가까이에서 리모컨 버튼을 계속 누릅니다.
3. 종료 카드를 읽습니다.

![주파수 훑기: 선택된 메뉴 항목](../images/subghz-hopper-menu.png)

![주파수 훑기: 작동 중인 실행 화면](../images/subghz-hopper-run.png)

<!-- section: result -->
### 결과의 의미

"Strongest: X MHz"가 -82 dBm보다 높은 최고점과 함께 나오면 그곳에서 신호를 찾은 것입니다. "No carrier"는 강한 신호가 없었다는 뜻입니다. "CC1101 RSSI floor stuck"은 무선 고장이지 조용한 대역이 아닙니다.

스윕은 4개 대역에서 각각 1초씩 두 번 수신합니다. 스윕하는 동안 리모컨 버튼을 계속 누르고 있으세요. 짧게 한 번 누르면 놓치기 쉽습니다.

<!-- section: next -->
### 다음에 할 일

가장 강한 주파수로 대역을 맞춘 뒤 캡처하세요.

<!-- feature: subghz-capture -->
## 리모컨을 캡처하고 복제 가능한지 확인

**메뉴 위치:** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### 하는 일

무선 리모컨의 같은 버튼을 최대 3번 누르는 것을 최대 30초 동안 기다리고(누를 때마다 손을 뗄 때까지 기다리므로 길게 한 번 누른 것이 두 번으로 세어지지 않습니다), 이를 비교해 리모컨이 고정 코드(복제 쉬움)인지 누를 때마다 바뀌는 롤링 코드인지 알려 줍니다. 재생 가능한 항목으로 8칸 목록에 저장되는 것은 FIXED 코드(똑같은 입력)뿐입니다. ROLLING 또는 UNKNOWN 코드는 증거로만 보관하며 절대 재전송하지 않습니다. 한 번만 누른 입력은 재생 가능한 항목으로 저장되지 않습니다. 적외선 리모컨은 첫 번째 입력에서 바로 캡처됩니다.

<!-- section: when -->
### 언제 쓰나요

내 대문, 차고, 경보기, 콘센트 리모컨이 얼마나 안전한지 확인할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 수신만 합니다. 내 리모컨만 캡처하세요. 자동차 키는 절대 캡처하거나 재전송하지 마세요. 롤링 코드 리모컨은 캡처하고 분류만 할 뿐 절대 재전송하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 알맞은 대역을 고릅니다(1. Cycle Band).
2. 2. Sub-GHz를 열고 3. Capture Remote를 선택한 뒤 휠을 누릅니다(또는 메인 메뉴에서 Sub-GHz가 선택된 상태로 OK를 누릅니다).
3. 리모컨을 장치에 가까이 대고 같은 버튼을 약 1초 간격으로 최대 3번 누르되, 누를 때마다 손을 뗍니다(화면에 "Press 1/3"과 "Release the button"이 나옵니다). 시간이 더 필요하면 휠을 돌려 +30초로 늘립니다.
4. 카드를 읽습니다. "FIXED CODE SAVED!"는 재생 가능한 항목으로 저장되었다는 뜻이고, "EVIDENCE ONLY: ..."("Kept as evidence only - rolling/unknown: no replay")는 기록은 했지만 절대 재전송하지 않는다는 뜻입니다. 휠을 눌러 카드를 닫습니다.
5. GUI의 '캡처 분석과 결과 항목'에서 분석 불러오기를 누르면 판정을 볼 수 있습니다. GUI의 '리모컨 판정(3번 누르기)' 버튼은 한 번의 실행으로 세 번을 모두 처리합니다.

![리모컨을 캡처하고 복제 가능한지 확인: 선택된 메뉴 항목](../images/subghz-capture-menu.png)

![리모컨을 캡처하고 복제 가능한지 확인: 작동 중인 실행 화면](../images/subghz-capture-run.png)

<!-- section: result -->
### 결과의 의미

FIXED(High): 누를 때마다 같은 코드라서 한 번 캡처하면 누구나 재전송할 수 있습니다. ROLLING(Low): 누를 때마다 코드가 바뀌어 단순 재전송에 강합니다. UNKNOWN(Info): 누른 신호들이 잘 맞지 않았습니다. 안테나에 더 가까이 대고 다시 캡처하세요. "1 press: press 2-3 times"는 한 번만 들렸다는 뜻이니 다시 실행해 더 여러 번 누르세요. "Nothing in 30 s"는 무선은 작동했지만 아무것도 듣지 못했다는 뜻입니다. ROLLING과 UNKNOWN 코드는 증거로만 보관하며(원시 타이밍은 저장하지 않음), 장치는 절대 재전송하지 않습니다.

코드 표시는 무엇이 해독되었는지 알려 줍니다. "OOK PT2262/EV1527"은 완전한 24비트 또는 25비트 프레임에만 쓰고, 그 밖의 완전한 프레임은 "OOK fixed-length (N-bit frame)"로 표시합니다. 짧거나 깨진 프레임은 "Unknown OOK (partial N bits)"로 표시되며 UNKNOWN으로 셉니다.

<!-- section: next -->
### 다음에 할 일

FIXED 리모컨이면 수신기를 롤링 코드 방식으로 바꾸거나 펌웨어를 업데이트하세요. GUI의 결과 항목 기록으로 판정을 보고서에 넣을 수 있습니다.

<!-- feature: subghz-saved -->
## 저장한 리모컨(재생)

**메뉴 위치:** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### 하는 일

캡처한 리모컨을 나열합니다(무선과 적외선이 8칸짜리 목록 하나를 함께 씁니다). 하나를 골라 재생(깨끗한 복사본 한 번)하거나 삭제합니다. 재생할 수 있는 것은 FIXED 코드와 완전한 적외선 코드뿐입니다. [?] 표시가 붙은 무선 항목은 재생할 수 없습니다. 롤링 코드는 "ROLLING: never replayed", 확인되지 않은 코드(예: 이전 펌웨어가 저장한 것)는 "UNKNOWN: re-capture to verify"로 표시됩니다.

<!-- section: when -->
### 언제 쓰나요

내 장비에서 고정 코드 리모컨이 복제될 수 있음을 보여 줄 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 송신합니다. 내 장비에만 재전송하세요. 롤링 코드와 확인되지 않은 리모컨은 절대 재전송하지 않습니다. 송신 지역은 기본적으로 뉴질랜드로 잠겨 있으며, 장치는 그 지역에서 허용되지 않는 대역(뉴질랜드에서는 315 MHz와 868 MHz)을 거부합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 2. Sub-GHz를 열고 4. Saved Remotes (Play)를 선택한 뒤 휠을 누릅니다.
2. 저장한 리모컨(RF 또는 IR과 그 코드)으로 돌려 휠을 누르면 Play, Delete, Back이 있는 카드가 열립니다(재생할 수 없는 항목은 "Play (locked)").
3. Play를 고르면 프레임 하나가 바로 전송됩니다. 결과 카드에서 휠을 누르면 Play / Delete / Back 카드로 돌아가고, OK를 누르면 나갑니다.
4. 항목 하나를 지우려면 Delete를 고릅니다: "DELETE REMOTE N?"(Click = Yes, OK = No). [Clear All Remotes]는 "Delete all N remotes?"(Click = Yes, OK = No)에 답한 뒤에만 IR과 sub-GHz 항목을 모두 지웁니다. 먼저 발견 사항을 기록해 두세요.

![저장한 리모컨(재생): 선택된 메뉴 항목](../images/subghz-saved-menu.png)

<!-- section: result -->
### 결과의 의미

"SINGLE-FRAME PLAY TX!"는 전송되었다는 뜻입니다. 깨끗한 프레임 하나와 리모컨이 프레임 사이에 두는 간격을, 버튼을 누르고 있을 때처럼 5번, 캡처한 정확한 주파수로 보냅니다. IR 항목은 반송파를 바꿔 다시 보낼 수 있는 적외선 카드를 보여 줍니다(적외선 참고). "PLAY FAILED"는 아무것도 보내지 않았다는 뜻입니다(예: 대역이 차단되었거나 무선 모듈이 없음). "NOT PLAYABLE"과 "Kept as evidence only - rolling/unknown: no replay"는 롤링 코드이거나 확인되지 않은 항목이라는 뜻이니 2~3번 눌러 다시 캡처하세요. "REMOTES CLEARED"는 Clear All Remotes가 목록 전체를 비웠다는 뜻입니다. GUI의 '기기에 저장된 리모컨' 패널에는 같은 항목이 항목마다 삭제 버튼과 함께 나옵니다(재생은 재생 가능한 항목에서만, 확인 문구를 입력한 뒤에 할 수 있습니다).

<!-- section: next -->
### 다음에 할 일

수신기가 복사본에 반응했다면 결과 항목으로 기록하고 롤링 코드로 바꿀 계획을 세우세요.

<!-- feature: subghz-universal -->
## 범용 리모컨

**메뉴 위치:** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### 하는 일

TV와 프로젝터 9개 브랜드(LG/Vizio, Samsung, Sony, Panasonic, Philips RC5와 RC6, TCL/Hisense Roku, Toshiba, Epson 프로젝터)의 전원 코드를 각각 고유한 프로토콜과 반송파로 적외선 전송하고, 이어서 433.92 MHz 신호를 짧게 보냅니다. 진행 상황과 중지가 있습니다. 에어컨, 히트펌프, 히터, 선풍기 같은 스마트홈 기기는 이 전송에 들어 있지 않습니다. 이런 기기에는 3. Capture Remote와 적외선 메뉴의 Teach & test를 쓰세요.

<!-- section: when -->
### 언제 쓰나요

내 화면이 범용 리모컨에 반응하는지 확인할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 휠을 누르는 순간 송신합니다. 주변 화면이 꺼질 수 있으니 미리 알려 주세요. 433.92 MHz 버스트는 먼저 지역 점검을 거칩니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 장치 왼쪽 면(적외선 LED가 있는 곳)을 1~2 m 떨어진 TV나 프로젝터 쪽으로 향합니다.
2. 2. Sub-GHz를 열고 5. Universal Remote를 선택한 뒤 휠을 누릅니다.
3. 진행을 봅니다. 언제든 BACK으로 멈출 수 있습니다.
4. 카드를 읽고 휠을 누릅니다.

![범용 리모컨: 선택된 메뉴 항목](../images/subghz-universal-menu.png)

<!-- section: result -->
### 결과의 의미

"IR codes sent: N/9 brands"와 함께 "433.92MHz burst: SENT", "blocked: <이유>"(지역 규칙이 막음) 또는 "no CC1101"이 나옵니다.

전송이 끝나면 장치가 "DID THE TARGET REACT?"라고 묻습니다. 화면이 반응하는 것을 직접 봤을 때만 YES를 고르세요. 그때만 테스트가 결과로 저장됩니다.

<!-- section: next -->
### 다음에 할 일

아무 일도 없으면 휴대폰 카메라로 케이스 왼쪽 면의 적외선 LED를 확인하세요(보라색으로 반짝입니다).

<!-- feature: subghz-spectrum -->
## 스펙트럼 보기

**메뉴 위치:** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### 하는 일

무선 대역이 얼마나 붐비는지 실시간 막대그래프와 흘러가는 워터폴, 마커로 보여 줍니다.

<!-- section: when -->
### 언제 쓰나요

리모컨, 센서, 경보기가 송신하고 있는지 보거나 조용한 채널을 찾을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 수신 전용이며 송신하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 2. Sub-GHz를 열고 6. Spectrum View를 선택한 뒤 휠을 누릅니다.
2. 휠을 누르면 대역 프리셋이 바뀝니다. 휠을 돌리면 마커가 움직입니다.
3. OK를 누르거나 휠을 길게 누르면 나옵니다.

![스펙트럼 보기: 선택된 메뉴 항목](../images/subghz-spectrum-menu.png)

![스펙트럼 보기: 작동 중인 실행 화면](../images/subghz-spectrum-run.png)

<!-- section: result -->
### 결과의 의미

봉우리는 송신 중인 기기입니다. 평평한 선은 그냥 조용한 대역일 수 있으니, 근처에서 리모컨을 눌러 화면이 작동하는지 확인하세요. "CC1101 not detected"는 무선 모듈이 없다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

본 신호를 3. Capture Remote로 캡처하세요.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
