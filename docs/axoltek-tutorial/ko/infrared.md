<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 적외선

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

메뉴 5는 TV, 프로젝터, 선풍기, 조명, 히트펌프(에어컨) 리모컨을 다룹니다. 적외선에는 보안이 전혀 없어서 복사한 코드는 그대로 작동합니다. 적외선 LED와 적외선 수신부는 모두 케이스 왼쪽 면에 있으므로, 항상 왼쪽 면("LEFT side IR window")을 리모컨이나 가전 쪽으로 향하세요. 펌웨어 v2.9.8부터 2. Universal Remote는 카테고리 선택 화면 UNIVERSAL REMOTE를 엽니다. 카테고리(TV, 프로젝터, 사운드바, 셋톱박스, 히트펌프 끄기 전용, 선풍기, LED 조명, 공기청정기)별 전원 스윕과 Find my brand, Learn or capture, My remotes가 있습니다. v2.9.7부터 5. Home Remotes가 내 가전의 일상 리모컨이 되고, 6. Rooms에서 방별로 볼 수 있습니다.

<!-- feature: ir-capture -->
## 적외선 리모컨 캡처

**메뉴 위치:** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### 하는 일

적외선 리모컨의 버튼 입력을 최대 20초 동안 기다렸다가(코드를 잡는 즉시 멈추며, 휠을 돌리면 +20초) 1 µs 하드웨어 타이밍으로 기록합니다. NEC, Samsung, Sony(12, 15, 20비트), Panasonic, Philips RC5/RC6, LG, Sharp, JVC를 해독하고, v2.9.6부터는 RCA, Midea24, RC6-6-32(Windows Media Center), Symphony도 해독합니다. 그 밖의 신호는 원시 타이밍으로 보관합니다. 여러 조각으로 나뉘어 오는 긴 히트펌프/에어컨 코드는 하나의 완전한 프레임으로 합칩니다(최대 4조각). 버튼을 누르고 있을 때 코드가 반복되는지도 기록한 뒤 저장합니다.

<!-- section: when -->
### 언제 쓰나요

내 TV, 프로젝터, 에어컨 리모컨을 복사하거나, 어떤 장비를 적외선으로 조작할 수 있는지 알아볼 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 수신만 합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 5. Infrared를 열고 1. Capture IR Remote를 선택한 뒤 휠을 누릅니다.
2. 화면에 "Aim at LEFT side IR window"가 나옵니다. 리모컨을 장치 왼쪽 면에 가까이 대고 버튼을 한 번 누릅니다.
3. 카드를 읽습니다.

![적외선 리모컨 캡처: 선택된 메뉴 항목](../images/ir-capture-menu.png)

![적외선 리모컨 캡처: 작동 중인 실행 화면](../images/ir-capture-run.png)

<!-- section: result -->
### 결과의 의미

"IR SAVED TO REMOTE LIST!"와 함께 프로토콜, 주소와 명령(또는 원시 에지 수), 들린 반복 횟수, 재전송 시 보내는 프레임 수가 표시됩니다. 모든 적외선 코드는 복사할 수 있으며(Info), 보안 장비에서만 문제가 됩니다. "Frame incomplete: retry"는 긴 코드를 중간까지만 잡았다는 뜻이니 버튼을 다시 누르세요. "IR receiver stuck LOW"는 고장이며 햇빛이나 조명 때문인 경우가 많습니다. "RMT ... busy"는 수신 하드웨어를 시작하지 못했다는 뜻이니 자가 진단을 실행하세요.

카드에서 **Teach & test(학습 및 테스트)**도 선택할 수 있습니다. 휠을 누른 뒤 같은 리모컨 버튼을 2번 더 누르세요. 기기가 캡처를 비교하여(같은 디코딩 코드 또는 허용 범위 안의 원시 타이밍) TEACH: CONSISTENT 또는 TEACH: INCONSISTENT를 표시합니다. 캡처는 송신하지 않습니다.

<!-- section: next -->
### 다음에 할 일

"3. Saved Remotes (Play)"에서 재전송해 작동하는지 확인하세요. 리모컨 전체(모든 버튼과 이름)를 보관하려면 대신 홈 리모컨의 Learn a remote를 사용하세요.

TV나 장비에서 실제로 작동하는 재전송을 찾으려면 학습 및 테스트를 사용하세요(저장된 IR 리모컨 참고).

<!-- feature: ir-universal -->
## Universal Remote (카테고리별 전원 스윕, 브랜드 찾기, 학습, 내 리모컨)

**메뉴 위치:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### 하는 일

펌웨어 v2.9.8부터 2. Universal Remote는 UNIVERSAL REMOTE 화면을 엽니다. 카테고리별로 정리된 미리 프로그래밍된 리모컨으로, Axoltek 자체 표와 오픈 라이선스 컬렉션에서 가져온 약 1,070개의 코드 세트를 담고 있습니다(NOTICE와 PROVENANCE 파일이 소스 코드와 함께 제공됨). 카테고리는 TV, Projector, Soundbar / AV, Set-top box, Heat pump / AC (OFF), Fan, LED light, Air purifier이고, 그다음 Learn or capture와 My remotes가 있습니다. 각 카테고리에는 다음이 있습니다.

- **Power sweep**: 한 번 누르면 뉴질랜드 인기 순서대로 각 브랜드의 전원 코드를 보냅니다(TV: 약 300개 코드). 화면에 브랜드가 표시됩니다. 히트펌프와 에어컨에서는 **OFF sweep**이며 각 브랜드의 끄기 코드만 보냅니다.
- **TV power sweep (quick)** (TV만): 예전 9개 브랜드 스윕과 그 뒤의 433.92 MHz 버스트.
- **Find my brand**: 브랜드(또는 "I don't know the brand")를 고르고 그 코드 세트를 한 번 누를 때마다 하나씩 시험합니다.
- **Brand list A-Z**: 같은 기능을 브랜드 알파벳 순서로 보여 줍니다.

Learn or capture는 내 리모컨을 버튼별로 복사하고, My remotes는 찾았거나 학습했거나 설치한 모든 리모컨을 보여 줍니다. 끄기 스윕으로 찾은 히트펌프 / 에어컨에는 끄기 코드만 있습니다. 전체 제어(모드, 온도, 풍량)에는 Heat pump / AC > Full remote set-up을 사용하세요(아래 히트펌프 / 에어컨 리모컨 항목 참고).

<!-- section: when -->
### 언제 쓰나요

어떤 코드를 쓰는지 모르는 TV, 프로젝터, 사운드바, 셋톱박스, 선풍기, LED 조명, 공기청정기를 켜거나 끌 때(예: 방문한 집에서), 히트펌프를 끌 때, 또는 적외선 기기가 시야 안의 어떤 리모컨에도 따른다는 것을 보여 줄 때 사용합니다.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 스윕, Find my brand, 테스트 송신, 내 리모컨은 적외선을 보냅니다(빠른 TV 스윕은 433.92 MHz 버스트도 보냄). 스윕은 기기의 휠을 눌러야만 시작되며, 브랜드마다 코드 하나를 짧은 간격으로 보냅니다. OK를 누르면 즉시 멈춥니다. 그 밖의 모든 전송은 각각 휠을 한 번 눌러야 합니다. GUI는 스윕의 시작 카드만 열 수 있습니다(TRANSMIT 입력 확인 필요). 목록을 이동할 수는 있지만 스윕이나 전송을 시작할 수는 없으며, 이때 기기에는 "Press the wheel on device"가 표시됩니다. 모든 코드는 기기 종류별로 검사됩니다. 히트펌프와 에어컨에는 끄기 코드만 보내고, 히터는 스윕하지 않으며, 대문, 차고 문, 경보기, 잠금장치, 차량은 거부됩니다. GUI의 Universal Remote 버튼(입력 확인 필요)도 빠른 TV 스윕의 시작 카드만 엽니다. 스윕은 기기의 휠을 눌러야 시작됩니다. 내 기기 또는 소유자의 허락을 받은 기기에만 사용하세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 5. Infrared를 열고 2. Universal Remote를 선택한 다음 휠을 누릅니다. UNIVERSAL REMOTE 목록이 열립니다(돌려서 이동, 휠을 눌러 열기, OK로 뒤로).
2. 카테고리(예: TV)를 고른 다음 Power sweep을 고릅니다(Heat pump / AC: OFF sweep).
3. 기기의 왼쪽 면을 1-3 m 거리에서 가전제품 쪽으로 향하고 시작 카드에서 휠을 누릅니다. 각 브랜드의 코드가 화면에 이름과 함께 차례로 전송됩니다.
4. 가전제품이 반응하면 바로 휠을 누릅니다("it reacted"). OK를 누르면 스윕이 멈춥니다.
5. OK로 멈췄거나 스윕이 끝났다면 "DID IT REACT?"에 답합니다. 반응했을 때만 YES로 돌리고 휠을 누르세요. 처음에는 NO가 선택되어 있습니다.
6. "WHICH ONE?"에서는 멈추기 바로 전의 코드가 표시됩니다. 휠을 눌러 다시 보내고, 돌려서 이전 또는 다음 코드로 이동합니다. 한 번 누를 때마다 한 번 전송됩니다.
7. 가전제품이 반응하면 YES로 답합니다. 해당 브랜드의 리모컨 전체가 저장되고("REMOTE BOUND") My remotes에 나타납니다. NO를 고르면 그 앞의 코드가 표시됩니다.
8. Find my brand 또는 Brand list A-Z: 브랜드를 고릅니다. 각 코드 세트에는 자체 SEND 카드가 있으며(휠 누르기), 그다음 DID IT REACT?에 답합니다.
9. Learn or capture: 종류를 고르고 내 리모컨의 각 버튼을 왼쪽 면 IR 창을 향해 캡처합니다. My remotes: 리모컨을 열고 버튼에서 휠을 눌러 전송합니다.

![Universal Remote: 메뉴 항목(강조 표시)](../images/ir-universal-menu.png)

<!-- section: result -->
### 결과의 의미

"REMOTE BOUND ... Saved as <id>": 해당 브랜드의 코드 세트가 작동했고 리모컨 전체가 저장되었습니다. "NO REACTION ... Nothing was saved.": 어떤 코드에도 반응하지 않았습니다. Find my brand, 다른 방향, 또는 Learn or capture를 시도하세요. "Not sent: <이유>"는 전송 검사가 그 코드를 거부했고 아무것도 보내지 않았다는 뜻입니다. 찾은 리모컨은 브랜드 이름이 들어간 Info 결과로 보고서에 저장됩니다. 적외선에는 비밀번호가 없어 시야 안의 누구나(창문 너머라도) 그 가전제품을 제어할 수 있습니다.

<!-- section: next -->
### 다음에 할 일

저장된 리모컨은 My remotes 또는 Home Remotes에서 사용하세요. GUI의 Home remotes 패널에서 Universal sweep은 카테고리 스윕을 기기에 준비합니다(TRANSMIT 입력, USB 케이블 연결). 휠은 여전히 기기에서 누릅니다. 적외선으로 제어하는 기기는 창밖에서 보이지 않게 두세요. 아무것도 반응하지 않으면 휴대폰 카메라로 케이스 왼쪽의 IR LED를 확인하세요.

<!-- feature: ir-home-files -->
## 리모컨 파일 가져오기와 내보내기 (GUI)

**메뉴 위치:** 플랫폼 GUI의 Home remotes 패널(Find my code, 가져오기, 설치된 리모컨). 기기를 USB 케이블로 연결해서 씁니다.

<!-- section: what -->
### 하는 일

내 컴퓨터의 리모컨 코드 파일을 읽어 검사하고, 홈 리모컨으로 기기에 설치합니다. 형식: Flipper .ir, Pronto Hex, LIRC (raw), IRDB CSV, Climate JSON. Flipper 파일에서는 NEC, NECext, Samsung32, SIRC, RC5, RC6, RCA, Pioneer와 raw 코드를 읽습니다. 다른 프로토콜은 경고와 함께 건너뛰며 추측하지 않습니다. 기기는 새 프로토콜 NECext, RC6-6-32(Windows Media Center), RCA, Pioneer, Denon, Symphony, Midea24, LEGO Power Functions도 송신할 수 있습니다. 같은 패널에서 기기의 리모컨 목록을 보고, 하나를 Flipper .ir 파일로 내보내고, 하나를 삭제할 수 있습니다.

서명된 라이브러리 팩(.axopack 파일)은 리모컨 코드를 추가하는 또 다른 방법입니다. 관리자가 플랫폼의 팩 도구로 만들고 서명합니다(개발자 안내는 [docs/CHANGELOG.md](../../CHANGELOG.md) 참고). 관리자가 릴리스 키를 만들기 전까지 기기는 모든 팩을 거부합니다. 팩에는 난방 기기나 보안 기기 종류(히터, 경보기, 대문, 잠금장치 등)가 절대 들어가지 않습니다.

<!-- section: when -->
### 언제 쓰나요

이미 가진 리모컨 파일을 다시 쓰거나, 기기에서 학습한 리모컨을 백업하거나, 기기의 리모컨을 정리할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 파일 검사와 설치는 USB 케이블로 코드를 올리기만 하며, 어떤 가전에도 아무것도 보내지 않습니다. 송신은 기기에서만, 한 번에 휠 한 번으로 합니다. IRDB CSV 파일에는 별도의 제한적 라이선스가 있습니다. 안내를 읽은 뒤, 직접 구한 파일만 내 기기용으로 가져오세요. IRDB 파일이나 출처를 모르는 파일로 만든 리모컨은 컴퓨터와 기기에만 남고 공유 패키지에서 제외됩니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 기기를 USB 케이블로 연결하고 GUI에서 Home remotes 패널을 엽니다.
2. 파일 가져오기에서 형식, 가전 종류, 파일 출처, 이름을 고른 뒤 코드 파일을 고릅니다(최대 512 KB).
3. IRDB CSV 파일이면 라이선스 안내를 읽고, 직접 구한 파일을 내 기기에만 쓴다는 확인 상자에 체크합니다.
4. 파일 검사 버튼을 누릅니다. 준비된 리모컨마다 기기에 설치 버튼을 누릅니다.
5. 기기의 리모컨 목록에서 목록 불러오기 버튼을 누릅니다. Export .ir은 리모컨을 파일로 저장하고, 삭제 버튼은 확인 후 지웁니다.

<!-- section: result -->
### 결과의 의미

검사 후 준비된 리모컨 수와 건너뛴 코드 수가 나옵니다. 설치하면 그 리모컨이 기기의 HOME REMOTES에 나타납니다. 512 KB보다 큰 파일은 읽지 않습니다. 히트펌프 / 에어컨 파일(Climate JSON)은 v2.9.9에서도 학습용으로만 저장되며 송신할 수 없습니다. 히트펌프를 완전히 제어하려면 기기에서 Heat pump / AC > Full remote set-up을 사용하세요.

<!-- section: next -->
### 다음에 할 일

기기에서 5. Infrared > 5. Home Remotes를 열고 이름으로 리모컨을 골라 버튼을 송신합니다(송신 한 번에 휠 한 번).

<!-- feature: ir-home-remotes -->
## Home Remotes (일상 리모컨, 큰 버튼, 테스터, 방향 맞추기와 도달 거리)

**메뉴 위치:** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### 하는 일

펌웨어 v2.9.7부터 5. Home Remotes는 기기를, 설정해 둔 가전(Find my code, Learn a remote 또는 GUI 가져오기)의 일상 리모컨으로 바꿉니다. HOME REMOTES 목록에는 다음이 있습니다.

- **이름별 리모컨.** 각각 전체 화면 리모컨 페이지를 엽니다. 페이지당 12개 버튼(전원, 볼륨, 음소거, 채널, 입력, 방향키와 OK, 숫자, 편성표, 재생 / 일시정지 / 정지, 되감기 / 빨리 감기)이 있고, 마지막 칸은 Options입니다.
- **By type**: TV, Sound / AV / players(사운드바, AV 리시버, DVD / Blu-ray, 게임기, 미디어 PC), Projector / screen, Set-top box / media(Freeview 박스, Roku 플레이어, Windows MCE / Kodi), Lights, Fans, Heaters, Heat pumps / AC, Other.
- **Big buttons: ON / OFF**: 글자가 크고 대비가 높은 리모컨으로, 가전마다 4~7개의 큰 버튼(예: TV의 Power, Vol +, Vol -, Ch +, Ch -, Mute)과 모든 버튼을 보여 주는 MORE가 있습니다.
- **Remote tester**: 리모컨이 작동하는지 확인합니다. 수신만 하고 아무것도 저장하지 않습니다.
- **Aim helper**: 무해한 키(Mute, Info 등)를 최대 6가지 방식(학습한 그대로, 2번 또는 3번 전송, 반송파 38, 36, 40 kHz)으로 시도하고 가전이 반응한 방식을 저장합니다.
- **Range test (1/3/5 m)**: 1, 3, 5 m에서 무해한 키를 10번 보내고 성공률을 보고서용으로 저장합니다.
- **Set up remotes**: 2. Universal Remote 화면(카테고리 선택 화면 UNIVERSAL REMOTE: 전원 스윕, Find my brand, Learn or capture, My remotes).

종류별 동작: 프로젝터의 끄기는 「Off x2」 버튼(1.5초 간격으로 두 번 전송)이고, 그 뒤 90초 동안은 켜기를 거부합니다(램프 냉각). 전동 스크린에는 Scr down, Scr up, Scr stop이 있습니다. LED 조명에는 켜기, 끄기, 밝기, 색상이 있으며 깜박임이나 스트로브 모드는 절대 보내지 않습니다. 학습한 히트펌프 / 에어컨 리모컨은 OFF만 보냅니다. 미리 설정된 리모컨(Heat pump / AC > Full remote set-up, 아래 참조)은 자체 히트펌프 리모컨 화면을 엽니다.

<!-- section: when -->
### 언제 쓰나요

매일 내 TV, 사운드바, 프로젝터, 셋톱박스, LED 조명의 리모컨으로. 크고 분명한 버튼을 좋아하는 가족에게는 Big buttons. 리모컨이 고장 난 것 같을 때는 테스터. 방 건너편에서 기기를 믿고 쓰기 전에는 방향 맞추기 도우미와 도달 거리 테스트.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 모든 버튼은 적외선을 보내며, 모든 전송은 기기 본체의 휠을 한 번 누르는 것입니다. 휠을 계속 누르고 있으면 Vol, Ch, 방향키, 밝기만 반복되며(초당 약 3회, 최대 10회) 손을 떼면 멈춥니다. GUI, 음성 명령, 원격 제어는 대신 누를 수 없습니다. 리모컨 페이지는 원격 선택, 회전, 뒤로를 거부하며, GUI에서 5. Home Remotes나 6. Rooms를 시작해도 아무것도 열리지 않고 아무것도 보내지 않습니다. 타이머나 예약으로 전송되는 일은 없습니다. 모든 전송은 가전 종류별 검사를 거칩니다. 히터를 켤 수 있는 버튼은 먼저 빨간 HEATER WARNING을 표시하고 반복되지 않습니다. 대문, 차고 문, 경보기, 잠금장치, 차량은 거부됩니다. 테스터는 수신만 합니다. 내 장비에만 쓰세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 5. Infrared를 열고 5. Home Remotes를 선택한 뒤 휠을 누릅니다. HOME REMOTES 목록이 열립니다(돌려서 이동, 휠을 눌러 열기, OK로 뒤로).
2. 이름으로 리모컨을 고르거나, By type에서 종류를 고른 뒤 리모컨을 고릅니다. 리모컨 페이지가 열립니다. 휠을 돌려 버튼 사이를 이동하고, 휠을 눌러 선택한 버튼을 한 번 보내고, OK로 돌아갑니다.
3. 볼륨, 채널, 방향키, 밝기를 빠르게 바꾸려면 그 버튼에서 휠을 누른 채로 있습니다. 0.5초 뒤부터 초당 약 3번, 최대 10번까지, 손을 뗄 때까지 다시 보냅니다.
4. Big buttons: 목록에서 「Big buttons: OFF」를 고르면 켜집니다(설정은 기억됩니다). 이후 리모컨은 4~7개의 큰 버튼으로 열리고, MORE는 모든 버튼을 보여 줍니다.
5. Options(전체 리모컨 페이지의 마지막 칸): 이 리모컨의 All buttons / Big buttons, Room, Aim helper, Range test (1/3/5 m), Button list / delete.
6. Remote tester: 이것을 고르고, 가지고 있는 리모컨을 기기의 왼쪽을 향해 겨눈 뒤 아무 버튼이나 누릅니다. 카드에 받은 코드와 그것이 내 리모컨의 것인지가 표시됩니다. OK로 멈춥니다.
7. Aim helper: 리모컨을 고르고, 기기의 왼쪽을 가전 쪽으로 향하게 한 뒤, 각 AIM 카드에서 휠을 눌러 테스트 키를 한 번 보내고 DID IT REACT?에 답합니다(반응했을 때만 YES).
8. Range test: 가전에서 1, 3 또는 5 m 떨어져 서서 리모컨과 거리를 고른 뒤, 10장의 RANGE 카드마다 휠을 누르고 전송할 때마다 DID IT REACT?에 답합니다. 다른 거리에서도 반복합니다. 히트펌프는 먼저 꺼 두세요. 테스트는 그 OFF 버튼을 보냅니다.
9. Set up remotes는 2. Universal Remote와 같은 화면(카테고리 선택 화면 UNIVERSAL REMOTE: 전원 스윕, Find my brand, Learn or capture, My remotes)을 엽니다.

![Home Remotes: 선택된 메뉴 항목](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### 결과의 의미

아래쪽에 "Sent: <버튼>"(누르고 있던 버튼은 "x N" 포함)이 표시됩니다. 이유가 붙은 "NOT SENT"는 송신 검사가 그 전송을 거부했다는 뜻입니다. 프로젝터를 끈 뒤에는 "OFF sent twice. Cooling down", "Cooling down: wait N s"는 아직 켜기가 거부된다는 뜻입니다. 히트펌프 / 에어컨은 "Learned remote: OFF only"를 표시합니다.

Aim helper: 「AIM SAVED」는 그 리모컨의 이후 전송이 그 방식을 쓴다는 뜻이고, 「NO VARIANT WORKED」는 아무것도 바뀌지 않았다는 뜻입니다. Range test: 「RANGE 3 m: 9/10」과 RELIABLE(9번 또는 10번 반응), PARTIAL(5~8번), UNRELIABLE(5번 미만). 10번 전에 멈춘 테스트는 NOT EVALUATED입니다. 각 결과는 Info로 보고서에 저장되고(기기의 측정값이지 집의 약점이 아닙니다), GUI의 Home remotes 패널 적외선 도달 거리 테스트에 표시됩니다. Remote tester: 「REMOTE WORKS: N HEARD」와 프로토콜, 코드. 「Nothing heard yet」이면 리모컨 배터리와 방향을 확인하세요.

<!-- section: next -->
### 다음에 할 일

각 리모컨을 방에 배정하고(Options > Room 또는 GUI) 6. Rooms를 쓰세요. TV와 히트펌프 실내기를 향해 1, 3, 5 m에서 도달 거리 테스트를 하세요. 학습한 히트펌프 리모컨은 OFF 버튼으로 테스트하고, 미리 설정된 리모컨은 자체 리모컨 화면의 「Send OFF now」로 1, 3, 5 m에서 확인합니다. 적외선으로 제어되는 장비는 창문에서 보이지 않게 두세요.

<!-- feature: ir-heat-pump -->
## 히트 펌프 / 에어컨 리모컨 (사전 프로그램, 모든 주요 브랜드)

**메뉴 위치:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### 하는 일

펌웨어 v2.9.9부터 장치는 버튼을 학습시키지 않아도 모든 주요 브랜드의 히트 펌프와 에어컨용 완전한 리모컨입니다. NZ 순서로 22개 브랜드(Panasonic, Mitsubishi Electric, Daikin, Fujitsu, Samsung, LG, Toshiba, Hitachi, Mitsubishi Heavy, Midea, Haier, Gree, Carrier, Kelvinator, Hisense, TCL, Electrolux, Sharp, Hyundai, Teco 등)의 리모컨 방식을 브랜드별 여러 모델 계열로 알고 있습니다. 설정은 계열마다 끄기 테스트 한 번입니다. 장치가 그 계열의 끄기 신호를 보내면 실내기가 꺼졌는지 답합니다. 저장된 리모컨은 전체 상태를 보여 줍니다: 전원, 모드(자동, 냉방, 난방, 제습, 송풍), 실내기 범위 안의 16-31 C 설정 온도, 바람 세기, 스윙, 실내기에 있는 경우 저소음 / 파워 / 절전, 실내기 자체 꺼짐 타이머. 장치 안에서는 독점 펌웨어가 IRremoteESP8266 라이브러리(v2.9.0, LGPL-2.1)로 신호를 만들고 그 프로토콜 번호 체계를 사용하며, 장치의 일반 적외선 송신부로 보냅니다. 플랫폼의 팩 빌더가 장치로 보내는 히트 펌프 카탈로그에는 프로토콜 정보(프로토콜 번호와 모델 번호, 온도 범위)만 들어 있고 라이브러리 코드는 없습니다.

<!-- section: when -->
### 언제 쓰나요

방 건너편에서 히트 펌프를 설정하고 싶을 때, 또는 원래 리모컨을 잃어버리거나 고장 났을 때 사용합니다. 적외선은 단방향이라 실내기는 응답하지 않으므로 화면에는 장치가 마지막으로 보낸 상태가 표시됩니다(토글 신호를 보내는 기종은 "~" 표시).

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 모든 전송은 OFF TEST 카드나 SEND 줄에서 장치 휠을 한 번 누르는 것입니다. 설정을 바꾸는 것만으로는 아무것도 보내지 않습니다. GUI는 상태를 준비하거나 설정을 여는 것만 할 수 있으며 대신 누를 수 없고, SEND에서의 원격 선택은 거부됩니다. 켜기 타이머나 일정은 없고 실내기 자체 꺼짐 타이머만 있습니다. 스윕과 장면은 끄기 전용으로 유지되고 히터도 끄기 전용입니다(히트 펌프는 히터가 아닙니다). 본인 장비에만 사용하세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 5. Infrared를 열고 2. Universal Remote를 선택한 뒤 휠을 누릅니다. Heat pump / AC, 그다음 Full remote set-up을 선택합니다.
2. 브랜드를 선택합니다(NZ 순서). "(learn only)" 표시 브랜드는 내장 코드가 없으니 Learn a remote나 끄기 스윕을 사용하세요.
3. "Try each in order"(권장) 또는 본인 리모컨에 인쇄된 모델을 선택합니다. 히트 펌프 자체 리모컨으로 켜고 장치의 왼쪽 면을 실내기에 향하게 합니다.
4. 각 OFF TEST 카드에서 휠을 한 번 누르면 그 계열의 끄기 신호를 보냅니다. 장치에서 DID IT TURN OFF?에 답합니다(기본값 NO). NO는 다음 계열을, YES는 리모컨을 저장하고 엽니다.
5. 히트 펌프 리모컨 화면에서 휠을 돌려 설정(Power, Mode, Temp, Fan, Swing, Quiet, Powerful, Econo, Off timer)을 고르고 휠을 눌러 바꿉니다. 바꾸는 동안에는 아무것도 보내지 않으며, 보내지 않은 변경이 있으면 맨 윗줄에 SEND*가 표시됩니다.
6. SEND를 선택하고 휠을 누르면 전체 상태를 한 번 보냅니다. "Send OFF now"는 바로 끄기를 보냅니다. OK로 돌아갑니다.
7. 나중에 5. Home Remotes(이름 또는 By type > Heat pumps / AC)에서 엽니다. GUI의 Home remotes 패널에서 상태를 준비하면 장치에 표시되고, SEND에서 휠을 누를 때만 전송됩니다.

<!-- section: result -->
### 결과의 의미

상태와 함께 "SENT"(예: "ON Heat 21C")가 나오면 신호가 나간 것입니다. "Unit state saved"는 장치가 추정 상태로 기억했다는 뜻이고, "State assumed (toggle)"는 토글 신호 기종임을 뜻합니다. 이유와 함께 "NOT SENT"가 나오면 송신 검사가 거부한 것입니다. "NONE TURNED IT OFF"는 그 브랜드의 어떤 계열도 동작하지 않았다는 뜻이며 아무것도 저장되지 않았습니다. 실내기에 시계가 필요하면 타이머 줄에 안내가 표시됩니다(먼저 PC에서 장치 시계를 동기화하세요).

<!-- section: next -->
### 다음에 할 일

히트 펌프를 방에 지정하고(Home Remotes의 옵션 또는 GUI) 앉는 자리에서 "Send OFF now"로 도달 거리를 확인하세요. 어떤 계열도 동작하지 않으면 Learn a remote를 사용하세요. 학습한 히트 펌프 버튼은 계속 끄기 전용입니다.

<!-- feature: ir-rooms -->
## 방

**메뉴 위치:** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### 하는 일

6. Rooms는 리모컨을 방별로 보여 줍니다: Lounge, Bedroom, Kids room, Garage, Kitchen, Dining room, Office, Outdoor(그리고 GUI 가져오기로 설정된 방). 각 방에는 리모컨 수가 표시되고, 그 뒤에 「No room」과 「How to put one in a room」이 있습니다. 방을 고르면 그 리모컨들이 보이고, 리모컨을 고르면 5. Home Remotes와 같은 리모컨 페이지가 열립니다. 방은 각 리모컨과 함께 기기의 홈 저장소에 저장됩니다.

<!-- section: when -->
### 언제 쓰나요

리모컨이 여러 개이고 방별로 생각할 때. 예를 들어 거실의 TV, 사운드바, 프로젝터를 함께.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 방에서 연 리모컨 페이지는 5. Home Remotes와 똑같이 적외선을 보냅니다. 전송마다 휠을 한 번 누르고, 저절로 보내지는 것은 없으며, 가전 종류별 검사도 같습니다. 방을 고르거나 바꾸는 것은 아무것도 보내지 않습니다. 내 장비에만 쓰세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 리모컨을 방에 넣기: 5. Home Remotes에서 리모컨을 열고 Options 칸, 그다음 Room을 고른 뒤 방(또는 No room)을 고릅니다. 「ROOM SAVED」가 확인입니다.
2. 5. Infrared를 열고 6. Rooms를 선택한 뒤 휠을 누릅니다.
3. 방을 고른 뒤 리모컨을 고릅니다. Home Remotes처럼 버튼을 보냅니다(전송마다 휠을 한 번 누름). OK로 돌아갑니다.
4. GUI에서(기기를 USB 케이블로 연결): Home remotes 패널 > Remotes on the device > Load list. 리모컨마다 방 선택 목록이 있고, 바꾸면 기기에 방이 저장됩니다.

![방: 선택된 메뉴 항목](../images/ir-rooms-menu.png)

<!-- section: result -->
### 결과의 의미

각 방에는 리모컨 수가 표시됩니다(예: 「Lounge (3)」). 「No remotes here yet.」는 방이 비어 있다는 뜻입니다. 「Home storage not ready.」는 홈 저장소가 마운트되지 않았다는 뜻입니다(9. Settings와 GUI의 Home 정보 참고). 리모컨이 사라진 것은 아닙니다.

<!-- section: next -->
### 다음에 할 일

방 이름은 기기와 내 백업에만 남고, 공개 보고서에서는 가려집니다. 자주 쓰는 리모컨은 매일 그 방에서 여세요.

<!-- feature: ir-saved -->
## 저장한 적외선 리모컨(재생)

**메뉴 위치:** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### 하는 일

캡처한 적외선 코드를 원래 리모컨과 같은 방식으로 보냅니다. 같은 프로토콜, 같은 반송파 주파수와 타이밍으로, 실제 버튼을 누른 것처럼 반복합니다. 목록은 Sub-GHz 저장 리모컨과 공유합니다.

<!-- section: when -->
### 언제 쓰나요

복사한 적외선 코드가 내 장비에서 작동함을 보여 줄 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 적외선을 송신합니다. 내 장비에 쓰세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 5. Infrared를 열고 3. Saved Remotes (Play)를 선택한 뒤 휠을 누릅니다.
2. IR 항목으로 돌려 휠을 누르면 Play, Delete, Back이 있는 카드가 열립니다. Play를 골라 보냅니다.
3. 장비가 반응하지 않으면 휠을 돌려 다른 반송파(36, 38, 40, 56 kHz)를 고르고 휠을 눌러 다시 보냅니다.
4. OK를 눌러 목록으로 돌아갑니다. 항목 하나를 지우려면 열어서 Delete를 고릅니다: "DELETE REMOTE N?"(Click = Yes, OK = No). [Clear All Remotes]는 "Delete all N remotes?"(Click = Yes, OK = No)에 답한 뒤에만 IR과 sub-GHz 항목을 모두 지웁니다(목록을 함께 씁니다).

**학습 및 테스트**(1. Capture IR Remote의 결과 카드에서):

5. 결과 카드에서 휠을 누른 뒤 같은 리모컨 버튼을 2번 더 누릅니다.
6. 휠을 눌러 테스트를 시작하고, 장치 왼쪽 면을 1~2 m 거리(시험된 거리)에서 장비 쪽으로 향한 뒤 SEND 카드에서 휠을 눌러 방식 하나를 보냅니다.
7. 기기에서 DID THE DEVICE RESPOND?에 답합니다. YES는 작동한 방식을 리모컨과 함께 저장하고, NO는 다음 방식을 제시합니다. OK를 누르면 중지합니다.

![저장한 적외선 리모컨(재생): 선택된 메뉴 항목](../images/ir-saved-menu.png)

<!-- section: result -->
### 결과의 의미

"IR SENT"는 프로토콜, 사용한 반송파, 보낸 프레임 수를 보여 줍니다. "IR PLAY FAILED"는 아무것도 보내지 못한 이유를 보여 줍니다. 원시 코드가 한 반송파에서만 동작한다면 그것이 리모컨의 반송파입니다. 일부만 저장된 원시 코드는 "RAW frame truncated"를 표시하고(목록에는 [!], 카드에는 "Play (locked)") 보내지 않습니다. 다시 캡처하세요. GUI의 '기기에 저장된 리모컨' 패널에도 같은 항목이 나오며, 항목마다 삭제 버튼이 있습니다.

학습 및 테스트는 다음 순서로 방식을 시도합니다: 디코딩된 프로토콜, 원시 타이밍, 반송파 38·36·40·56 kHz, 반복 1·2·3회, (원시 코드만) 수신기 보정 0·60·120 µs. 매번 보낼 때마다 기기의 휠을 눌러야 하며, GUI는 안내 표시와 취소만 합니다. YES는 방식을 저장하고(목록에 [T] 표시) "재전송 가능(롤링 코드·인증 없음)"으로 기록합니다. TV는 Info, IR로 문·게이트·경보를 제어하면 High입니다. 작동한 방식이 없으면 아무것도 저장하지 않고 결과에 그렇게 표시합니다.

<!-- section: next -->
### 다음에 할 일

적외선은 보호할 수 없습니다. 보안 관련 장비는 다른 방법으로 지키세요(수신부 가리기, 적외선 조작 끄기).

<!-- feature: ir-projector -->
## 프로젝터 적외선 시험

**메뉴 위치:** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### 하는 일

Epson/BenQ 전원 코드와 Sony 코드를 프로젝터나 디스플레이에 보냅니다.

<!-- section: when -->
### 언제 쓰나요

회의실 프로젝터를 방 안에서 끌 수 있는지 확인할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 휠을 누르는 순간 송신합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 장치 왼쪽 면(적외선 LED가 있는 곳)을 1~2 m 떨어진 프로젝터 쪽으로 향합니다.
2. 5. Infrared를 열고 4. Test Projector IR을 선택한 뒤 휠을 누릅니다.
3. 카드를 읽습니다.

![프로젝터 적외선 시험: 선택된 메뉴 항목](../images/ir-projector-menu.png)

<!-- section: result -->
### 결과의 의미

프로젝터가 반응했다면 방 안의 누구나 조작할 수 있습니다.

전송 후 장치가 "DID THE TARGET REACT?"라고 묻습니다. 프로젝터가 반응하는 것을 본 경우에만 YES를 고르세요. 그때만 결과로 저장됩니다.

<!-- section: next -->
### 다음에 할 일

중요하다면 프로젝터 설정에서 적외선 조작을 끄세요.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
