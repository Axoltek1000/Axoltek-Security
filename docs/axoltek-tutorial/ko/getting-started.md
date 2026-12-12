<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 시작하기

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

조작법은 한 번만 익히면 됩니다. 장치의 모든 기능이 같은 방식으로 조작됩니다.

<!-- feature: start-controls -->
## 버튼, 휠, BACK

<!-- section: what -->
### 하는 일

장치에는 돌리고 누를 수 있는 휠과, 화면에서 OK 또는 BACK이라고 부르는 별도의 옆 버튼이 있습니다. 돌리면 선택이 움직이고, 휠을 누르면 선택한 항목이 열리거나 시작되며, BACK은 뒤로 가거나 멈춥니다.

펌웨어 v2.9.9부터 옆 버튼은 모든 화면에서 뒤로(BACK) 키입니다. BACK은 항상 한 단계 뒤로 가며, 송신·저장·삭제를 하거나 YES로 답하는 일은 절대 없습니다. 삭제 질문은 항상 NO가 선택된 상태로 시작합니다. 이 가이드에서 "OK를 눌러 뒤로 가기"나 "OK로 멈춤"이라고 하면 이 옆 버튼을 뜻합니다.

<!-- section: when -->
### 언제 쓰나요

PC 없이 장치를 쓸 때마다.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 메뉴를 돌아다니는 것만으로는 아무것도 시작되지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 메인 메뉴에서 휠을 돌려 아홉 개 모듈(1. Wi-Fi부터 9. Settings까지) 중 하나를 선택합니다.
2. 휠을 눌러 모듈의 목록을 엽니다. 첫 항목이 선택되어 있습니다.
3. 휠을 돌려 원하는 항목으로 간 뒤 휠을 눌러 시작합니다.
4. BACK을 누르면 목록이 닫힙니다. 마지막 항목 [Back to Main]을 골라도 됩니다.
5. 바로 가기: 메인 메뉴에서 OK를 누르면 해당 모듈의 주요 항목이 시작됩니다(Sub-GHz는 3. Capture Remote, Settings는 목록 열기).
6. 기능 화면에서는 휠을 약 1초 동안 길게 누르면 화면에서 나옵니다.

![버튼, 휠, BACK: 메인 메뉴](../images/start-controls-home.png)

<!-- section: result -->
### 결과의 의미

선택된 줄이 현재 위치를 보여 줍니다. 기능이 끝나면 시작했던 목록으로 돌아옵니다.

<!-- section: next -->
### 다음에 할 일

다음의 실행 화면 설명을 읽고 Settings > 16. Hardware Self-Test를 해 보세요.

<!-- feature: start-runscreen -->
## 실행 화면(카운트다운, 중지, 시간 연장)

<!-- section: what -->
### 하는 일

모든 스캔, 캡처, 수신은 같은 실행 화면을 엽니다. 기능 이름, "Listening 00:12/00:30" 같은 카운트다운, 진행 막대, 실시간 줄, 그리고 바닥글이 있습니다. 바닥글은 "BACK/Click=Stop Turn=+15s"(늘릴 수 있는 시간이며 항목마다 다릅니다)이거나, 시간을 늘릴 수 없을 때는 "BACK or Click = Stop"입니다.

시간이 정해진 항목은 모두 예상 시간을 보여 줍니다. 훑기 작업(Wi-Fi 스캔, LAN 기준선, Show LAN Devices, Net diagnostics, 자가 진단)은 시간이 다 되기 전에 끝날 수 있으며, 이는 중지가 아니라 완료로 처리됩니다. 캡처 항목(IR 캡처, Sub-GHz 캡처, NFC 읽기)은 무언가를 잡는 즉시 멈춥니다. 실행 중에도 GUI 연결은 유지되며, GUI의 Stop 버튼도 작동합니다.

<!-- section: when -->
### 언제 쓰나요

기능이 잠깐 이상 걸릴 때마다.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 실행 화면 자체는 아무것도 송신하거나 확인하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 아무 스캔이나 시작합니다. 예: Sub-GHz > 3. Capture Remote.
2. 카운트다운을 봅니다. 휠을 한 칸 돌리면 바닥글에 표시된 시간만큼 늘어납니다(예: "Turn=+15s"). 바닥글에 "Turn="이 없으면 시간을 늘릴 수 없습니다.
3. 언제든 BACK이나 휠을 누르면 멈춥니다. 장치는 순식간에 멈춥니다.
4. 종료 카드를 읽고 휠이나 OK를 눌러 계속합니다.

![실행 화면(카운트다운, 중지, 시간 연장): 작동 중인 실행 화면](../images/start-runscreen-run.png)

<!-- section: result -->
### 결과의 의미

종료 카드는 항상 네 가지 중 하나입니다. DONE: 무언가를 찾았거나, 훑기 작업이 일찍 끝나 완료되었습니다. NOTHING FOUND: 무선이 (거의) 내내 들었지만 아무것도 없었습니다. ERROR: 부품이 없거나 작동하지 않습니다(이유 표시). STOPPED: 일찍 멈췄으므로 결과는 일부입니다.

<!-- section: next -->
### 다음에 할 일

ERROR가 나오면 Settings > 16. Hardware Self-Test를 실행하세요. NOTHING FOUND가 나오면 더 가까이 가서 다시 하거나 더 오래 수신하세요.

<!-- feature: start-btmode -->
## 블루투스 모드

<!-- section: what -->
### 하는 일

블루투스를 쓰려면 장치를 다시 시작해야 합니다. 음성과 Wi-Fi가 블루투스와 함께 메모리에 들어가지 않기 때문입니다. 장치는 블루투스 모드로 다시 시작하고(약 10초) 블루투스 항목을 실행한 뒤, 직접 나갈 때까지 그 모드에 머뭅니다.

<!-- section: when -->
### 언제 쓰나요

다음 항목을 고르면 저절로 전환됩니다: 4. BLE & 2.4G > 1. BLE Device Scan, 2. Tracker/Skimmer, 4. BadBLE HID Test, 7. Voice & Mic > 4. Pair BT Headset, 9. Settings > 5. Pair BT Audio/Mic. GUI가 자가 진단의 BLE 부분을 실행할 때도 마찬가지입니다.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 모드 전환은 다시 시작하는 것뿐이며, 아무것도 보내지 않고 직접 고르지 않은 기능을 시작하지도 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 블루투스 항목을 고릅니다. 예: 4. BLE & 2.4G > 1. BLE Device Scan.
2. 화면에 "Restarting into Bluetooth mode (~10 s)"가 표시되고 장치가 다시 시작됩니다.
3. 이제 머리글에 BT MODE가 표시되고 스캔이 저절로 시작됩니다. BadBLE만 예외입니다. 자기 줄에서 "BT MODE READY / Not started automatically. / Press the wheel on it"을 표시하고 기다리므로, 휠을 직접 눌러야 합니다.
4. 나가려면 BLE 메뉴에서 BACK을 누르거나(또는 거기서 [Back to Main]을 고르거나), 장치를 5분 동안 그대로 두거나, Wi-Fi 또는 음성 항목을 고릅니다. 장치가 일반 모드로 다시 시작됩니다(약 10초).

![블루투스 모드: 재시작 카드](../images/start-btmode-restart.png)

![블루투스 모드: BT MODE 머리글이 표시된 BLE 메뉴](../images/start-btmode-header.png)

<!-- section: result -->
### 결과의 의미

결과는 재시작 뒤에도 남아 GUI와 보고서에 전달됩니다. 블루투스 모드에서는 웨이크 워드와 음성 명령이 꺼지고 Wi-Fi도 꺼질 수 있으므로, GUI는 USB 케이블로 연결하세요. "BT MODE FAILED"는 블루투스가 두 번 연속 시작되지 않아 장치가 일반 모드로 돌아갔다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

블루투스 무선 자체를 점검하려면 장치가 블루투스 모드에 있을 때 Settings > 16. Hardware Self-Test를 실행하세요.

<!-- feature: start-pairing -->
## GUI와 페어링

**메뉴 위치:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### 하는 일

PC의 Axoltek 플랫폼 GUI를 장치와 연결해 Wireless 탭에서 실시간 실행을 보고, 스캔을 시작하고, 결과를 읽을 수 있게 합니다.

<!-- section: when -->
### 언제 쓰나요

장치를 PC와 처음 쓸 때, 또는 공장 초기화 뒤.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. USB 케이블로는 코드 없이 페어링됩니다. Wi-Fi로는 장치에 표시되는 6자리 코드가 필요하고, 틀린 코드는 잠깁니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. USB 케이블로 장치를 PC에 연결합니다.
2. GUI에서 Wireless 탭을 열고 페어링 모드 Auto(또는 USB Serial)를 고른 뒤 Verify & Pair를 누릅니다.
3. 케이블이 없으면: PC를 장치의 Wi-Fi 핫스팟 Axoltek-Field-Pair에 연결하고 GUI에서 그 모드를 고른 뒤, 장치에서 9. Settings > 4. GUI Pairing Code를 열어 6자리 코드를 GUI에 입력합니다.
4. 장치의 BACK을 눌러 코드 화면을 닫습니다.

![GUI와 페어링: 선택된 메뉴 항목](../images/start-pairing-menu.png)

<!-- section: result -->
### 결과의 의미

GUI에 장치가 페어링됨으로 표시되고 화면과 상태가 보이기 시작합니다. 네트워크 트랩 켜기나 실행 시작처럼 GUI에서 바꾸는 작업에는 USB 케이블이 필요합니다.

블루투스 모드로 들어가거나 나오느라 다시 시작한 뒤, GUI는 USB 연결이면 저절로 다시 페어링하고, Wi-Fi 연결이면 코드를 다시 묻습니다.

개인정보 보호 모드는 화면 사진을 찍을 때 GUI나 USB 케이블로 켜며, 페어링 코드, 주소(192.168.x.x), 네트워크 이름(WiFi-01), 하드웨어 주소, NFC 카드 ID, 블루투스 이름, 시계를 가립니다. 블루투스 모드 재시작 뒤에도 켜진 채로 유지되지만, 장치 전원을 끄면 꺼집니다.

<!-- section: next -->
### 다음에 할 일

GUI의 '실시간 실행, 자가 진단, 캡처 분석' 카드에서 실행을 지켜보고, 그 카드의 장치 가이드 버튼으로 이 가이드를 엽니다.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
