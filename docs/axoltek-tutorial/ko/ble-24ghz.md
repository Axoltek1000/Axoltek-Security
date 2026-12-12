<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 블루투스(BLE)와 2.4 GHz

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

메뉴 4는 주변의 블루투스 저에너지 기기를 나열하고, 추적기를 찾고, 무선 키보드 수신기를 점검합니다. 블루투스 항목은 먼저 장치를 블루투스 모드로 다시 시작합니다([블루투스 모드](getting-started.md) 참고).

<!-- feature: ble-scan -->
## BLE 기기 스캔

**메뉴 위치:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### 하는 일

15초 동안 블루투스 저에너지 기기를 찾아 개수, 추적기, 카드 스키머로 의심되는 기기, 가장 강한 기기를 알려 줍니다.

<!-- section: when -->
### 언제 쓰나요

회의실 등에서 주변에 어떤 블루투스 기기가 있는지 볼 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 수신만 하지만 기기 이름과 주소는 개인정보일 수 있습니다. 필요한 것만 남기세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 4. BLE & 2.4G를 열고 1. BLE Device Scan을 선택한 뒤 휠을 누릅니다.
2. 화면에 "Restarting into Bluetooth mode (~10 s)"가 표시되고 장치가 다시 시작됩니다. 그다음 머리글에 BT MODE가 나오고 스캔이 15초 동안 저절로 실행됩니다(돌리면 +15초, BACK은 중지). 결과는 재시작 뒤에도 남아 GUI로 전달됩니다.
3. 카드를 읽습니다.

![BLE 기기 스캔: 선택된 메뉴 항목](../images/ble-scan-menu.png)

![BLE 기기 스캔: 작동 중인 실행 화면](../images/ble-scan-run.png)

<!-- section: result -->
### 결과의 의미

"BLE devices: N". 주황색으로 표시된 추적기는 살펴보세요. 화면 사진에서는 블루투스 기기 이름이 가려져 있습니다. "No BLE advertisers"는 무선은 작동했지만 근처에 아무것도 없었다는 뜻입니다. "The BLE radio did not start"는 고장입니다.

<!-- section: next -->
### 다음에 할 일

추적기에 집중하려면 2. Tracker/Skimmer를 쓰세요. 블루투스 모드에서 나가려면 이 메뉴에서 BACK을 누르거나, 장치를 5분 동안 그대로 두거나, Wi-Fi 또는 음성 항목을 아무거나 고르세요. 장치가 일반 모드로 다시 시작됩니다.

<!-- feature: ble-tracker -->
## 추적기와 스키머 찾기

**메뉴 위치:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### 하는 일

블루투스 모드에서 30초 동안 블루투스를 스캔하며, 알려진 추적기 종류(AirTag 같은 태그 등)와 스키머처럼 보이는 기기에 집중합니다.

<!-- section: when -->
### 언제 쓰나요

누군가 나를 추적하거나 카드 단말기가 조작되었다고 의심될 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 수신만 합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 4. BLE & 2.4G를 열고 2. Tracker/Skimmer를 선택한 뒤 휠을 누릅니다.
2. 블루투스 모드로 다시 시작된 뒤 30초 동안 천천히 움직입니다. 돌리면 +30초.
3. 카드를 읽습니다.

![추적기와 스키머 찾기: 선택된 메뉴 항목](../images/ble-tracker-menu.png)

<!-- section: result -->
### 결과의 의미

"Trackers:"에 찾은 추적기 종류가 나옵니다. 어디를 가든 따라오는 강한 신호가 경고 신호입니다.

<!-- section: next -->
### 다음에 할 일

가방과 차를 살펴보세요. 스키머라면 단말기 주인에게 알리세요. 블루투스 모드에서 나가려면 이 메뉴에서 BACK을 누르거나, 장치를 5분 동안 그대로 두거나, Wi-Fi 또는 음성 항목을 아무거나 고르세요. 장치가 일반 모드로 다시 시작됩니다.

<!-- feature: ble-mousejack -->
## nRF24 MouseJack 점검

**메뉴 위치:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### 하는 일

많은 무선 키보드와 마우스가 쓰는 2.4 GHz 채널을 훑어, 키 입력을 주입받을 수 있는 수신기를 찾습니다.

<!-- section: when -->
### 언제 쓰나요

내 무선 키보드와 마우스를 점검할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 수신만 합니다. 내 키보드와 마우스만 시험하세요. 이 기능에는 선택 사양인 nRF24 모듈이 필요합니다. 블루투스 모드는 필요하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 4. BLE & 2.4G를 열고 3. nRF24 MouseJack을 선택한 뒤 휠을 누릅니다.
2. 훑는 동안 근처에서 키보드나 마우스를 씁니다.
3. 카드를 읽습니다.

![nRF24 MouseJack 점검: 선택된 메뉴 항목](../images/ble-mousejack-menu.png)

<!-- section: result -->
### 결과의 의미

"RISK: HID Dongle Candidate!"는 취약할 수 있는 수신기가 보였다는 뜻입니다. "may not be fitted"가 붙은 ERROR는 이 보드에 nRF24 모듈이 없어 판정이 없다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

수신기 펌웨어(예: Logitech Unifying)를 업데이트하거나 블루투스 모델로 바꾸세요.

<!-- feature: ble-badble -->
## BadBLE HID 점검

**메뉴 위치:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### 하는 일

컴퓨터가 페어링할 수 있는 근처의 블루투스 키보드와 기타 입력 기기를 20초 동안 찾습니다(돌리면 +10초).

<!-- section: when -->
### 언제 쓰나요

내 컴퓨터가 모르는 블루투스 키보드와 페어링하지 않는지 확인할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 이 펌웨어에서는 스캔만 합니다. 다만 키 입력 테스트 계열에 속하므로 GUI는 입력 확인을 요구합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 4. BLE & 2.4G를 열고 4. BadBLE HID Test를 선택한 뒤 휠을 누릅니다. 장치가 블루투스 모드로 다시 시작되고 이 줄로 돌아와 "BT MODE READY / Not started automatically. / Press the wheel on it"을 표시합니다. 절대 저절로 시작하지 않으므로, 실행하려면 휠을 한 번 더 누르세요.
2. 카드를 읽습니다.

![BadBLE HID 점검: 선택된 메뉴 항목](../images/ble-badble-menu.png)

<!-- section: result -->
### 결과의 의미

"WARN: Open BLE HID in range"는 근처에서 블루투스 입력 기기가 알리고 있다는 뜻입니다. "PASS: No Rogue BLE HID Found"는 좋은 결과입니다.

<!-- section: next -->
### 다음에 할 일

컴퓨터가 사용자가 승인한 뒤에만 블루투스 기기와 페어링하도록 하세요. 블루투스 모드에서 나가려면 이 메뉴에서 BACK을 누르거나, 장치를 5분 동안 그대로 두거나, Wi-Fi 또는 음성 항목을 아무거나 고르세요. 장치가 일반 모드로 다시 시작됩니다.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
