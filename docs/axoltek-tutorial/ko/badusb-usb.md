<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB와 USB 도구

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

메뉴 6에는 USB 보안 점검 목록과 SD 카드를 컴퓨터와 공유하는 도구가 있습니다.

<!-- feature: usb-hidcards -->
## USB 보안 점검 카드

**메뉴 위치:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### 하는 일

항목 1~4(Safe HID Verify, Run DuckyScript, Check USB Lockout, Reset HID State)는 USB 키보드 공격에 관한 점검 카드를 보여 줍니다. 잠긴 컴퓨터가 모르는 USB 키보드를 막는지 확인하세요. 이 펌웨어에서는 아무것도 입력하지 않습니다.

<!-- section: when -->
### 언제 쓰나요

USB 기기 정책을 검토할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 카드만 보여 줍니다. 키 입력 테스트 계열에 속하므로 GUI는 입력 확인을 요구합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 6. BadUSB HID를 열고 항목 1~4 중 하나를 선택한 뒤 휠을 누릅니다.
2. 카드를 읽고 휠을 누릅니다.

![USB 보안 점검 카드: 선택된 메뉴 항목](../images/usb-hidcards-menu.png)

<!-- section: result -->
### 결과의 의미

카드에는 점검 이름(예: "Win+R Lock-Screen Check")과 확인할 정책이 나옵니다.

카드 제목은 "GUIDANCE ONLY - not tested"입니다. 컴퓨터에 아무것도 보내지 않았으므로 통과가 아니라 점검 목록입니다.

<!-- section: next -->
### 다음에 할 일

컴퓨터의 USB 기기 제어 정책을 확인하세요.

<!-- feature: usb-sddrive -->
## USB SD 드라이브(USB 테스트 세션)

**메뉴 위치:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### 하는 일

USB 테스트 세션을 한 번 시작합니다. 컴퓨터가 장치의 SD 카드를 USB 드라이브(읽기 전용 또는 읽기/쓰기)로 봅니다. MicroSD 카드가 필요하며, 카드가 없으면 세션을 시작할 수 없습니다(Settings > 16. Hardware Self-Test의 MicroSD 줄을 확인하세요). 세션 중에는 GUI의 USB 연결이 끊기고, 끝나면 장치가 다시 시작됩니다.

<!-- section: when -->
### 언제 쓰나요

GUI 없이 SD 카드에서 캡처나 로그를 복사할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** USB 연결을 바꾸므로 휠을 직접 2초 동안 눌러야 하며 PC에서 시작할 수 없습니다. 읽기/쓰기 모드에서는 컴퓨터가 파일을 바꾸거나 지울 수 있습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 6. BadUSB HID를 열고 5. USB SD Drive를 선택한 뒤 휠을 누릅니다.
2. SD drive read-only(권장)로 가서 휠을 누릅니다.
3. 휠을 2초 동안 눌러 확인합니다(OK는 취소).
4. 파일을 복사한 뒤 장치에서 세션을 끝냅니다. 15분이 지나면 저절로 끝나고 장치가 다시 시작됩니다.

![USB SD 드라이브(USB 테스트 세션): 선택된 메뉴 항목](../images/usb-sddrive-menu.png)

<!-- section: result -->
### 결과의 의미

컴퓨터에 새 드라이브가 나타납니다. 다시 시작한 뒤에는 장치가 평소 USB 포트로 돌아옵니다.

<!-- section: next -->
### 다음에 할 일

다시 시작한 뒤 GUI를 다시 연결하세요.

<!-- feature: usb-info -->
## USB 모드와 빌드

**메뉴 위치:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### 하는 일

어떤 펌웨어 빌드(기본 또는 USB 도구)가 실행 중인지, 어떻게 바꾸는지 설명합니다.

<!-- section: when -->
### 언제 쓰나요

장치가 PC에서 예상대로 보이지 않을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 정보만 보여 줍니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 6. BadUSB HID를 열고 6. USB Mode / Build를 선택한 뒤 휠을 누릅니다.
2. 휠을 돌려 스크롤하고 OK를 눌러 나옵니다.

![USB 모드와 빌드: 선택된 메뉴 항목](../images/usb-info-menu.png)

![USB 모드와 빌드: 작동 중인 실행 화면](../images/usb-info-run.png)

<!-- section: result -->
### 결과의 의미

"USB MODE: DEFAULT BUILD" 또는 "TOOLS BUILD"와 복구 방법이 나옵니다.

<!-- section: next -->
### 다음에 할 일

v2.9.5부터는 배터리로 작동하는 중에 케이블을 뽑았다 다시 꽂은 뒤 PC가 장치를 보지 못하면, 기본 빌드가 몇 초 안에 스스로 PC에 다시 연결될 수 있습니다(아직 실제 하드웨어에서 확인되지 않았습니다). 그래도 PC가 장치를 보지 못하면 다시 뽑았다 꽂거나, 휠을 누른 채 케이블을 꽂아 복구 모드로 들어가세요.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
