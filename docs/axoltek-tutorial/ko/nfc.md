<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# NFC 카드와 태그(13.56 MHz)

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

메뉴 3은 장치 뒷면에 대는 출입 카드, 교통 카드, 태그를 읽고 복제가 얼마나 쉬운지 알려 줍니다.

<!-- feature: nfc-capture -->
## NFC 카드 캡처

**메뉴 위치:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### 하는 일

최대 15초 동안 13.56 MHz 카드를 찾아 ID와 종류(MIFARE Classic, DESFire EV1/EV2/EV3, NTAG 등)를 읽고 보안 판정과 함께 저장합니다(8칸). 카드를 읽는 즉시 멈추며, 휠을 돌리면 +15초 늘어납니다. 리더는 13.56 MHz 카드와 태그(MIFARE, DESFire, NTAG, ISO 14443)만 읽을 수 있으며, 125 kHz 근접 카드나 키 포브는 읽지 못합니다.

<!-- section: when -->
### 언제 쓰나요

내 출입 카드나 교통 카드가 얼마나 안전한지 확인할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 읽기만 합니다. 내 카드만 읽으세요. 회사 출입증은 절대 복제하지 마세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 3. NFC를 열고 1. Capture NFC Badge를 선택한 뒤 휠을 누릅니다.
2. 카드를 장치 뒷면에 평평하게 댑니다. 아무것도 찾지 못하면 뒷면과 가장자리 위로 카드를 천천히 움직여 보세요.
3. 나타난 카드를 읽고 휠이나 OK를 누릅니다.

![NFC 카드 캡처: 선택된 메뉴 항목](../images/nfc-capture-menu.png)

![NFC 카드 캡처: 작동 중인 실행 화면](../images/nfc-capture-run.png)

<!-- section: result -->
### 결과의 의미

UID와 종류가 표시됩니다. GUI의 분석 목록에서 CLONEABLE 또는 DEFAULT-KEYS는 High(복제 가능), 기본 키가 없는 MIFARE Classic은 Medium, DESFire EV2/EV3는 HARDENED(Low)입니다. "PN532 not detected"는 리더 고장이지 빈 결과가 아닙니다. 15초를 다 채운 뒤의 "NOTHING FOUND"는 고장이 아닙니다. 범위 안에 13.56 MHz 카드가 없었다는 뜻입니다. 카드에 이유가 나옵니다: "Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges." 많은 건물 출입 태그와 오래된 근접 카드는 125 kHz라서 이 하드웨어로는 전혀 읽을 수 없습니다. 휴대폰의 NFC 리더로 카드 종류를 확인하세요. 화면 사진에서는 카드 ID(UID)가 가려져 있습니다.

<!-- section: next -->
### 다음에 할 일

이어서 2. MIFARE Key Audit를 실행하세요. High라면 DESFire EV2/EV3 카드로 바꿀 계획을 세우세요.

<!-- feature: nfc-keyaudit -->
## MIFARE 키 점검

**메뉴 위치:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### 하는 일

마지막으로 캡처한 카드에 잘 알려진 공장 기본 키를 시도합니다.

<!-- section: when -->
### 언제 쓰나요

MIFARE Classic 카드를 캡처한 뒤.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 내 카드를 읽기만 합니다. 키 자체는 PC로 보내지거나 보고서에 적히지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 카드를 캡처합니다(1. Capture NFC Badge).
2. 3. NFC를 열고 2. MIFARE Key Audit를 선택한 뒤 휠을 누릅니다.
3. 결과 카드가 나올 때까지 카드를 뒷면에 대고 있습니다. 시간이 더 필요하면 휠을 돌려 +15초로 늘립니다.

![MIFARE 키 점검: 선택된 메뉴 항목](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### 결과의 의미

빨간 "MIFARE KEY VULNERABLE!"는 카드가 아직 공장 기본 키를 써서 읽고 복제할 수 있다는 뜻입니다. "Default Keys Rejected"는 좋은 결과입니다. STOPPED나 리더 고장이면 판정이 없습니다.

거부 카드는 이제 "KeyA sector-0 only: 4/4 rejected"로 표시됩니다. 섹터 0의 키 A만 공장 키 4개로 시험했으므로 모든 섹터가 안전하다는 뜻은 아닙니다.

<!-- section: next -->
### 다음에 할 일

카드 공급업체에 키 변경을 요청하거나 DESFire EV2/EV3로 바꾸세요.

<!-- feature: nfc-saved -->
## 저장한 태그: 에뮬레이트 또는 복제

**메뉴 위치:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### 하는 일

캡처한 카드를 나열합니다. 하나를 고르면 장치가 4초 동안 그 카드인 척합니다. 목록 다음 줄은 처음 저장한 카드를 빈 카드에 기록합니다.

<!-- section: when -->
### 언제 쓰나요

내 리더가 복사한 카드 ID를 받아들이는지 시험할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 다른 장비에 작용합니다(카드 에뮬레이션과 기록). 내 리더와 내 카드에만 쓰세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 3. NFC를 열고 3. Saved Tags / Play를 선택한 뒤 휠을 누릅니다.
2. 저장한 태그로 가서 휠을 누르고, 4초 안에 장치 뒷면을 리더에 댑니다.
3. 복제하려면 태그 다음 줄을 고르고 빈 카드나 '매직' 카드를 뒷면에 댑니다.
4. 마지막 줄을 골라 나옵니다. 주의: [Clear Saved NFC Tags]는 저장된 태그를 확인 없이 한꺼번에 모두 지웁니다.

![저장한 태그: 에뮬레이트 또는 복제: 선택된 메뉴 항목](../images/nfc-saved-menu.png)

<!-- section: result -->
### 결과의 의미

"NFC READER POLLED!"는 리더가 장치와 통신했다는 뜻입니다. 문이나 리더가 받아들였다면 그 시스템은 카드 ID만 믿고 있습니다. "NFC TAGS CLEARED"는 Clear 줄이 목록을 비웠다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

High 결과 항목으로 기록하고 더 강한 카드(DESFire EV2/EV3)와 리더 설정 개선을 계획하세요.

<!-- feature: nfc-reset -->
## PN532 버스 재설정

**메뉴 위치:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### 하는 일

NFC 리더와 배터리 측정기와의 연결을 다시 시작합니다.

<!-- section: when -->
### 언제 쓰나요

NFC 읽기에서 리더가 없다고 나오거나 계속 실패할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 연결만 다시 시작합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 3. NFC를 열고 4. Reset PN532 Bus를 선택한 뒤 휠을 누릅니다.
2. 카드를 읽고 휠을 누릅니다.

![PN532 버스 재설정: 선택된 메뉴 항목](../images/nfc-reset-menu.png)

<!-- section: result -->
### 결과의 의미

"PN532 (0x24): ONLINE"이면 리더가 돌아왔습니다. STANDBY는 아직 응답하지 않는다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

STANDBY가 계속되면 모듈을 다시 끼우고 Settings > 16. Hardware Self-Test를 실행하세요.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
