<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 설정과 하드웨어 자가 진단

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

메뉴 9에는 장치 설정이 있습니다. 메인 메뉴에서 Settings가 선택된 상태로 OK를 누르면 이 목록이 바로 열립니다.

<!-- feature: settings-wifi -->
## Wi-Fi 연결

**메뉴 위치:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### 하는 일

네트워크를 찾아 하나를 고르고, 휠로 비밀번호를 입력해 저장합니다.

<!-- section: when -->
### 언제 쓰나요

네트워크 도구, NTP 시간, 인터넷 라디오, Ollama를 쓰기 전에.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 비밀번호는 장치에 저장되며 화면 사진에 나오지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 1. Connect Local WiFi를 선택한 뒤 휠을 누릅니다.
2. 내 네트워크로 가서 휠을 누릅니다.
3. 비밀번호를 입력합니다. 각 글자로 돌려 휠을 누릅니다. OK를 누르거나 [SAVE]를 골라 저장합니다.

![Wi-Fi 연결: 선택된 메뉴 항목](../images/settings-wifi-menu.png)

<!-- section: result -->
### 결과의 의미

장치가 네트워크에 연결되고 상태 표시줄에 연결됨이 나옵니다. Wi-Fi 정보는 GUI에서 보낼 수도 있습니다.

<!-- section: next -->
### 다음에 할 일

시계가 맞도록 시간대(7. Time Zone)를 설정하세요.

<!-- feature: settings-ai -->
## AI 연결(Ollama 호스트, API 키, 공급자)

**메뉴 위치:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### 하는 일

2. Set Ollama IP/Host와 3. Set LLM API Key는 휠로 입력합니다. 10. Add LLM / Voice는 클라우드 공급자를 GUI에서 추가한다고 안내합니다.

<!-- section: when -->
### 언제 쓰나요

AI 팁이나 음성 공급자를 쓸 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 키는 장치에 남으며 화면 사진에 나오지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 2. Set Ollama IP/Host를 선택한 뒤 휠을 누릅니다.
2. 주소와 포트(예: 192.168.x.x:11434, 실제 서버 주소로)를 입력하고 OK를 눌러 저장합니다.
3. 키는 3. Set LLM API Key에서 같은 방법으로 입력하거나 GUI에 붙여 넣습니다.

![AI 연결(Ollama 호스트, API 키, 공급자): 선택된 메뉴 항목](../images/settings-ai-menu.png)

<!-- section: result -->
### 결과의 의미

저장한 값은 7. Voice & Mic > 1. Ask Ollama Voice에서 쓰입니다.

<!-- section: next -->
### 다음에 할 일

"1. Ask Ollama Voice"로 시험해 보세요.

<!-- feature: settings-pairing -->
## GUI 페어링 코드

**메뉴 위치:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### 하는 일

GUI가 Wi-Fi로 페어링할 때 필요한 6자리 코드를 보여 주고, 새 코드를 만들 수도 있습니다.

<!-- section: when -->
### 언제 쓰나요

Wi-Fi 핫스팟으로 페어링할 때, 또는 이전 코드를 아는 PC를 끊어 낼 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 새 코드를 만들면 기존 Wi-Fi 세션도 모두 끝납니다. 이 화면은 이미지용으로 찍지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 4. GUI Pairing Code를 선택한 뒤 휠을 누릅니다.
2. 코드를 GUI에 입력합니다.
3. 새 코드를 만들려면 New PIN으로 돌려 휠을 누릅니다. BACK을 눌러 나옵니다.

![GUI 페어링 코드: 선택된 메뉴 항목](../images/settings-pairing-menu.png)

<!-- section: result -->
### 결과의 의미

GUI에 장치가 페어링됨으로 나옵니다.

<!-- section: next -->
### 다음에 할 일

'시작하기'의 'GUI와 페어링'을 참고하세요.

<!-- feature: settings-bt -->
## 블루투스 오디오/마이크 페어링

**메뉴 위치:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### 하는 일

Voice & Mic > 4와 같은 블루투스 오디오 화면입니다. 이 칩은 일반 블루투스 오디오를 지원하지 않습니다. 검색하면 장치가 블루투스 모드로 다시 시작됩니다(약 10초).

<!-- section: when -->
### 언제 쓰나요

이 제한을 확인할 때만.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 5. Pair BT Audio/Mic를 선택한 뒤 휠을 누릅니다.
2. 메시지를 읽고 마지막 줄을 골라 나옵니다.

![블루투스 오디오/마이크 페어링: 선택된 메뉴 항목](../images/settings-bt-menu.png)

<!-- section: result -->
### 결과의 의미

"BT AUDIO UNAVAILABLE".

<!-- section: next -->
### 다음에 할 일

내장 스피커와 마이크를 쓰세요. 블루투스 모드에서 나가려면 BLE 메뉴에서 BACK을 누르거나, 5분 동안 그대로 두거나, Wi-Fi 또는 음성 항목을 아무거나 고르세요.

<!-- feature: settings-clock -->
## 시계, 타이머, 시간대

**메뉴 위치:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### 하는 일

6. Set Clock & Timer는 요일과 시각, 카운트다운 타이머(끔, 5, 15, 30, 60분)를 설정합니다. 7. Time Zone은 시간대를 고르고 Wi-Fi로 시간을 맞춥니다.

<!-- section: when -->
### 언제 쓰나요

처음 쓸 때, 또는 시계가 틀렸을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 7. Time Zone을 선택한 뒤 휠을 누르고, 내 시간대로 돌려 휠을 누릅니다.
2. 직접 시간을 맞추려면 6. Set Clock & Timer를 엽니다. 항목으로 돌려 누르면 편집, 돌려서 값을 바꾸고 다시 누릅니다.
3. Save & Exit를 고르거나 OK를 눌러 저장합니다.

![시계, 타이머, 시간대: 선택된 메뉴 항목](../images/settings-clock-menu.png)

<!-- section: result -->
### 결과의 의미

Wi-Fi가 있으면 "TIME ZONE SET"과 "Synced"가 나옵니다. 없으면 시간대만 저장되고 나중에 맞춰집니다.

네트워크 시간이 없나요? 장치를 USB 케이블로 연결한 채 GUI의 'Home Assist 기반(저장소, 시계, 송신 지역)' 패널을 열고 '이 PC로 기기 시계 맞추기'를 누르세요. 장치가 PC의 시계를 가져옵니다('이 PC에서 기기 시계를 설정했습니다.').

<!-- section: next -->
### 다음에 할 일

더 할 일은 없습니다. 로그와 체크포인트에 정확한 시간이 붙습니다.

<!-- feature: settings-radio -->
## 인터넷 라디오와 장치 음량

**메뉴 위치:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### 하는 일

8. Internet Radio는 내장 스피커로 방송을 재생합니다(Wi-Fi 필요). 9. Device Volume은 삐 소리, 음성, 라디오의 음량을 정합니다.

<!-- section: when -->
### 언제 쓰나요

배경 음악을 틀거나 삐 소리를 크게 또는 작게 하고 싶을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 9. Device Volume을 선택해 휠을 누른 뒤, 돌려서 음량을 정하고 휠을 눌러 저장합니다.
2. 라디오는 8. Internet Radio를 열고 방송으로 돌려 휠을 누릅니다. 멈추려면 Stop을 고릅니다. OK는 음량을 올립니다.

![인터넷 라디오와 장치 음량: 선택된 메뉴 항목](../images/settings-radio-menu.png)

<!-- section: result -->
### 결과의 의미

"VOLUME SAVED"와 음량(0~21)이 나옵니다. "RADIO START FAILED"는 Wi-Fi가 없거나 방송에 닿지 못했다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

더 할 일은 없습니다.

<!-- feature: settings-display -->
## 화면 회전과 밝기

**메뉴 위치:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### 하는 일

11. Rotate Screen 180은 화면을 뒤집습니다. 12. Brightness/Stealth는 100%, 65%, 35%, Stealth(LED 링 끔)를 차례로 바꿉니다.

<!-- section: when -->
### 언제 쓰나요

왼손으로 쓰거나 눈에 띄지 않게 하고 싶을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 11. Rotate Screen 180 또는 12. Brightness/Stealth를 선택한 뒤 휠을 누릅니다.
2. 다시 누르면 계속 바뀝니다.

![화면 회전과 밝기: 선택된 메뉴 항목](../images/settings-display-menu.png)

<!-- section: result -->
### 결과의 의미

카드에 새 모드가 나오며, 저장되어 다시 시작해도 유지됩니다.

<!-- section: next -->
### 다음에 할 일

더 할 일은 없습니다.

<!-- feature: settings-clear -->
## 캡처 지우기

**메뉴 위치:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### 하는 일

저장한 리모컨, NFC 태그, 순찰 기록을 장치의 홈 저장소에 보관된 사본까지 포함해 모두 지웁니다. Wi-Fi와 AI 설정은 남습니다.

<!-- section: when -->
### 언제 쓰나요

시험이 끝난 뒤, 캡처한 신호가 장치에 남지 않도록.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 먼저 NO가 선택된 상태로 확인을 묻습니다. (저장 목록의 [Clear All Remotes]도 먼저 "Delete all N remotes?"라고 묻습니다. [Clear Saved NFC Tags] 줄은 묻지 않고 바로 지웁니다.) 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 13. Clear Captures를 선택한 뒤 휠을 누릅니다.
2. YES로 돌려 휠을 누르면 지우고, NO에서 휠을 누르면 취소합니다.

![캡처 지우기: 선택된 메뉴 항목](../images/settings-clear-menu.png)

<!-- section: result -->
### 결과의 의미

"CAPTURE VAULT CLEARED!": 저장 목록이 비워졌습니다. "VAULT NOT FULLY CLEARED"는 홈 저장소의 사본을 지우지 못했다는 뜻이며, 공장 초기화(Factory Reset)로 지울 수 있습니다.

<!-- section: next -->
### 다음에 할 일

지우기 전에 필요한 결과 항목을 보고서에 기록해 두세요.

<!-- feature: settings-protected -->
## 공장 초기화와 전원 끄기

**메뉴 위치:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### 하는 일

14. Factory Reset은 모든 설정, 키, 페어링 코드, 캡처를 지우고 장치를 다시 시작합니다. 15. Power Off Device는 전원을 끕니다.

<!-- section: when -->
### 언제 쓰나요

장치를 다른 사람에게 넘기기 전(초기화), 또는 배터리를 아끼고 싶을 때(전원 끄기).

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 둘 다 보호됩니다. 장치에서 직접만 고를 수 있고 PC나 음성으로는 실행할 수 없습니다. 초기화는 먼저 NO가 선택된 상태로 확인을 묻습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 14. Factory Reset 또는 15. Power Off Device를 선택합니다.
2. 휠을 누릅니다. 초기화라면 YES로 돌리고 휠을 눌러 확인합니다.

![공장 초기화와 전원 끄기: 선택된 메뉴 항목](../images/settings-protected-menu.png)

<!-- section: result -->
### 결과의 의미

초기화한 뒤에는 기본 설정과 새 페어링 코드로 다시 시작합니다.

<!-- section: next -->
### 다음에 할 일

GUI와 다시 페어링하고 Wi-Fi와 시간대를 설정하세요.

<!-- feature: settings-selftest -->
## 하드웨어 자가 진단

**메뉴 위치:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### 하는 일

9개 부품을 점검합니다. Sub-GHz 무선 CC1101(칩 ID와 실시간 잡음 시험), PN532 NFC 리더, 적외선 수신부, 2.4 GHz nRF24 모듈, MicroSD 카드, 마이크, 스피커 루프백, 내부 RAM, BLE 무선입니다. 각각 PASS 또는 FAIL과 해결책이 나옵니다. 적외선 항목은 적외선 캡처와 재전송에 쓰는 타이밍 하드웨어가 시작되는지도 확인합니다.

<!-- section: when -->
### 언제 쓰나요

현장 방문 전, 떨어뜨린 뒤, 또는 스캔이 고장을 알리거나 늘 아무것도 찾지 못할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 하드웨어를 읽기만 하며 송신하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 9. Settings를 열고 16. Hardware Self-Test를 선택한 뒤 휠을 누릅니다.
2. 각 부품을 점검하는 동안 최대 약 20초 기다립니다. 일찍 끝날 수도 있습니다. GUI는 계속 응답하며, 블루투스 모드에서도 자가 진단을 실행할 수 있습니다.
3. 요약 카드를 읽습니다. GUI의 하드웨어 자가 진단 패널에서는 모든 줄을 볼 수 있습니다.

![하드웨어 자가 진단: 선택된 메뉴 항목](../images/settings-selftest-menu.png)

![하드웨어 자가 진단: 작동 중인 실행 화면](../images/settings-selftest-run.png)

![하드웨어 자가 진단: 요약 카드](../images/settings-selftest-done.png)

<!-- section: result -->
### 결과의 의미

"SELF-TEST: N/M OK". M은 실제로 점검한 부품 수입니다(건너뛴 BLE 줄은 세지 않습니다). 실패한 부품은 해결책과 함께 나옵니다. 예: "Reseat the CC1101 module", nRF24라면 "Module not fitted on this board revision".

이제 테스트는 짧은 1kHz 비프음을 내고 마이크로 들으며, NFC 리더에 펌웨어 버전을 요청합니다. 음소거된 스피커는 통과가 아니라 "not tested"로 표시됩니다.

BLE 줄: 일반 모드에서는 BLE 무선을 검사하지 않습니다. 이 줄은 전원을 켠 뒤 마지막으로 블루투스 모드를 시작한 결과를 보여 주거나, "Not checked: BLE runs in BT mode only"(실패가 아니라 건너뜀)를 표시합니다. 해결책: BLE 스캔을 실행하고(장치가 블루투스 모드로 다시 시작됩니다) 그 상태에서 자가 진단을 실행하세요.

MicroSD 줄: 카드가 없으면 FAIL과 해결책이 표시됩니다. 카드가 없다면 예상된 결과이며, USB SD 드라이브와 로그 기록에만 영향을 줍니다.

<!-- section: next -->
### 다음에 할 일

실패한 부품을 고치기 전까지는 그 부품에 의존하는 스캔 결과를 믿지 마세요. nRF24가 없으면 MouseJack 점검만 영향을 받습니다.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
