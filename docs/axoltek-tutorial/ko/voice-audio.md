<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 음성과 오디오

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

메뉴 7은 마이크, 스피커, 오프라인 음성 명령, AI 도우미를 다룹니다.

<!-- feature: voice-ollama -->
## Ollama에게 묻기(AI 팁)

**메뉴 위치:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### 하는 일

최근 스캔의 짧은 요약을 로컬 Ollama AI 서버로 보내고 한 줄짜리 보안 팁을 보여 줍니다. Wi-Fi나 Ollama가 없으면 내장된 팁을 보여 줍니다.

<!-- section: when -->
### 언제 쓰나요

스캔 뒤에 쉬운 말로 된 빠른 힌트가 필요할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 개수와 주파수만 보내며, 설정한 Ollama 주소로만 보냅니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 서버를 설정하고(9. Settings > 2. Set Ollama IP/Host) Wi-Fi에 연결합니다.
2. 7. Voice & Mic를 열고 1. Ask Ollama Voice를 선택한 뒤 휠을 누릅니다.
3. 최대 60초 기다렸다가(이 시간은 늘릴 수 없습니다) 카드를 읽습니다. 그동안에도 GUI는 계속 응답합니다.

![Ollama에게 묻기(AI 팁): 선택된 메뉴 항목](../images/voice-ollama-menu.png)

<!-- section: result -->
### 결과의 의미

"OLLAMA AI RESPONSE"에 AI의 팁이 나옵니다. "ON-DEVICE AI ADVISOR"는 서버에 닿지 못해 내장 팁을 보여 준다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

팁은 참고로만 쓰고 전체 보고서와 맞춰 보세요.

<!-- feature: voice-dbmeter -->
## 소음계(dB)

**메뉴 위치:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### 하는 일

30초 동안(휠을 돌리면 +30초) 소리 크기를 재서 평균, 최소, 최대와 말소리가 들렸는지 보여 줍니다.

<!-- section: when -->
### 언제 쓰나요

방이 기밀 대화를 하기에 충분히 조용한지 확인하거나 마이크를 시험할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 아무것도 녹음하거나 보내지 않고 크기만 잽니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 7. Voice & Mic를 열고 2. Acoustic dB Meter를 선택한 뒤 휠을 누릅니다.
2. 실시간 크기를 봅니다. 돌리면 +30초, BACK은 중지.
3. 카드를 읽습니다.

![소음계(dB): 선택된 메뉴 항목](../images/voice-dbmeter-menu.png)

![소음계(dB): 작동 중인 실행 화면](../images/voice-dbmeter-run.png)

<!-- section: result -->
### 결과의 의미

"Average: N dB SPL"과 "Voice / Conversation: ACTIVE" 또는 "Quiet Room"이 나옵니다. "Mic returns silence"는 마이크 고장입니다.

이제 "Leq N dB(A) uncal."과 Lmin, Lmax가 표시됩니다. 측정 전체의 소리 에너지를 A 가중 평균한 값입니다. 마이크가 보정되지 않았으므로 소음계가 아니라 측정값끼리 비교하세요.

<!-- section: next -->
### 다음에 할 일

대화가 공용 공간까지 들린다면 사운드 마스킹을 더하거나 회의 장소를 옮기세요.

<!-- feature: voice-fox -->
## 전파 추적음(폭스 헌트)

**메뉴 위치:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### 하는 일

Sub-GHz 신호가 강해질수록 음이 높아지는 소리를 켜서, 숨은 송신기 쪽으로 걸어갈 수 있게 합니다.

<!-- section: when -->
### 언제 쓰나요

스펙트럼 보기에서 본 송신기를 찾을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 현재 대역에서 수신만 합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 대역을 맞춥니다(2. Sub-GHz > 1. Cycle Band).
2. 7. Voice & Mic를 열고 3. RF Fox-Hunt Tone을 선택한 뒤 휠을 눌러 켭니다.
3. 돌아다닙니다. 음이 높을수록 가까워진 것입니다.
4. 항목을 다시 고르면 꺼집니다.

![전파 추적음(폭스 헌트): 선택된 메뉴 항목](../images/voice-fox-menu.png)

<!-- section: result -->
### 결과의 의미

"RF FOX-HUNT TONE: ON"과 대역, 현재 신호 수준이 나옵니다.

<!-- section: next -->
### 다음에 할 일

찾았으면 2. Sub-GHz > 3. Capture Remote로 신호를 캡처하세요.

<!-- feature: voice-bt -->
## 블루투스 헤드셋 페어링

**메뉴 위치:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### 하는 일

블루투스 오디오 기기를 찾습니다. 장치의 칩은 블루투스 저에너지만 지원하므로 일반 헤드셋은 연결할 수 없으며, 화면에 그렇게 나옵니다.

<!-- section: when -->
### 언제 쓰나요

이 제한을 확인할 때만.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 7. Voice & Mic를 열고 4. Pair BT Headset을 선택한 뒤 휠을 누릅니다.
2. 검색 줄을 고르면 장치가 블루투스 모드로 다시 시작됩니다(약 10초). 그다음 아무 헤드셋 줄이나 골라 메시지를 읽습니다.
3. 마지막 줄을 골라 나옵니다.

![블루투스 헤드셋 페어링: 선택된 메뉴 항목](../images/voice-bt-menu.png)

<!-- section: result -->
### 결과의 의미

"BT AUDIO UNAVAILABLE": 내장 스피커를 쓰세요. 블루투스 모드에서도 메시지는 같습니다.

<!-- section: next -->
### 다음에 할 일

블루투스 모드에서 나가려면 BLE 메뉴에서 BACK을 누르거나, 5분 동안 그대로 두거나, Wi-Fi 또는 음성 항목(예: 5. Voice Commands)을 고르세요. 장치가 일반 모드로 다시 시작됩니다.

<!-- feature: voice-commands -->
## 음성 명령

**메뉴 위치:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### 하는 일

인터넷 없이 장치에서 짧은 영어 음성 명령을 알아듣습니다. "Hi ESP"라고 말한 뒤 "scan network", "battery status", "start canary", "volume up" 같은 명령을 말합니다. 명령은 메뉴와 같은 화면을 엽니다.

<!-- section: when -->
### 언제 쓰나요

현장에서 손을 쓰지 않고 조작할 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 음성은 장치에서 처리됩니다. 무언가를 바꾸는 명령(canary 켜기/끄기, 음량)은 YES로 돌려 휠을 누를 때까지 기다리며, 음성으로는 절대 송신하지 않습니다. 블루투스 모드에서는 음성 명령이 꺼져 있으며, 5. Voice Commands를 고르면 장치가 먼저 일반 모드로 다시 시작됩니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 7. Voice & Mic를 열고 5. Voice Commands를 선택한 뒤 휠을 누릅니다.
2. "Hi ESP"라고 말하고 삐 소리를 기다린 뒤 명령을 말합니다. 또는 휠을 눌러 호출어 없이 말할 수도 있습니다.
3. 설정을 바꾸는 명령이면 15초 안에 YES로 돌리고 휠을 누릅니다.
4. OK를 누르거나 휠을 길게 누르면 나옵니다.

![음성 명령: 선택된 메뉴 항목](../images/voice-commands-menu.png)

![음성 명령: 작동 중인 실행 화면](../images/voice-commands-run.png)

<!-- section: result -->
### 결과의 의미

"Heard:"에 알아들은 명령이, "Result:"에 결과가 나옵니다. "scan network"는 Wi-Fi 스캔 실행 화면을 엽니다. "Unavailable"은 음성 모델이 설치되지 않았다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

이 화면을 열지 않고 음성을 쓰려면 6. Wake Word On/Off를 켜세요.

<!-- feature: voice-wake -->
## 호출어 켜기/끄기

**메뉴 위치:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### 하는 일

"Hi ESP"를 백그라운드에서 기다리는 기능을 켜거나 끕니다. 켜면 메인 메뉴에서도 음성 명령이 되며, 설정은 다시 시작해도 유지됩니다.

<!-- section: when -->
### 언제 쓰나요

항상 음성으로 조작하고 싶을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 배터리를 조금 더 씁니다. 다른 마이크 기능이 작동하는 동안에는 잠시 멈춥니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 7. Voice & Mic를 열고 6. Wake Word On/Off를 선택한 뒤 휠을 누릅니다.
2. 카드를 읽습니다(WAKE WORD: ON 또는 OFF).

![호출어 켜기/끄기: 선택된 메뉴 항목](../images/voice-wake-menu.png)

<!-- section: result -->
### 결과의 의미

ON: 언제든 "Hi ESP"라고 말한 뒤 명령을 말하면 됩니다. OFF: 마이크가 풀려납니다. 블루투스 모드에서는 웨이크 워드가 항상 꺼져 있으며, 장치가 일반 모드로 다시 시작되면 돌아옵니다.

<!-- section: next -->
### 다음에 할 일

필요 없을 때는 꺼서 배터리를 아끼세요.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
