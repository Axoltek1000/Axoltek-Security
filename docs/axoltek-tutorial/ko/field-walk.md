<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 안내형 현장 순찰

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

메뉴 8은 현장을 걸으면서 다섯 개 체크포인트에서 무선 측정값을 기록합니다.

<!-- feature: walk-checkpoints -->
## 체크포인트 기록과 이동

**메뉴 위치:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### 하는 일

다섯 단계 순찰입니다(도로 경계, 접수처, 업무 자리, 대문/차고, 서버실). 체크포인트를 기록하면 그곳의 Wi-Fi와 Sub-GHz 신호 수준이 저장됩니다.

<!-- section: when -->
### 언제 쓰나요

현장을 둘러보며 신호가 어디까지 새는지 볼 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 신호 수준만 기록합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 현재 체크포인트로 표시된 곳으로 갑니다(1. Street Boundary부터 시작).
2. 8. Field Walk를 열고 1. Mark Checkpoint를 선택한 뒤 휠을 누릅니다.
3. 측정에는 5초가 걸립니다(돌리면 +5초). 카드를 읽습니다. 다음 체크포인트가 나옵니다. 하나를 건너뛰려면 2. Next Checkpoint를 씁니다. 블루투스 모드에서는 Mark Checkpoint에 Wi-Fi가 필요하므로 장치가 먼저 일반 모드로 다시 시작됩니다.

![체크포인트 기록과 이동: 선택된 메뉴 항목](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### 결과의 의미

"CHECKPOINT LOGGED!"와 Wi-Fi 최고값, Sub-GHz 수준이 나옵니다. 도로 경계에서 Wi-Fi가 강하면 네트워크가 밖에서 잡힌다는 뜻입니다.

Wi-Fi 값은 그 자리에서 5초 동안 실시간으로 측정한 액세스 포인트 하나의 가장 강한 값입니다. Wi-Fi 스캔에서 고른 네트워크, 없으면 목록의 첫 번째입니다. "Target AP not heard here"는 이 지점에서 수신되지 않았다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

다섯 곳을 모두 기록한 뒤 4. Walk Summary를 보세요.

<!-- feature: walk-summary -->
## 순찰 요약과 초기화

**메뉴 위치:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### 하는 일

완료한 체크포인트 수와 주요 측정값을 보여 줍니다. 3. Reset Walk Log는 다섯 곳을 모두 지워 처음부터 다시 하게 합니다.

<!-- section: when -->
### 언제 쓰나요

순찰이 끝났을 때, 또는 새 순찰 전에.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 8. Field Walk를 열고 4. Walk Summary를 선택한 뒤 휠을 누릅니다.
2. 다시 시작하려면 대신 3. Reset Walk Log를 고릅니다.

![순찰 요약과 초기화: 선택된 메뉴 항목](../images/walk-summary-menu.png)

<!-- section: result -->
### 결과의 의미

"Completed: N of 5 Checkpoints"와 도로의 Wi-Fi, 대문의 Sub-GHz 측정값이 나옵니다. GUI는 같은 기록을 도메인 13 보고서에 씁니다.

<!-- section: next -->
### 다음에 할 일

GUI에서 무선 결과 항목을 기록하세요.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
