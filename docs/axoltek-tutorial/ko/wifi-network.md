<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi와 네트워크 도구

[가이드 목차로 돌아가기](index.md)

언어: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

메뉴 1은 주변 Wi-Fi를 점검하고, 장치가 내 네트워크에 연결된 뒤에는 그 네트워크에 침입자가 없는지 감시합니다.

블루투스 모드에서 Wi-Fi 항목을 고르면 장치가 먼저 일반 모드로 다시 시작됩니다(약 10초). 그 뒤 LAN 도구, Net diagnostics, WireGuard는 저장된 Wi-Fi에 연결될 때까지 최대 20초 기다립니다.

<!-- feature: wifi-scan -->
## 액세스 포인트 스캔과 점검

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### 하는 일

주변 Wi-Fi 네트워크를 나열하고(능동·수동 세 번, 최대 약 12초) 각각을 평가합니다. 개방, 오래된 WEP/WPA, WPA2 전용, 숨김, 밖으로 강하게 새는 신호 등입니다.

<!-- section: when -->
### 언제 쓰나요

내 Wi-Fi의 보안을 점검하거나 외부인이 길에서 무엇을 볼 수 있는지 알고 싶을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 네트워크 알림만 듣고 연결하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 1. Wi-Fi를 열고 1. Scan & Inspect APs를 선택한 뒤 휠을 누릅니다.
2. 스캔이 끝날 때까지 기다립니다(최대 약 12초, 세 번의 스캔이 끝나면 바로 종료).
3. 휠을 돌려 네트워크를 차례로 봅니다. 위험한 것부터 나옵니다.
4. 휠이나 OK를 눌러 나옵니다.

![액세스 포인트 스캔과 점검: 선택된 메뉴 항목](../images/wifi-scan-menu.png)

![액세스 포인트 스캔과 점검: 네트워크 목록(이름 가림)](../images/wifi-scan-run.png)

<!-- section: result -->
### 결과의 의미

각 카드에 심각도(CRIT, HIGH, MED, LOW, PASS), 채널과 신호, 약점(WEAK), 해결책(FIX, 예: "Enable WPA3-SAE/PMF")이 표시됩니다. 화면 사진에서는 네트워크 이름이 WiFi-XXXX로 가려져 있습니다.

<!-- section: next -->
### 다음에 할 일

가장 약한 네트워크부터 공유기에서 고치세요. 음성 명령 "scan network"도 같은 스캔을 시작합니다.

<!-- feature: wifi-sniff -->
## 프로브와 EAPOL 수신

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### 하는 일

120초 동안 Wi-Fi 트래픽을 듣고 프로브 요청(아는 네트워크를 찾는 휴대폰), EAPOL 핸드셰이크(접속하는 기기), 인증 해제 프레임의 수를 셉니다.

<!-- section: when -->
### 언제 쓰나요

주변 기기가 얼마나 신호를 내보내는지, 또는 누군가 기기를 Wi-Fi에서 끊고 있는지 볼 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 수신만 하지만 지나가는 사람의 휴대폰 프레임도 셉니다. 시험에 필요한 만큼만 모으세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 1. Wi-Fi를 열고 2. Probe/EAPOL Sniff를 선택한 뒤 휠을 누릅니다.
2. 카운트다운(120초)을 봅니다. 휠을 돌리면 +60초, BACK을 누르면 일찍 멈춥니다.
3. 2번째 줄은 채널 1~13을 오가는지, 한 채널에 고정되었는지(예: 장치가 Wi-Fi에 연결된 경우) 알려 줍니다.
4. 종료 카드를 읽고 휠이나 OK를 누릅니다.

![프로브와 EAPOL 수신: 선택된 메뉴 항목](../images/wifi-sniff-menu.png)

![프로브와 EAPOL 수신: 작동 중인 실행 화면](../images/wifi-sniff-run.png)

<!-- section: result -->
### 결과의 의미

프로브, EAPOL, 인증 해제, 비컨 수가 나옵니다. 비컨조차 0이면 매우 조용한 곳이거나 Wi-Fi 수신 고장입니다. 빨간 인증 해제 프레임은 어떤 네트워크가 공격받고 있을 수 있다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

내 네트워크에서 인증 해제 프레임이 보이면 공유기에서 Protected Management Frames(802.11w)를 켜세요.

<!-- feature: wifi-portal -->
## 캡티브 포털 인식 테스트

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### 하는 일

로그인 페이지가 있는 가짜 손님용 Wi-Fi 핫스팟을 켜서 사람들이 모르는 네트워크에 접속하는지 시험합니다. 페이지 조회와 동의 수만 세며, 비밀번호를 묻거나 저장하지 않습니다.

<!-- section: when -->
### 언제 쓰나요

허가를 받고 내 사업장에서 계획한 직원 보안 인식 훈련에서만.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** 실제 사람이 접속할 수 있는 Wi-Fi를 송신합니다. 동의를 받고 쓰고, 끝나면 바로 끄세요. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 1. Wi-Fi를 열고 3. Captive Portal AP를 선택한 뒤 휠을 누릅니다. 설정 목록이 열리며 아직 아무것도 송신하지 않습니다.
2. 선택 사항: 2. Tpl로 가서 누르면 페이지 디자인이 바뀝니다.
3. 1. [START Captive Portal]로 가서 휠을 눌러 시작합니다. 주의: 3. Preset, 4. CloneAP, 5. Custom SSID를 골라도 그 이름으로 핫스팟이 시작됩니다.
4. 끝나면 1. [STOP Portal AP]를 고르고 6. [Back to Menu]를 고릅니다.

![캡티브 포털 인식 테스트: 선택된 메뉴 항목](../images/wifi-portal-menu.png)

<!-- section: result -->
### 결과의 의미

머리글에 PORTAL ON과 V(조회 수), C(동의한 사람 수)가 표시됩니다. 숫자가 높으면 직원 교육이 필요합니다.

<!-- section: next -->
### 다음에 할 일

포털을 끄고, 필요 없는 집계는 지우고, 모르는 Wi-Fi의 위험을 직원에게 알려 주세요.

<!-- feature: wifi-wids -->
## 인증 해제 WIDS 점검

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### 하는 일

스니핑과 비슷한 60초 수신으로, 인증 해제 공격에 집중합니다(간단한 무선 침입 탐지기).

<!-- section: when -->
### 언제 쓰나요

Wi-Fi가 뚜렷한 이유 없이 자꾸 끊길 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 수신만 하며, 장치는 인증 해제 프레임을 절대 보내지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 1. Wi-Fi를 열고 4. Deauth WIDS Check를 선택한 뒤 휠을 누릅니다.
2. 60초 동안 둡니다(돌리면 +30초, BACK은 중지).
3. 종료 카드를 읽습니다.

![인증 해제 WIDS 점검: 선택된 메뉴 항목](../images/wifi-wids-menu.png)

![인증 해제 WIDS 점검: 작동 중인 실행 화면](../images/wifi-wids-run.png)

<!-- section: result -->
### 결과의 의미

"Deauth/WIDS Alerts"가 0보다 크면(빨간색) 근처에서 인증 해제 프레임이 보였다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

액세스 포인트 가까이에서 다시 해 보고, 경고가 계속되면 공유기에서 802.11w를 켜고 네트워크 관리자에게 알리세요.

<!-- feature: wifi-tripwire -->
## 네트워크 트랩(LAN Tripwire)

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### 하는 일

내 네트워크에 있는 장치 자신의 주소에서 미끼 서비스 포트(SSH, SMB, RDP 등)를 엽니다. 아무도 접속할 이유가 없으므로 접속이 있으면 그 자체가 경보입니다.

<!-- section: when -->
### 언제 쓰나요

집이나 사무실 네트워크의 저렴한 조기 경보 센서로.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 장치 자신에서 기다리기만 하고 밖으로 접속하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 내 Wi-Fi에 연결합니다: 9. Settings > 1. Connect Local WiFi.
2. 1. Wi-Fi를 열고 5. LAN Tripwire를 선택한 뒤 휠을 누릅니다.
3. 휠을 누르면 켜거나 끕니다. 휠을 돌리면 탐지 기록을 넘깁니다.
4. OK/BACK을 누르면(또는 휠을 길게 누르면) 나옵니다. 트랩은 백그라운드에서 계속 작동합니다. 블루투스 모드에서는 장치가 먼저 일반 모드로 다시 시작하고 저장된 Wi-Fi를 기다립니다.

![네트워크 트랩(LAN Tripwire): 선택된 메뉴 항목](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### 결과의 의미

각 탐지에는 시간, 방문자 주소와 포트, 보낸 처음 몇 바이트("peek")가 나옵니다. 하나라도 있으면 무언가가 네트워크를 살피고 있다는 뜻입니다.

<!-- section: next -->
### 다음에 할 일

그 주소의 기기를 찾으세요. GUI의 알림 서비스로 이 경보를 휴대폰에 보낼 수도 있습니다.

<!-- feature: wifi-baseline -->
## 네트워크 기준 설정

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### 하는 일

네트워크를 부드럽게 훑어(초당 약 17회 요청, 최대 45초) 지금 있는 기기 목록을 저장합니다. 훑기가 일찍 끝날 수 있으며, 이는 완료로 처리됩니다. 새 기기 감시는 이 목록과 비교합니다.

<!-- section: when -->
### 언제 쓰나요

네트워크의 모든 기기가 내 것이라고 확신할 때 한 번.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. '누가 있나요'라고 묻기만 할 뿐, 기기에 로그인하거나 기기를 스캔하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 내 Wi-Fi에 연결합니다(9. Settings > 1).
2. 1. Wi-Fi를 열고 6. Set LAN Baseline을 선택한 뒤 휠을 누릅니다.
3. 휠을 누르면 훑고 저장합니다. 이전 기준은 바뀝니다.
4. 진행 막대가 끝나면 OK/BACK을 눌러 나옵니다(훑는 중에 OK를 누르면 취소됩니다).

![네트워크 기준 설정: 선택된 메뉴 항목](../images/wifi-baseline-menu.png)

<!-- section: result -->
### 결과의 의미

"Saved baseline: N devs"는 기록된 기기 수입니다.

<!-- section: next -->
### 다음에 할 일

"7. New-Device Watch"를 켜세요.

<!-- feature: wifi-watch -->
## 새 기기 감시

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### 하는 일

몇 분마다(기본 10분) 네트워크를 훑어 새 기기, 공유기 주소 변경(ARP 스푸핑의 징후), 가로챈 것 같은 DNS 응답, 캡티브 포털 변화를 알려 줍니다.

<!-- section: when -->
### 언제 쓰나요

어떤 기기가 있어야 하는지 아는 집이나 작은 사무실에서.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 기준과 같은 부드러운 훑기이며, 포트 스캔은 하지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 기준을 설정합니다(6. Set LAN Baseline).
2. 1. Wi-Fi를 열고 7. New-Device Watch를 선택한 뒤 휠을 누릅니다.
3. 휠을 누르면 감시를 켜거나 끕니다. 돌리면 경고를 넘깁니다.
4. OK/BACK을 눌러 나옵니다. 감시는 계속됩니다.

![새 기기 감시: 선택된 메뉴 항목](../images/wifi-watch-menu.png)

<!-- section: result -->
### 결과의 의미

"Base"와 "Now"는 예상한 기기 수와 지금 보이는 기기 수를 보여 줍니다. 빨간 DNS:HIJACK? 또는 Net:PORTAL은 주의가 필요합니다. 무작위 주소를 쓰는 휴대폰은 매일 새 기기처럼 보일 수 있습니다.

<!-- section: next -->
### 다음에 할 일

모르는 기기를 8. Show LAN Devices와 공유기에서 확인하세요.

<!-- feature: wifi-devices -->
## 네트워크 기기 보기

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### 하는 일

네트워크에서 찾은 기기를 주소와 하드웨어 ID와 함께 나열합니다. 훑기는 최대 45초 걸리며 일찍 끝날 수 있습니다(완료). 화면 사진에서는 주소와 하드웨어 ID가 가려져 있습니다.

<!-- section: when -->
### 언제 쓰나요

지금 네트워크에 무엇이 있는지 볼 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 읽기 전용 목록입니다. 휠을 누르면 기준과 같은 부드러운 훑기를 합니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 1. Wi-Fi를 열고 8. Show LAN Devices를 선택한 뒤 휠을 누릅니다.
2. 돌려서 스크롤합니다. 휠을 누르면 다시 훑습니다.
3. OK/BACK을 눌러 나옵니다.

![네트워크 기기 보기: 선택된 메뉴 항목](../images/wifi-devices-menu.png)

<!-- section: result -->
### 결과의 의미

빨간 *는 기준에 없는 기기입니다. r은 무작위(개인) 주소로, 휴대폰에 흔합니다. 공유기는 초록색으로 표시됩니다.

<!-- section: next -->
### 다음에 할 일

* 표시 기기를 모두 확인하세요. 모르는 기기가 있으면 Wi-Fi 비밀번호를 바꾸세요.

<!-- feature: wifi-diag -->
## 네트워크 진단

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### 하는 일

주머니 속 네트워크 테스터입니다. Wi-Fi 연결 정보, IP/게이트웨이/DNS, ping, DNS 조회, TCP 포트 하나 확인, 지연과 속도를 봅니다. 한 번 실행에 최대 50초가 걸리며, 그동안 GUI는 계속 응답하고 실행을 멈출 수 있습니다.

<!-- section: when -->
### 언제 쓰나요

'인터넷이 느릴' 때나 어떤 기기가 서버에 닿지 않을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 각 테스트는 요청할 때 대상 하나만 건드립니다. 포트 스캐너가 아닙니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 Wi-Fi에 연결합니다(9. Settings > 1).
2. 1. Wi-Fi를 열고 9. Net Diagnostics를 선택한 뒤 휠을 누릅니다.
3. 테스트로 가서 휠을 눌러 실행합니다. Target>와 Port>로 시험 대상을 바꿉니다.
4. OK/BACK을 누르거나 [Back]을 골라 나옵니다.

![네트워크 진단: 선택된 메뉴 항목](../images/wifi-diag-menu.png)

![네트워크 진단: 작동 중인 실행 화면](../images/wifi-diag-run.png)

<!-- section: result -->
### 결과의 의미

PING OK 또는 PING FAILED, DNS OK 또는 DNS FAILED, 그리고 시간이 나옵니다. 게이트웨이 ping이 실패하면 Wi-Fi 문제이고, ping은 되는데 DNS가 실패하면 DNS 문제입니다.

<!-- section: next -->
### 다음에 할 일

처음 실패한 단계부터 고치세요(Wi-Fi, 공유기, DNS, 서버 순).

<!-- feature: wifi-wireguard -->
## WireGuard VPN

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### 하는 일

장치를 내 WireGuard VPN 서버에 연결해, 믿을 수 없는 네트워크에서는 통신이 VPN을 거치게 합니다.

<!-- section: when -->
### 언제 쓰나요

공용 Wi-Fi에서, 또는 밖에서 집 네트워크에 들어갈 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

**송신하지 않습니다.** 예. 키는 GUI에서 USB 케이블로만 불러올 수 있으며 화면에 표시되거나 되돌려 보내지지 않습니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. GUI에서 USB로 VPN 설정을 불러옵니다(Wireless 탭 > WireGuard VPN).
2. 장치에서 1. Wi-Fi > 10. WireGuard VPN을 엽니다.
3. Connect VPN을 고르고 휠을 누릅니다. Status / Details에서 상태를 봅니다.
4. 끝나면 Disconnect VPN을 고릅니다. OK/BACK으로 나옵니다.

![WireGuard VPN: 선택된 메뉴 항목](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### 결과의 의미

제목이 UP이면 연결됨, READY는 설정되었지만 꺼짐, NO CFG는 설정이 없음을 뜻합니다.

<!-- section: next -->
### 다음에 할 일

장치가 Wi-Fi에 붙을 때마다 VPN을 쓰고 싶을 때만 Auto-connect를 켜세요.

<!-- feature: wifi-travel -->
## 여행용 라우터

**메뉴 위치:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### 하는 일

장치가 연결한 Wi-Fi(예: 호텔)를 장치 자신의 보호된 핫스팟으로 공유해, 노트북과 휴대폰에는 장치만 보이게 합니다. 타이머(기본 60분)가 지나면 꺼집니다.

<!-- section: when -->
### 언제 쓰나요

여행 중에 내 기기를 공용 네트워크에서 떼어 놓고 싶을 때.

<!-- section: safe -->
### 안전하고 합법적인가요?

> **송신합니다.** Wi-Fi 핫스팟을 송신합니다. 내 기기용으로만 쓰세요. 비밀번호는 장치 화면에만 표시됩니다. 송신 기능을 쓰기 전에 [docs/LEGAL.md](../../LEGAL.md)(3절)의 규칙을 읽으세요.

<!-- section: steps -->
### 단계별 사용법

1. 먼저 상위 Wi-Fi에 연결합니다(9. Settings > 1).
2. 1. Wi-Fi를 열고 11. Travel Router를 선택한 뒤 휠을 누릅니다.
3. Start Hotspot을 고릅니다. Show SSID + Password를 고르면 장치에 접속 정보가 나옵니다.
4. 끝나면 Stop Hotspot을 고릅니다. [Back]으로 나오면 백그라운드에서 계속 작동합니다.

![여행용 라우터: 선택된 메뉴 항목](../images/wifi-travel-menu.png)

<!-- section: result -->
### 결과의 의미

상태 줄에 연결된 기기 수와 꺼질 시간이 나옵니다. 작동하는 동안 장치의 페어링 핫스팟은 꺼지므로 GUI는 USB 케이블로 쓰세요.

<!-- section: next -->
### 다음에 할 일

떠날 때 핫스팟을 끄세요. 새 그룹과 공유하기 전에 New Password를 쓰세요.

---

이 가이드는 Axoltek의 일부이며, 다른 문서와 마찬가지로 Apache-2.0 라이선스로 배포됩니다(REUSE.toml 참고). 화면 사진은 실제 장치에서 개인정보 보호 모드로 찍었기 때문에 주소, 네트워크 이름, 코드가 가려져 있으며, 모든 언어에서 같습니다.
