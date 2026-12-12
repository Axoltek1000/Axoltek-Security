<!-- translation: lang=ko source=docs/user/en/index.md source-sha256=5bd4c8ad0567 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Axoltek 사용자 가이드

[모든 언어](../README.md)

*스크린샷은 현재 추가하는 중입니다. 그때까지는 이 페이지의 그림이 표시되지 않을 수 있습니다.*

<!-- section: welcome -->
## 환영합니다

Axoltek은 귀하가 소유하고 있거나 점검해도 된다는 서면 허가를 받은 컴퓨터, 네트워크, 온라인
서비스의 보안을 점검합니다. Axoltek은 귀하의 컴퓨터에서 실행되고, 결과도 귀하의 컴퓨터에
보관하며, 발견한 내용을 읽고 조치하고 공유할 수 있는 보고서로 만들어 줍니다.

이 가이드는 보안 전문가가 아닌 분들을 위해 쓰였습니다. Axoltek 창(“GUI”)의 화면을 한 단계씩
따라갑니다. 명령줄을 사용할 필요는 없습니다.

![“어디서부터 시작해야 합니까?” 패널이 열린 Axoltek 창](../../../tools/axoltek/tutorial/img/ko/gui-overview.png)

<!-- section: pages -->
## 이 가이드의 내용

1. [Axoltek 창 사용하기](user-guide.md): 처음 실행부터 첫 보고서까지.
2. [컴퓨터 내부 살펴보기(자격 증명 기반 점검)](credentialed-collection.md): Axoltek이 Windows
   컴퓨터와 Linux 서버에 로그인하여 업데이트와 설정을 읽도록 하는 방법.
3. [취약점 데이터](vulnerability-content.md): Axoltek이 내려받는 보안 수정 사항의 공개 목록,
   그리고 “확인됨”과 “잠재적”의 의미.
4. [보고서의 프레임워크](compliance-frameworks.md): 발견 사항을 ISO 27001, SOC 2, PCI DSS 및
   개인정보 보호법에 연결하는 방법과, 그 연결이 의미하지 않는 것.
5. [감사인 증거 패키지](auditor-evidence-pack.md): 감사인에게 건넬 하나의 파일.
6. [보고서 읽기](reports.md): 어떤 보고서를 열고 어떻게 읽는지.
7. [문제 해결](troubleshooting.md): 무언가가 작동하지 않을 때 할 일.

<!-- section: golden-rules -->
## 안전을 위한 네 가지 규칙

- **점검이 허용된 대상만 점검하십시오.** Axoltek은 귀하가 소유한 시스템이나 테스트해도 된다는
  서면 허가를 받은 시스템에만 사용하십시오. Axoltek은 귀하가 신고한 내용을 기록하지만, 그 허가가
  실제로 유효한지 확인하는 것은 귀하의 책임입니다.
- **Tier 1부터 시작하십시오.** Tier 1은 살펴보기만 합니다. 침입을 시도하는 일은 절대 없습니다.
  더 높은 Tier에서는 각 작업을 이름으로 하나씩 승인해야 합니다.
- **보고서는 민감한 정보입니다.** 보고서에는 네트워크의 약점이 적혀 있습니다. 꼭 필요한
  사람에게만 공유하십시오.
- **보고서는 인증서가 아닙니다.** Axoltek은 발견 사항이 ISO 27001 같은 프레임워크와 어떻게
  관련되는지 보여 줍니다. 어떤 기준을 준수한다고 인증하지는 않습니다.

<!-- section: help-buttons -->
## (i) 버튼

창에 있는 모든 카드의 제목 옆에는 작은 **(i)** 버튼이 있습니다. 이 버튼을 누르면 네 가지 짧은
답변이 표시됩니다: **하는 일**, **필요한 때**, **안전합니까?**, **건너뛰어도 됩니까?** 어떤
카드에 대해 확신이 서지 않으면 먼저 그 카드의 (i)를 읽으십시오.

![네 가지 답변이 있는 (i) 도움말 창](../../../tools/axoltek/tutorial/img/ko/help-popup.png)

<!-- section: languages -->
## 언어

Axoltek 창과 이 가이드는 10개 언어로 제공됩니다. 창의 언어는 창 위쪽의 언어 목록에서
선택합니다. 번역된 가이드는 원어민의 검토를 기다리고 있는 기계 번역입니다. 번역문과 영어
원문이 서로 다르면 영어 원문이 기준입니다. 법률 문서는 영어로만 제공됩니다.
