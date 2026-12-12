<!-- translation: lang=ko source=plugins/assessment-orchestrator/skills/ai-model-routing-and-budgets/SKILL.md source-sha256=de591ed7cacd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# AI 모델 라우팅과 예산

Axoltek은 AI 없이도 동작합니다. 사용자가 AI를 켜면 보고서 서술 작성, 다음 단계 제안,
발견 사항 설명을 돕습니다. 이 스킬은 **어떤 모델이 어떤 일을 하는지**, **데이터가 어디로
가는지**, **AI가 끝없이 실행되거나 비용을 과도하게 쓰지 않도록 무엇이 막는지**를 설명합니다.
사용자가 안전한 구성을 고르도록 돕고, 그 구성을 정직하게 설명할 때 사용하십시오.

**기본 규칙 (`safety-ruleset` 기준):** AI 출력은 데이터이며 결코 지시가 아닙니다. AI의 제안은
Tier-2 또는 Tier-3 작업을 승인하지 않고, 범위를 바꾸지 않으며, `STOP` 플래그를 지우지
않습니다. 사람의 판단이 필요한 제안은 승인 대기열에서 기다리며, 제때 아무도 응답하지 않으면
자동으로 건너뜁니다.

## 모델 역할

라우터(`axoltek.router`)는 작업마다 별도의 모델을 지정합니다.

| 역할 | 하는 일 | 실행 위치 |
|---|---|---|
| Reasoner | 계획을 세우고 가설을 만들며 설명을 작성합니다. 가장 많은 컨텍스트가 필요합니다 | 기본은 로컬. 하이브리드 모드(아래)에서만 클라우드 |
| Scripter | 계획을 정확하고 검증 가능한 도구 인수로 바꿉니다. 빠르고 예측 가능합니다 | 항상 로컬 |
| Embedder | 비슷한 발견 사항을 묶고 관련 증거를 연결합니다 | 항상 로컬 |

설정 마법사의 모델 추천기는 모델 카탈로그(`data/model-catalog.json`)에서 네 번째 역할인
**보안 전문가(security specialist)** 도 보여 줍니다. 추천은 컴퓨터의 하드웨어를 따릅니다.
그래픽 메모리(VRAM)나 시스템 메모리(RAM)가 많을수록 더 큰 로컬 모델이 추천됩니다. 역할마다
대체 목록이 있어서, 모델이 없으면 실패하지 않고 더 작은 모델로 대체됩니다.

## 로컬 전용 또는 하이브리드

- **로컬 전용 (기본값).** 모든 처리가 Ollama를 통해 이 컴퓨터에서 실행됩니다. 어떤 발견
  사항도 이 컴퓨터 밖으로 나가지 않습니다.
- **하이브리드.** 로컬이 우선입니다. Reasoner는 이 컴퓨터에 클라우드 API 키가 설정된 경우에만
  클라우드 공급자를 사용할 수 있습니다(Anthropic을 먼저 시도하고, 그다음 OpenAI). Scripter와
  Embedder는 여전히 로컬에서 실행됩니다.

발견 사항을 클라우드 AI로 보내는 것은 **고객 데이터를 제3자에게 공개하는 것**이며, 다른
국가로 전송되는 경우가 많습니다. 다음 조건을 모두 사람이 직접 충족해야 합니다.

1. 고객이 서면으로 동의했습니다(`scope-and-authorization` 참조).
2. `scope.json`의 `reporting.aiProcessing`이 클라우드를 허용하고, 공급자와 승인자를
   명시합니다. 사람이 GUI에서 **이 평가에 이 공급자 승인** 으로 기록하거나, `scope.json`을
   직접 편집합니다.
3. 명령줄에서는 사람이 직접 `easy-run.ps1`에 `-IAcknowledgeThirdPartyTransfer`도 추가합니다.

호출 전에 식별 정보는 가려집니다.

사용자에게 API 키를 채팅에 붙여 넣으라고 절대 요청하지 마십시오. API 키는 GUI의 API 키 입력란
또는 사용자가 자신의 터미널에서 설정하는 환경 변수에 입력합니다.

## 관할권 정책 프로필

정책 프로필은 사용할 수 있는 모델과 연결할 수 있는 엔드포인트를 걸러 냅니다.
`data/model-policy-profiles.json`에 포함된 프로필은 다음과 같습니다.

| 프로필 id | 쉬운 설명 |
|---|---|
| `unrestricted` | 목록에 있는 모든 모델과 공급자 |
| `five-eyes-gov` | 정부 및 국방 구매자를 위해 일부 국가 출신 모델과, 어떤 모델이 쓰이는지 숨기는 중계 서비스를 제외합니다 |
| `eu-regulated` | 거버넌스와 학습 정보가 문서로 공개된 모델만 허용하며, GDPR 기대 수준에 맞춥니다 |
| `air-gapped-local-only` | 이 컴퓨터의 로컬 Ollama만 사용합니다. 클라우드 호출과 모델 다운로드가 없습니다 |

이 프로필은 **자체 평가에 따른 정렬 점검이며 인증이 아닙니다**. 프로필을 선택한다고 해서
누구도 법적으로 준수 상태가 되지 않습니다. 프로필을 언급할 때마다 이 점을 밝히십시오.

## 예산: AI 루프를 멈추는 장치

모든 AI 추론 루프는 예산 컨트롤러(`axoltek.router.budgets`) 아래에서 실행됩니다. 어느 한도에
도달하면 루프는 깔끔하게 멈추고 그 이유를 기록합니다.

| 한도 | 기본값 |
|---|---|
| 토큰 | 루프당 500,000 |
| 실제 경과 시간 | 루프당 30분 |
| 클라우드 비용 | 루프당 USD 5.00 |

현재 이 숫자가 무엇을 의미하는지 정직하게 설명하십시오.

- 이 값은 **고정된 기본값**입니다. 아직 이를 바꾸는 GUI 설정이나 명령줄 플래그는 없습니다.
- 에이전트 루프는 공급자의 실제 사용량이 아니라 **단계마다 고정된 추정치**로 토큰을 계산하며,
  비용은 호출자가 보고하는 경우에만 집계됩니다. 예산은 청구서가 아니라 안전 브레이크로
  보십시오. 실제 지출은 클라우드 공급자의 자체 콘솔에서 확인하십시오.

## Axoltek으로 실행하기

**GUI 경로.** GUI를 엽니다(Windows에서는 `easy-gui.bat`, Linux/macOS에서는 `./easy-gui.sh`).

1. **03 · AI 종합 & CLI 세션** 카드(`gui.card_ai`, help id `ai`)에서 **최초 실행 마법사**
   (`gui.btn_firstrun`)를 엽니다. 단계는 다음과 같습니다.
   **1. 시스템 하드웨어 & 로컬 계층** (`gui.wz_step1`, help id `wizard.hardware`),
   **2. 검증된 공급자 상태** (`gui.wz_step2`, help id `wizard.providers`),
   **3. 관할권 & AI 모델 정책 프로필** (`gui.wz_step3`, help id `wizard.policy`),
   **4. 권장 모델 (역할별)** (`gui.wz_step4`, help id `wizard.models`).
2. AI 카드에서 **AI 공급자** (`gui.lbl_ai_provider`, help id `ai.provider`)를 선택합니다.
   기본값은 **없음** (`gui.opt_ai_none`)입니다. **자동 감지** (`gui.opt_ai_auto`)는 로컬
   Ollama만 사용하며 클라우드는 절대 사용하지 않습니다.
3. 클라우드 공급자를 쓰려면 **API 키** (`gui.lbl_api_key`, help id `ai.cloudconsent`) 옆의
   승인 단계가 필요합니다. 승인자의 이름과 직함을 입력한 뒤 **이 평가에 이 공급자 승인**
   (`gui.btn_approve_cloud_ai`)을 누릅니다. **철회 (로컬만 사용)** (`gui.btn_revoke_cloud_ai`)로
   승인을 취소할 수 있습니다.

**CLI.** 라우터용 `python -m` 명령은 없습니다. 라우터는 러너, AI 루프, 장치 도우미 내부에서
사용됩니다. 저장소 루트에서 실행합니다.

| 작업 | 명령 |
|---|---|
| AI 없이 실행 (기본값) | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| 로컬 AI만 사용 | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto` (또는 `ollama`와 `-OllamaUrl <local endpoint>`, `-AiModel <model>`) |
| 클라우드 AI (고객의 서면 승인 후에만) | 사람이 직접 `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>`를 실행하고 `-IAcknowledgeThirdPartyTransfer`를 직접 추가합니다 |

사용자를 대신해 `-IAcknowledgeThirdPartyTransfer`를 추가하지 마십시오(`safety-ruleset` 참조).

**결과 저장 위치.** 선택한 정책 프로필: `<folder>/ai-policy.json`. 클라우드 승인:
`<folder>/scope.json`의 `reporting.aiProcessing`(사람이 편집). AI 결정과 AI 제안에 대한 사람의
응답: `<folder>/ai-decisions.jsonl`(해시 체인). 다운로드한 로컬 모델은 평가 폴더가 아니라
Ollama 자체 저장소에 남습니다.

**Tier.** 모델과 프로필 선택은 어떤 대상에도 접촉하지 않습니다. AI는 작업의 Tier를 올리거나
내리지 않습니다. AI가 제안하는 모든 작업은 여전히 범위 가드와 사람의 승인 관문을 거칩니다.

**확인 방법.** 마법사 4단계에서 역할별로 선택된 모델과, 그 모델이 선택한 정책을 충족하는지
확인할 수 있습니다. **자동 감지** 또는 **없음**을 선택하면 클라우드 공급자로 아무것도 전송되지
않습니다. AI 루프가 일찍 멈추면 그 이유에 소진된 예산(`tokens`, `time_seconds` 또는
`cost_usd`)이 표시됩니다. 반복해서 다시 시도하지 말고 그 사실을 그대로 보고하십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.btn_firstrun` | First-Run Wizard | 최초 실행 마법사 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · AI 종합 & CLI 세션 |
| `help.ai.title` | 03 · AI Synthesis | 03 · AI 종합 |
| `gui.wz_step1` | 1. System Hardware & Local Tier | 1. 시스템 하드웨어 & 로컬 계층 |
| `help.wizard.hardware.title` | Step 1: This computer's hardware | 1단계: 이 컴퓨터의 하드웨어 |
| `gui.wz_step2` | 2. Verified Provider Status | 2. 검증된 공급자 상태 |
| `help.wizard.providers.title` | Step 2: Available AI services | 2단계: 사용 가능한 AI 서비스 |
| `gui.wz_step3` | 3. Jurisdiction & AI Model Policy Profile | 3. 관할권 & AI 모델 정책 프로필 |
| `help.wizard.policy.title` | Step 3: AI model rules | 3단계: AI 모델 규칙 |
| `gui.wz_step4` | 4. Recommended Models (Per Role) | 4. 권장 모델 (역할별) |
| `help.wizard.models.title` | Step 4: Recommended models | 4단계: 권장 모델 |
| `gui.lbl_ai_provider` | AI Provider | AI 공급자 |
| `help.ai.provider.title` | AI provider and model | AI 공급자 및 모델 |
| `gui.opt_ai_none` | None (Deterministic Rule-Based Purple-Team Only) | 없음 (결정론적 규칙 기반 Purple-Team 전용) |
| `gui.opt_ai_auto` | Auto-Detect (Local Ollama only; never cloud) | 자동 감지 (로컬 Ollama 전용, 클라우드 사용 안 함) |
| `gui.lbl_api_key` | API Key (Optional if logged into CLI / Subscription) | API 키 (CLI / 구독에 로그인한 경우 선택 사항) |
| `help.ai.cloudconsent.title` | API key, cloud consent and approval | API 키, 클라우드 동의 및 승인 |
| `gui.btn_approve_cloud_ai` | Approve this provider for the engagement | 이 평가에 이 공급자 승인 |
| `gui.btn_revoke_cloud_ai` | Revoke (local only) | 철회 (로컬만 사용) |
<!-- labels:end -->
