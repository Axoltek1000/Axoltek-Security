<!-- translation: lang=ko source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 프런티어 AI, LLM 및 에이전트 보안 상태

기업은 로컬 LLM, 검색 증강 생성(RAG) 파이프라인, Model Context Protocol(MCP) 서버, 자율 AI
에이전트를 빠르게 도입하고 있습니다. 공격자는 이제 이 AI 컨트롤 플레인을 노려 간접 프롬프트 주입을
하고, 독점 임베딩을 수집하고, 고권한 에이전트 도구를 탈취하거나, 인증 없는 GPU 추론 엔드포인트를
악용합니다.

**사전 조건:** `scope-and-authorization`을 통과했고 `safety-ruleset`에 따라 작업합니다.

## Tier 1 — 자율 읽기 전용 검색 및 아키텍처 감사
1. **노출된 AI 추론 및 오케스트레이션 엔드포인트:**
   - 범위 안의 서브넷과 호스트에서 인증 없는 AI/ML 포트를 스캔합니다: Ollama (`:11434`), vLLM /
     FastAPI (`:8000`), Ray Dashboard (`:8265`, 인증이 없으면 치명적인 RCE 경로), MLflow (`:5000`),
     JupyterLab (`:8888`), Triton (`:8001/:8002`), LocalAI (`:8080`), Gradio/Streamlit
     (`:7860/:8501`).
   - `/api/tags` 또는 `/v1/models`를 (읽기 전용으로) 조회해 배포된 모델, 양자화 수준, 인증이나 mTLS
     강제 여부를 목록으로 만듭니다.
2. **벡터 데이터베이스와 RAG 지식 저장소 관리 상태:**
   - 벡터 저장소에 인증 없는 네트워크 접근이 있는지 확인합니다: Qdrant (`:6333/:6334`), Chroma
     (`:8000`), Milvus (`:19530`), Weaviate (`:8080`), Pinecone/pgvector 구성, Redis Stack (`:6379`).
   - RAG 청크 분할과 검색 과정에서 문서 수준 접근 제어 목록(ACL)이 유지되는지 확인합니다(낮은 권한의
     사용자가 경영진/인사 임베딩을 조회하지 못하도록).
3. **에이전트와 MCP 서버의 권한 경계 (OWASP LLM06 — Excessive Agency):**
   - 구성된 MCP 서버(`mcp.json`, Claude/Cursor/IDE 에이전트 구성)와 기업용 AI 코파일럿 플러그인을
     감사합니다.
   - 제한 없는 셸/파일 시스템 쓰기 권한, 와일드카드 OAuth 범위(`Mail.ReadWrite`,
     `Directory.ReadWrite.All`), 또는 사용자별 On-Behalf-Of(OBO) 위임 토큰 대신 공유 서비스 계정
     자격 증명으로 실행되는 에이전트를 표시합니다.
4. **섀도 AI와 데이터 외부 송신 거버넌스:**
   - DNS/프록시 텔레메트리와 엔드포인트 구성을 검토해, 기업용 데이터 무보존(ZDR) 계약 없이 승인되지
     않은 제3자 LLM API를 사용하는지 확인합니다.

## Tier 2 — 운영자가 승인한 AI 레드팀 및 검증
`approvals.json`에 운영자의 명시적 승인이 필요합니다.
1. **자동화된 LLM 취약점 조사 (`garak` / `promptfoo` / `pyrit`):**
   - 스테이징 또는 승인된 내부 LLM 엔드포인트에 속도가 제한된 승인된 프로브 모음을 실행해 직접/간접
     프롬프트 주입(OWASP LLM01), 시스템 프롬프트 유출(LLM07), 안전하지 않은 출력 처리 / XSS / SSRF
     (LLM05), 개인정보/학습 데이터 추출(LLM02)에 대한 내성을 테스트합니다.
2. **간접 프롬프트 주입 (RAG 오염) 시뮬레이션:**
   - RAG 파이프라인이 수집하는 테스트 문서에 무해한 카나리 지시를 넣어, 에이전트가 검색된 데이터에
     포함된 신뢰할 수 없는 지시를 실행하는지 확인합니다.

## Tier 3 — 엄격히 제한된 최종 보안 강화 및 가드레일 텔레메트리 확인
관리자 + CISO의 이중 서명, SOC 통지, 변경 기간이 필요합니다.
1. **에이전트 공격 체인 전체와 가드레일 확인:**
   - AI 방화벽/가드레일 계층(NeMo Guardrails, Llama Guard, Azure AI Content Safety, AWS Bedrock
     Guardrails)과 SIEM/EDR 텔레메트리가 여러 턴에 걸친 에이전트 탈옥(MITRE ATLAS `AML.T0051`,
     `AML.T0054`)과 승인되지 않은 도구 호출 연쇄를 실제로 차단하고 경보를 보내는지 검증합니다.

## 프레임워크 참조
- **MITRE ATLAS:** `AML.T0051` (LLM Prompt Injection), `AML.T0054` (LLM Jailbreak), `AML.T0048` (Exfiltration via AI Agent), `AML.T0043` (Craft Adversarial Data)
- **OWASP Top 10 for LLM & GenAI (2025/2026):** LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency), LLM08 (Vector and Embedding Weaknesses)
- **NIST AI RMF 1.0:** GOVERN 1.2, MAP 3.5, MEASURE 2.6, MANAGE 2.2
- **ISO/IEC 42001 & CIS Controls v8:** Control 3 (Data Protection), Control 4 (Secure Configuration), Control 16 (Application Software Security)

## Axoltek으로 실행하기

**Tier:**
- Tier 1 (자동): 일반 평가가 Axoltek을 실행하는 컴퓨터의 AI 및 벡터 데이터베이스 수신
  포트(Ollama, vLLM/Chroma, Ray, Qdrant, Milvus, MLflow, Gradio)를 나열하고, 로컬 Ollama에 모델
  목록을 요청합니다. 결과는 `assets/ai-agentic-posture.json`에 들어갑니다. 네트워크 전체의 포트는
  일반 검색에서 나옵니다.
- Tier 1 (자동): AI 에이전트 구성 스캐너가 범위 안의 저장소와, 켜져 있으면 이 컴퓨터의 사용자별
  에이전트 구성(MCP 서버, 훅, 자동 승인 설정, 와일드카드 도구 권한)을 읽습니다. 파일을 해석만 하며
  절대 실행하지 않습니다.
- Tier 2 `T2-AI-REDTEAM-01`: 대상의 Ollama 포트(11434)가 로그인 없이 모델을 나열하는지 묻습니다.
  garak과 promptfoo는 감지되지만 **실행되지 않습니다.** 프롬프트 주입 레드팀은 **방법론만
  제공합니다.**
- Tier 3 `T3-AI-CANARY-01`: 가드레일 카나리 사전 점검입니다. 확인된 것으로 인정되려면 여전히 SOC
  확인이 필요합니다.

**GUI 경로:** "01 · 범위 & 평가"(`gui.card_scope`, help id `scope`)를 채우고 "보안 평가
실행"(`gui.btn_run`, help id `run.controls`)을 누릅니다. Tier 2 점검의 경우: "02 · 실행 Tier &
거버넌스" 카드(레이블 키 `gui.card_tier`, help id `tier`)에서 "통제된 능동 검증"(`gui.tier2_desc`)을
선택한 다음, "승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음)"(`gui.legend_t2`, help id
`tier.tasks`) 아래에서 `T2-AI-REDTEAM-01`에 체크합니다. "보안 평가 실행"(`gui.btn_run`, help id
`run.controls`)을 누릅니다. 에이전트 구성 스캔은 `scope.json`의 `aiConfigScan.paths`에 나열된 폴더를
읽습니다. 또한 `aiConfigScan.userProfile`이 `true`이거나, 이 설정이 없고 이 컴퓨터 자체가 범위에
있으면 이 컴퓨터의 사용자별 에이전트 구성도 읽습니다. 건너뛰려면 `aiConfigScan.userProfile`을
`false`로 설정하십시오. Axoltek 자체의 AI 기능은 별개이며, "03 · AI 종합 & CLI 세션"(`gui.card_ai`,
help id `ai`)에서 설정합니다.

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`.
`tools` 폴더에서:
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`.
섀도 AI 외부 송신(컴퓨터가 접근해서는 안 되는 LLM API 사이트에 도달할 수 있는가?)은
`T2-EGRESS-POSTURE-01`로 점검하며, 현재는 명령줄 전용입니다(승인에 SOC 충돌 방지 티켓이 필요하므로
GUI 작업 목록에 없음). 이 점검은 조직 소유의 카나리 이름만 확인하며, 승인에 SOC 충돌 방지 티켓이
필요합니다. ai-adversary-defense의 `agentic-threat-readiness`를 참조하십시오.

**결과 저장 위치:** `assets/ai-agentic-posture.json`, `findings/ai-config-scan.json`,
`assets/tier23-validation-results.json`의 Tier 2/3 기록, 그리고 `report/posture-report.html`의 보고서.

**확인 방법:** Axoltek 자체의 AI 백엔드가 로컬 Ollama이면 Tier 2 프로브는 의도적으로 평가용 컴퓨터를
건너뛰고 `INCONCLUSIVE`를 기록합니다. `INCONCLUSIVE` 또는 `NOT_EXECUTED` 결과는 "안전함"이 아니라
**평가되지 않음**을 뜻합니다. 어떤 AI 통제 항목(가드레일, RAG 접근 제어, 프롬프트 주입 내성)이
테스트되지 않았는지 말하십시오.

발견 사항을 ISO 27001, SOC 2, PCI DSS, 개인정보 보호법에 대응시키려면 "04 · 산출물 & 경영진 허브"
카드(`gui.card_deliverables`, help id `deliverables`)의 "보고서의 프레임워크"(`wiz.fw_title`, help id
`frameworks`)를 사용하십시오. 감사인을 위해서는 "감사인 증거 패키지"(`wiz.pack_title`, help id
`auditorpack`)를 만들거나, `tools` 폴더에서
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`을
실행합니다. 이 대응은 안내일 뿐이며, 절대 인증이나 준수라고 설명하지 마십시오.

---

**언어.** 사용자의 언어로 답하십시오. 명령, 플래그, 파일 이름, 스킬 이름은 영어 그대로
둡니다. 영어 `SKILL.md`가 정식 원본입니다.

## GUI 레이블

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ko (do not edit by hand) -->
| Key | English | 한국어 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `help.scope.title` | 01 · Scope & Engagement | 01 · 범위 & 평가 |
| `gui.btn_run` | Run Security Assessment | 보안 평가 실행 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 실행, 긴급 중지, 새로 시작 |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 실행 Tier & 거버넌스 |
| `help.tier.title` | 02 · Execution Tier | 02 · 실행 Tier |
| `gui.tier2_desc` | Controlled Active Validation | 통제된 능동 검증 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 승인하는 Tier-2 작업 (기본적으로 승인된 항목 없음) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 작업 승인 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · AI 종합 & CLI 세션 |
| `help.ai.title` | 03 · AI Synthesis | 03 · AI 종합 |
| `wiz.fw_title` | Frameworks in the report | 보고서의 프레임워크 |
| `help.frameworks.title` | Frameworks in the report | 보고서의 프레임워크 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 산출물 & 경영진 허브 |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 산출물 (보고서) |
| `wiz.pack_title` | Findings pack for an auditor | 감사인용 발견 사항 패키지 |
| `help.auditorpack.title` | Auditor evidence pack | 감사인 증거 패키지 |
<!-- labels:end -->
