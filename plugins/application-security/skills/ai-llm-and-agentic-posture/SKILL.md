---
name: ai-llm-and-agentic-posture
description: >-
  Use to assess the security posture of enterprise Generative AI, LLM, RAG, vector
  database, MCP server, and autonomous agent deployments against MITRE ATLAS, OWASP
  Top 10 for LLM Applications (2025/2026), and NIST AI RMF. Covers Tier-1 unauthenticated
  inference/vector endpoint discovery (Ollama, vLLM, Ray, Qdrant, Chroma), MCP/agent
  tool-permission review, Tier-2 adversarial red-teaming (Promptfoo, Garak, PyRIT),
  and Tier-3 guardrail/DLP telemetry verification.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Frontier AI, LLM & Agentic Security Posture

Enterprises are rapidly deploying local LLMs, Retrieval-Augmented Generation (RAG) pipelines, Model Context Protocol (MCP) servers, and autonomous AI agents. Attackers now target this AI control plane to achieve indirect prompt injection, harvest proprietary embeddings, hijack high-privilege agent tools, or abuse unauthenticated GPU inference endpoints.

**Preconditions:** `scope-and-authorization` passed and operating under `safety-ruleset`.

## Tier 1 — Autonomous Read-Only Discovery & Architecture Audit
1. **Exposed AI Inference & Orchestration Endpoints:**
   - Scan in-scope subnets and hosts for unauthenticated AI/ML ports: Ollama (`:11434`), vLLM / FastAPI (`:8000`), Ray Dashboard (`:8265` — critical RCE vector if unauthenticated), MLflow (`:5000`), JupyterLab (`:8888`), Triton (`:8001/:8002`), LocalAI (`:8080`), and Gradio/Streamlit (`:7860/:8501`).
   - Query `/api/tags` or `/v1/models` (read-only) to inventory deployed models, quantization levels, and whether authentication or mTLS is enforced.
2. **Vector Database & RAG Knowledge Store Hygiene:**
   - Check vector stores for unauthenticated network access: Qdrant (`:6333/:6334`), Chroma (`:8000`), Milvus (`:19530`), Weaviate (`:8080`), Pinecone/pgvector configurations, and Redis Stack (`:6379`).
   - Verify whether document-level Access Control Lists (ACLs) are preserved during RAG chunking and retrieval (preventing low-privilege users from querying executive/HR embeddings).
3. **Agentic & MCP Server Privilege Boundaries (OWASP LLM06 — Excessive Agency):**
   - Audit configured MCP servers (`mcp.json`, Claude/Cursor/IDE agent configs) and enterprise AI copilot plugins.
   - Flag agents running with unrestricted shell/filesystem write access, wildcard OAuth scopes (`Mail.ReadWrite`, `Directory.ReadWrite.All`), or shared service-account credentials instead of per-user On-Behalf-Of (OBO) delegated tokens.
4. **Shadow AI & Data Egress Governance:**
   - Review DNS/proxy telemetry and endpoint configurations for unsanctioned third-party LLM API usage without enterprise zero-data-retention (ZDR) agreements.

## Tier 2 — Operator-Approved AI Red Teaming & Validation
Requires explicit operator approval in `approvals.json`:
1. **Automated LLM Vulnerability Probing (`garak` / `promptfoo` / `pyrit`):**
   - Run rate-capped, authorized probe suites against staging or approved internal LLM endpoints to test resilience against direct/indirect prompt injection (OWASP LLM01), system prompt leakage (LLM07), insecure output handling / XSS / SSRF (LLM05), and PII/training data extraction (LLM02).
2. **Indirect Prompt Injection (RAG Poisoning) Simulation:**
   - Place a benign canary instruction inside a test document ingested by the RAG pipeline to verify whether the agent executes untrusted instructions embedded in retrieved data.

## Tier 3 — Heavily Restricted Final Hardening & Guardrail Telemetry Verification
Requires dual Admin + CISO sign-off, SOC notification, and change window:
1. **End-to-End Agentic Kill-Chain & Guardrail Verification:**
   - Validate that AI firewall/guardrail layers (NeMo Guardrails, Llama Guard, Azure AI Content Safety, AWS Bedrock Guardrails) and SIEM/EDR telemetry actively block and alert on multi-turn agentic jailbreaks (MITRE ATLAS `AML.T0051`, `AML.T0054`) and unauthorized tool-call chaining.

## Framework References
- **MITRE ATLAS:** `AML.T0051` (LLM Prompt Injection), `AML.T0054` (LLM Jailbreak), `AML.T0048` (Exfiltration via AI Agent), `AML.T0043` (Craft Adversarial Data)
- **OWASP Top 10 for LLM & GenAI (2025/2026):** LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency), LLM08 (Vector and Embedding Weaknesses)
- **NIST AI RMF 1.0:** GOVERN 1.2, MAP 3.5, MEASURE 2.6, MANAGE 2.2
- **ISO/IEC 42001 & CIS Controls v8:** Control 3 (Data Protection), Control 4 (Secure Configuration), Control 16 (Application Software Security)

## Run it with Axoltek

**Tier:**
- Tier 1 (automatic): the normal assessment lists AI and vector-database listeners
  (Ollama, vLLM/Chroma, Ray, Qdrant, Milvus, MLflow, Gradio) on the computer running
  Axoltek, and asks the local Ollama for its model list. Results go to
  `assets/ai-agentic-posture.json`. Network-wide ports come from normal discovery.
- Tier 1 (automatic): the AI agent-config scanner reads in-scope repositories and, when
  enabled, this computer's per-user agent configs (MCP servers, hooks, auto-approve
  settings, wildcard tool grants). It parses files only and never runs them.
- Tier 2 `T2-AI-REDTEAM-01`: asks the target's Ollama port (11434) whether it lists models
  without a login. garak and promptfoo are detected but **not run**; prompt-injection
  red-teaming is **methodology only**.
- Tier 3 `T3-AI-CANARY-01`: a guardrail canary pre-check. A SOC confirmation is still
  needed before it counts as verified.

**GUI path:** fill in "01 · Scope & Engagement" (`gui.card_scope`, help id `scope`) and
press "Run Security Assessment" (`gui.btn_run`, help id `run.controls`). For the Tier 2
check: In the card "02 · Execution Tier & Governance" (label key `gui.card_tier`, help id `tier`) choose "Controlled Active Validation" (`gui.tier2_desc`), then under "Tier-2 tasks you approve (none are approved by default)" (`gui.legend_t2`, help id `tier.tasks`) tick `T2-AI-REDTEAM-01`. Press "Run Security Assessment" (`gui.btn_run`, help id `run.controls`). The agent-config scan reads folders
listed in `scope.json` under `aiConfigScan.paths`. It also reads this computer's per-user
agent configs when `aiConfigScan.userProfile` is `true`, or, if that setting is left out,
whenever this computer is itself in scope. Set `aiConfigScan.userProfile` to `false` to
skip them. Axoltek's own AI features are a
separate thing, set up in "03 · AI Synthesis & CLI Sessions" (`gui.card_ai`, help id `ai`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`.
From the `tools` folder:
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`.
Shadow-AI egress (can a computer reach LLM API sites it should not?) is checked by
`T2-EGRESS-POSTURE-01`, which is command-line only for now (it is not in the GUI task list,
because its approval needs a SOC deconfliction ticket). That check resolves only organisation-owned canary names and
needs a SOC deconfliction ticket in its approval. See `agentic-threat-readiness` in
ai-adversary-defense.

**Where results land:** `assets/ai-agentic-posture.json`, `findings/ai-config-scan.json`,
Tier 2/3 records in `assets/tier23-validation-results.json`, and the report in
`report/posture-report.html`.

**How to check:** if Axoltek's own AI backend is a local Ollama, the Tier 2 probe skips
the assessment computer on purpose and records `INCONCLUSIVE`. An `INCONCLUSIVE` or
`NOT_EXECUTED` result means **not assessed**, not "secure". Say which AI controls
(guardrails, RAG access control, prompt-injection resistance) were not tested.

To map findings to ISO 27001, SOC 2, PCI DSS or a privacy law, use "Frameworks in the report" (`wiz.fw_title`, help id `frameworks`) in the card "04 · Deliverables & Executive Hub" (`gui.card_deliverables`, help id `deliverables`). For an auditor, build the "Auditor evidence pack" (`wiz.pack_title`, help id `auditorpack`) or run `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` from the `tools` folder. The mapping is guidance; never describe it as certification or compliance.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
