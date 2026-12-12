id:              F-0014
title:           Frontier AI, LLM inference & agentic MCP attack surface lacks authentication and input/output guardrails
severity:        High
cvss:            8.1  (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N)
workstream:      ai
assets:          AI Endpoints (0) | Models: Local/Network AI Inference & MCP Agents
status:          confirmed
description:     Discovered active local or network-reachable AI inference endpoints / agentic MCP configurations (Local/Network AI Inference & MCP Agents) operating without authentication, RAG document-ACL enforcement, or runtime prompt-injection guardrails. Under OWASP LLM Top 10 (LLM01 Prompt Injection, LLM06 Excessive Agency, LLM08 Vector Weaknesses) and MITRE ATLAS, untrusted external content (emails, web pages, poisoned RAG documents) can hijack agent tool execution to exfiltrate sensitive data or execute arbitrary commands.
evidence:        engagement/assets/ai-agentic-posture.json
attack_path:     Adversary embeds indirect prompt injection in an email or RAG document -> AI agent ingests content -> hijacked LLM invokes MCP/filesystem/API tools with user or service-account privileges -> exfiltrates secrets.
mitre_attack:    MITRE ATLAS AML.T0051 (LLM Prompt Injection), AML.T0054 (LLM Jailbreak), AML.T0048 (Exfiltration via AI Agent), T1059 (Command & Scripting)
business_impact: Autonomous AI agents or unauthenticated LLM/vector endpoints can be weaponized to bypass traditional RBAC, leak proprietary intellectual property, or execute unauthorized actions across connected SaaS and code repositories.
remediation:     Bind local inference servers (Ollama :11434, vLLM :8000, Qdrant :6333) strictly to 127.0.0.1 or front them with an authenticating API gateway; enforce human-in-the-loop approval for all state-changing MCP/agent tool calls; preserve document-level ACLs in vector databases; deploy runtime AI guardrails (Llama Guard / NeMo Guardrails / Promptfoo CI red-teaming).
detection_engineering: Log all LLM prompts, retrieved RAG chunks, and MCP tool invocations to SIEM; alert on high-frequency token exhaustion, system-prompt extraction patterns, or agent tool calls spawning shell/network subprocesses.
verification_steps: Run NVIDIA Garak or Promptfoo OWASP LLM red-team probes against the endpoint and verify unauthenticated requests are rejected (HTTP 401/403) and indirect injection payloads are blocked by guardrails.
owner:           AI Platform & Application Security Team
effort:          Medium
framework_refs:  OWASP LLM Top 10 (2025/2026) LLM01, LLM06, LLM08; MITRE ATLAS; NIST AI RMF 1.0; ISO/IEC 42001; CIS Controls v8 16

