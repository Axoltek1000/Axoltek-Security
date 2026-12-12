<!-- translation: lang=pt source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Postura de segurança de IA de fronteira, LLM e agentes

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

As empresas estão implantando rapidamente LLMs locais, pipelines de geração aumentada por recuperação (RAG), servidores Model Context Protocol (MCP) e agentes de IA autônomos. Os atacantes agora miram esse plano de controle de IA para conseguir injeção indireta de prompt, extrair embeddings proprietários, sequestrar ferramentas de agentes com privilégios elevados ou abusar de endpoints de inferência em GPU sem autenticação.

**Pré-requisitos:** `scope-and-authorization` aprovado e trabalho sob o `safety-ruleset`.

## Nível 1 — Descoberta autônoma somente leitura e auditoria de arquitetura
1. **Endpoints de inferência e orquestração de IA expostos:**
   - Verifique as sub-redes e os hosts no escopo em busca de portas de IA/ML sem autenticação: Ollama (`:11434`), vLLM / FastAPI (`:8000`), Ray Dashboard (`:8265` — vetor crítico de RCE se estiver sem autenticação), MLflow (`:5000`), JupyterLab (`:8888`), Triton (`:8001/:8002`), LocalAI (`:8080`) e Gradio/Streamlit (`:7860/:8501`).
   - Consulte `/api/tags` ou `/v1/models` (somente leitura) para inventariar os modelos implantados, os níveis de quantização e se há autenticação ou mTLS obrigatórios.
2. **Higiene de bancos de dados vetoriais e repositórios de conhecimento RAG:**
   - Verifique se os repositórios vetoriais aceitam acesso de rede sem autenticação: Qdrant (`:6333/:6334`), Chroma (`:8000`), Milvus (`:19530`), Weaviate (`:8080`), configurações de Pinecone/pgvector e Redis Stack (`:6379`).
   - Verifique se as listas de controle de acesso (ACLs) por documento são preservadas durante a fragmentação e a recuperação do RAG (impedindo que usuários com poucos privilégios consultem embeddings da diretoria ou de RH).
3. **Limites de privilégio de agentes e servidores MCP (OWASP LLM06 — Excessive Agency):**
   - Audite os servidores MCP configurados (`mcp.json`, configurações de agentes do Claude/Cursor/IDE) e os plugins de copilotos de IA corporativos.
   - Sinalize agentes executados com acesso irrestrito ao shell ou de escrita no sistema de arquivos, escopos OAuth curinga (`Mail.ReadWrite`, `Directory.ReadWrite.All`) ou credenciais de conta de serviço compartilhadas em vez de tokens delegados On-Behalf-Of (OBO) por usuário.
4. **Governança de IA paralela (shadow AI) e saída de dados:**
   - Revise a telemetria de DNS/proxy e as configurações dos endpoints em busca de uso não autorizado de APIs de LLM de terceiros sem acordos corporativos de retenção zero de dados (ZDR).

## Nível 2 — Red teaming e validação de IA aprovados pelo operador
Requer aprovação explícita do operador em `approvals.json`:
1. **Sondagem automatizada de vulnerabilidades de LLM (`garak` / `promptfoo` / `pyrit`):**
   - Execute conjuntos de sondas autorizados e com limite de taxa contra endpoints de LLM de homologação ou internos aprovados, para testar a resistência a injeção de prompt direta/indireta (OWASP LLM01), vazamento do prompt de sistema (LLM07), tratamento inseguro de saída / XSS / SSRF (LLM05) e extração de dados pessoais ou de treinamento (LLM02).
2. **Simulação de injeção indireta de prompt (envenenamento de RAG):**
   - Coloque uma instrução canário inofensiva em um documento de teste ingerido pelo pipeline RAG para verificar se o agente executa instruções não confiáveis embutidas nos dados recuperados.

## Nível 3 — Verificação final, muito restrita, de hardening e da telemetria de guardrails
Requer a dupla assinatura de Admin + CISO, aviso ao SOC e uma janela de mudanças:
1. **Verificação de ponta a ponta da cadeia de ataque de agentes e dos guardrails:**
   - Valide que as camadas de firewall/guardrail de IA (NeMo Guardrails, Llama Guard, Azure AI Content Safety, AWS Bedrock Guardrails) e a telemetria de SIEM/EDR bloqueiam ativamente e alertam sobre jailbreaks de agentes em várias interações (MITRE ATLAS `AML.T0051`, `AML.T0054`) e sobre encadeamento não autorizado de chamadas de ferramentas.

## Referências de frameworks
- **MITRE ATLAS:** `AML.T0051` (injeção de prompt em LLM), `AML.T0054` (jailbreak de LLM), `AML.T0048` (exfiltração via agente de IA), `AML.T0043` (criação de dados adversariais)
- **OWASP Top 10 for LLM & GenAI (2025/2026):** LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency), LLM08 (Vector and Embedding Weaknesses)
- **NIST AI RMF 1.0:** GOVERN 1.2, MAP 3.5, MEASURE 2.6, MANAGE 2.2
- **ISO/IEC 42001 e CIS Controls v8:** Control 3 (proteção de dados), Control 4 (configuração segura), Control 16 (segurança de software de aplicação)

## Execute com o Axoltek

**Nível:**
- Nível 1 (automático): a avaliação normal lista os serviços de IA e de bancos de dados vetoriais em escuta (Ollama, vLLM/Chroma, Ray, Qdrant, Milvus, MLflow, Gradio) no computador que executa o Axoltek e pede ao Ollama local a sua lista de modelos. Os resultados vão para `assets/ai-agentic-posture.json`. As portas de toda a rede vêm da descoberta normal.
- Nível 1 (automático): o analisador de configurações de agentes de IA lê os repositórios no escopo e, quando ativado, as configurações de agentes por usuário deste computador (servidores MCP, hooks, ajustes de aprovação automática, permissões curinga de ferramentas). Ele apenas analisa os arquivos e nunca os executa.
- Nível 2 `T2-AI-REDTEAM-01`: pergunta à porta Ollama do alvo (11434) se ela lista modelos sem login. garak e promptfoo são detectados, mas **não são executados**; o red teaming de injeção de prompt é **apenas metodologia**.
- Nível 3 `T3-AI-CANARY-01`: uma verificação prévia com canário dos guardrails. Ainda é necessária uma confirmação do SOC para que conte como verificado.

**Caminho na GUI:** preencha "01 · Escopo & Engajamento" (`gui.card_scope`, id de ajuda `scope`) e pressione "Executar Avaliação de Segurança" (`gui.btn_run`, id de ajuda `run.controls`). Para a verificação de Nível 2: No cartão "02 · Nível de Execução & Governança" (chave de rótulo `gui.card_tier`, id de ajuda `tier`), escolha "Validação Ativa Controlada" (`gui.tier2_desc`) e, em "Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão)" (`gui.legend_t2`, id de ajuda `tier.tasks`), marque `T2-AI-REDTEAM-01`. Pressione "Executar Avaliação de Segurança" (`gui.btn_run`, id de ajuda `run.controls`). O analisador de configurações de agentes lê as pastas listadas em `scope.json` em `aiConfigScan.paths`. Ele também lê as configurações de agentes por usuário deste computador quando `aiConfigScan.userProfile` é `true` ou, se esse ajuste não existir, sempre que este computador estiver no escopo. Defina `aiConfigScan.userProfile` como `false` para ignorá-las. Os recursos de IA do próprio Axoltek são outra coisa e são configurados em "03 · Síntese de IA & Sessões CLI" (`gui.card_ai`, id de ajuda `ai`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`.
A partir da pasta `tools`:
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`.
A saída de dados para IA paralela (um computador consegue acessar sites de API de LLM que não deveria?) é verificada por `T2-EGRESS-POSTURE-01`, que por enquanto só existe na linha de comando (não está na lista de tarefas da GUI porque a sua aprovação exige um ticket de desconflito do SOC). Essa verificação resolve apenas nomes canário pertencentes à organização e precisa de um ticket de desconflito do SOC na aprovação. Consulte `agentic-threat-readiness` em ai-adversary-defense.

**Onde ficam os resultados:** `assets/ai-agentic-posture.json`, `findings/ai-config-scan.json`, os registros de Nível 2/3 em `assets/tier23-validation-results.json` e o relatório em `report/posture-report.html`.

**Como verificar:** se o backend de IA do próprio Axoltek for um Ollama local, a sonda de Nível 2 ignora de propósito o computador da avaliação e registra `INCONCLUSIVE`. Um resultado `INCONCLUSIVE` ou `NOT_EXECUTED` significa **não avaliado**, e não "seguro". Diga quais controles de IA (guardrails, controle de acesso do RAG, resistência a injeção de prompt) não foram testados.

Para relacionar os achados com ISO 27001, SOC 2, PCI DSS ou uma lei de privacidade, use "Frameworks no relatório" (`wiz.fw_title`, id de ajuda `frameworks`) no cartão "04 · Entregáveis & Central Executiva" (`gui.card_deliverables`, id de ajuda `deliverables`). Para um auditor, gere o "Pacote de evidências para auditor" (`wiz.pack_title`, id de ajuda `auditorpack`) ou execute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` a partir da pasta `tools`. A correspondência é apenas orientativa; nunca a descreva como certificação ou conformidade.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `gui.tier2_desc` | Controlled Active Validation | Validação Ativa Controlada |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprovação de tarefas de Nível 2 / Nível 3 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Síntese de IA & Sessões CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Síntese de IA |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
<!-- labels:end -->
