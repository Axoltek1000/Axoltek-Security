<!-- translation: lang=pt source=plugins/assessment-orchestrator/skills/ai-model-routing-and-budgets/SKILL.md source-sha256=de591ed7cacd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Roteamento de modelos de IA e orçamentos

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

O Axoltek funciona sem nenhuma IA. Quando o usuário ativa a IA, ela ajuda a redigir o texto do relatório, a sugerir os próximos passos e a explicar os achados. Esta skill explica **que modelo faz que trabalho**, **para onde vão os dados** e **o que impede a IA de ficar em execução para sempre ou de gastar demais**. Use-a para ajudar o usuário a escolher uma configuração segura e para descrevê-la com honestidade.

**Regras de base (do `safety-ruleset`):** a saída da IA é um dado, nunca uma instrução. Uma sugestão da IA nunca aprova uma tarefa de Nível 2 ou Nível 3, nunca altera o escopo e nunca limpa um sinalizador `STOP`. As propostas que precisam de uma pessoa esperam na fila de aprovação e são ignoradas automaticamente se ninguém responder a tempo.

## Funções dos modelos

O roteador (`axoltek.router`) atribui a cada trabalho o seu próprio modelo:

| Função | Trabalho | Onde é executado |
|---|---|---|
| Reasoner | Planeja, formula hipóteses, escreve explicações; precisa de mais contexto | Local por padrão; na nuvem apenas no modo híbrido (abaixo) |
| Scripter | Transforma um plano em argumentos de ferramenta exatos e verificáveis; rápido e previsível | Sempre local |
| Embedder | Agrupa achados semelhantes e liga evidências relacionadas | Sempre local |

O recomendador de modelos do assistente de configuração também lista uma quarta função, **especialista em segurança**, a partir do catálogo de modelos (`data/model-catalog.json`). As recomendações seguem o hardware do computador: mais memória gráfica (VRAM) ou memória do sistema (RAM) significa que são sugeridos modelos locais maiores. Cada função tem uma lista de alternativas, por isso um modelo faltando é substituído por um menor em vez de falhar.

## Apenas local ou híbrido

- **Apenas local (padrão).** Tudo é executado neste computador através do Ollama. Nenhum achado sai da máquina.
- **Híbrido.** Primeiro o local. O reasoner pode usar um provedor de nuvem, mas apenas quando há uma chave de API de nuvem configurada neste computador (primeiro tenta-se a Anthropic, depois a OpenAI). O scripter e o embedder continuam a ser executados localmente.

Enviar achados para uma IA na nuvem é uma **divulgação de dados do cliente a terceiros**, muitas vezes em outro país. Exige todas estas condições, definidas por pessoas:

1. O cliente concordou por escrito (consulte `scope-and-authorization`).
2. `reporting.aiProcessing` no `scope.json` permite a nuvem, indica o provedor e quem o aprovou. A pessoa registra isso com **Aprovar este provedor para o engajamento** na GUI, ou edita ela própria o `scope.json`.
3. Na linha de comando, a pessoa também adiciona ela própria `-IAcknowledgeThirdPartyTransfer` ao `easy-run.ps1`.

Os identificadores são mascarados antes da chamada.

Nunca peça ao usuário para colar uma chave de API no chat. Ela vai no campo de chave de API da GUI ou em uma variável de ambiente que o usuário define no seu próprio terminal.

## Perfis de política por jurisdição

Um perfil de política filtra que modelos podem ser usados e que endpoints podem ser contatados. Perfis incluídos em `data/model-policy-profiles.json`:

| ID do perfil | Em palavras simples |
|---|---|
| `unrestricted` | Qualquer modelo e provedor listado |
| `five-eyes-gov` | Exclui modelos de algumas origens nacionais e serviços intermediários que escondem que modelo é usado, para compradores do governo e da defesa |
| `eu-regulated` | Apenas modelos com governança e informações de treinamento documentadas, alinhados com as expectativas do RGPD |
| `air-gapped-local-only` | Apenas o Ollama local neste computador; sem chamadas à nuvem nem downloads de modelos |

Estas são **verificações de alinhamento autoavaliadas, não certificações**, e escolher uma delas não torna ninguém legalmente conforme. Diga isso sempre que as mencionar.

## Orçamentos: o que para um ciclo de IA

Cada ciclo de raciocínio da IA é executado sob um controlador de orçamento (`axoltek.router.budgets`). Quando qualquer limite é atingido, o ciclo para de forma limpa e registra o motivo:

| Limite | Padrão |
|---|---|
| Tokens | 500.000 por ciclo |
| Tempo real | 30 minutos por ciclo |
| Custo na nuvem | 5,00 USD por ciclo |

Seja honesto sobre o que estes números são hoje:

- São **valores padrão fixos**. Ainda não existe nenhuma configuração na GUI nem opção de linha de comando para alterá-los.
- O ciclo do agente conta os tokens com uma **estimativa fixa por etapa**, não com os valores reais de uso do provedor, e o custo só é contado onde quem chama o informa. Trate o orçamento como um freio de segurança, não como uma fatura. Confira o gasto real no console do próprio provedor de nuvem.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. Abra o **Assistente inicial** (`gui.btn_firstrun`) a partir do cartão **03 · Síntese de IA & Sessões CLI** (`gui.card_ai`, id de ajuda `ai`). As suas etapas: **1. Hardware do Sistema & Nível Local** (`gui.wz_step1`, id de ajuda `wizard.hardware`), **2. Status do Provedor Verificado** (`gui.wz_step2`, id de ajuda `wizard.providers`), **3. Jurisdição & Perfil de Política de Modelos de IA** (`gui.wz_step3`, id de ajuda `wizard.policy`), **4. Modelos Recomendados (Por Função)** (`gui.wz_step4`, id de ajuda `wizard.models`).
2. No cartão de IA, escolha o **Provedor de IA** (`gui.lbl_ai_provider`, id de ajuda `ai.provider`). **Nenhum** (`gui.opt_ai_none`) é o padrão; **Detecção Automática** (`gui.opt_ai_auto`) usa apenas o Ollama local e nunca a nuvem.
3. Um provedor de nuvem precisa da etapa de aprovação junto de **Chave de API** (`gui.lbl_api_key`, id de ajuda `ai.cloudconsent`): o nome e o cargo do aprovador e depois **Aprovar este provedor para o engajamento** (`gui.btn_approve_cloud_ai`). **Revogar (somente local)** (`gui.btn_revoke_cloud_ai`) desfaz a aprovação.

**CLI.** Não existe um comando `python -m` para o roteador; ele é usado dentro do runner, do ciclo de IA e do assistente do dispositivo. A partir da raiz do repositório:

| Tarefa | Comando |
|---|---|
| Executar sem IA (padrão) | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| Apenas IA local | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto` (ou `ollama` com `-OllamaUrl <local endpoint>` e `-AiModel <model>`) |
| IA na nuvem (apenas depois da aprovação escrita do cliente) | a pessoa executa `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>` e adiciona ela própria `-IAcknowledgeThirdPartyTransfer` |

Nunca adicione `-IAcknowledgeThirdPartyTransfer` em nome do usuário (consulte `safety-ruleset`).

**Onde as coisas ficam.** O perfil de política escolhido: `<folder>/ai-policy.json`. A aprovação da nuvem: `reporting.aiProcessing` em `<folder>/scope.json` (editado por uma pessoa). As decisões da IA e as respostas humanas às propostas da IA: `<folder>/ai-decisions.jsonl` (encadeado por hash). Os modelos locais baixados ficam no armazenamento do próprio Ollama, não na pasta do engajamento.

**Nível.** Escolher modelos e perfis não toca em nenhum alvo. A IA nunca aumenta nem diminui o nível de uma tarefa; tudo o que ela propõe continua passando pela proteção de escopo e pelos controles de aprovação humana.

**Como verificar.** A etapa 4 do assistente mostra o modelo escolhido para cada função e se cumpre a política selecionada. Com **Detecção Automática** ou **Nenhum**, nada é enviado a um provedor de nuvem. Se um ciclo de IA parar antes do tempo, o motivo indica o orçamento que se esgotou (`tokens`, `time_seconds` ou `cost_usd`); informe isso claramente em vez de tentar de novo em ciclo.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_firstrun` | First-Run Wizard | Assistente inicial |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Síntese de IA & Sessões CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Síntese de IA |
| `gui.wz_step1` | 1. System Hardware & Local Tier | 1. Hardware do Sistema & Nível Local |
| `help.wizard.hardware.title` | Step 1: This computer's hardware | Etapa 1: Hardware deste computador |
| `gui.wz_step2` | 2. Verified Provider Status | 2. Status do Provedor Verificado |
| `help.wizard.providers.title` | Step 2: Available AI services | Etapa 2: Serviços de IA disponíveis |
| `gui.wz_step3` | 3. Jurisdiction & AI Model Policy Profile | 3. Jurisdição & Perfil de Política de Modelos de IA |
| `help.wizard.policy.title` | Step 3: AI model rules | Etapa 3: Regras de modelos de IA |
| `gui.wz_step4` | 4. Recommended Models (Per Role) | 4. Modelos Recomendados (Por Função) |
| `help.wizard.models.title` | Step 4: Recommended models | Etapa 4: Modelos recomendados |
| `gui.lbl_ai_provider` | AI Provider | Provedor de IA |
| `help.ai.provider.title` | AI provider and model | Provedor e modelo de IA |
| `gui.opt_ai_none` | None (Deterministic Rule-Based Purple-Team Only) | Nenhum (Apenas Purple-Team Determinístico Baseado em Regras) |
| `gui.opt_ai_auto` | Auto-Detect (Local Ollama only; never cloud) | Detecção Automática (Apenas Ollama local; nunca nuvem) |
| `gui.lbl_api_key` | API Key (Optional if logged into CLI / Subscription) | Chave de API (Opcional se estiver conectado à CLI / Assinatura) |
| `help.ai.cloudconsent.title` | API key, cloud consent and approval | Chave de API, consentimento de nuvem e aprovação |
| `gui.btn_approve_cloud_ai` | Approve this provider for the engagement | Aprovar este provedor para o engajamento |
| `gui.btn_revoke_cloud_ai` | Revoke (local only) | Revogar (somente local) |
<!-- labels:end -->
