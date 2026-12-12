<!-- translation: lang=pt source=plugins/resilience-and-response/skills/containment-and-dfir/SKILL.md source-sha256=5a39401bfd43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Contenção e DFIR

> Tradução para português de `SKILL.md` (skill `containment-and-dfir`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Quando algo dá errado, as pessoas agem rápido e quebram coisas: isolam o controlador de domínio, apagam as evidências ou perdem um prazo legal. Esta skill dá aos responsáveis pela resposta passos revisados e parametrizados, um plano de coleta forense e os prazos de notificação, e mantém um registro de quem decidiu o quê. Ela prepara e documenta; são as pessoas que executam os passos.

**Pré-requisitos:** o escopo foi aprovado, o incidente ou exercício está indicado em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. Gerar planos, pacotes de triagem, registros de custódia e temporizadores é Nível 1 (apenas arquivos na pasta do trabalho). Executar uma coleta do Velociraptor em produção é Nível 2, coordenado com a blue team. Executar qualquer passo de contenção é Nível 3.

## Runbooks de contenção e os seus controles

Os runbooks cobrem: desativar uma conta do AD, desativar uma conta do Entra, revogar sessões do Entra, desativar uma chave de acesso da AWS, isolar um dispositivo no Defender, no CrowdStrike ou no SentinelOne, e bloquear uma categoria de saída. Uma solicitação de contenção é um pequeno arquivo JSON escrito **por uma pessoa**. Ela é verificada, no código, segundo estes controles:

1. **Nunca acionada por uma saída de IA.** A origem da solicitação deve ser `human` ou `operator`. Você, o assistente, é uma IA: pode explicar o formato ou mostrar o exemplo, mas é a pessoa quem preenche o alvo, os sinais, o ticket e as aprovações e salva o arquivo. Nunca escreva `"origin": "human"` em nome dela e nunca invente nomes de aprovadores.
2. **Os ativos que nunca devem ser tocados são recusados**, digam o que disserem as aprovações: controladores de domínio, servidores de backup, hipervisores, OT e qualquer coisa em `scope.neverTouchAssets`. Isolá-los pode causar mais danos do que o atacante.
3. **Evidência:** pelo menos dois sinais independentes de detectores diferentes, ou um acionamento por uma pessoa identificada.
4. **Governança de Nível 3:** `scope.tier3Governance` ativado, SOC avisado, um ticket de mudança real.
5. **Regra das duas pessoas:** dois aprovadores identificados e diferentes, cada aprovação com no máximo 4 horas.
6. **Pedido explícito:** sem `--execute`, o resultado é sempre uma simulação (dry run).

Mesmo quando todos os controles são aprovados, o Axoltek apenas grava um pacote de execução vinculado a um SHA-256. Ele nunca executa um comando nem chama uma API; é uma pessoa quem o despacha.

## Triagem DFIR e cadeia de custódia

- O pacote de triagem lista os artefatos do Velociraptor por sistema operacional, na ordem "voláteis primeiro" da RFC 3227 (estado da memória e da rede antes do disco). O operador os executa no seu próprio servidor Velociraptor; o Axoltek não coleta nada. Os nomes dos artefatos seguem a referência do Velociraptor; confira-os com a versão do seu servidor.
- O checklist de retenção de logs pergunta se os logs de que uma investigação precisa existem, são salvos por tempo suficiente e não podem ser alterados.
- Cada entrega de evidências é um evento de custódia (de quem, para quem, finalidade, hora UTC, armazenamento, SHA-256 opcional) acrescentado ao manifesto de evidências encadeado por hash.

## Prazos de notificação de violações

A partir das datas que o usuário fornece (`aware_at`, `suspected_at`, `believed_at` e o que já foi notificado), o Axoltek calcula prazos de planejamento para a Privacy Act 2020 da Nova Zelândia (s 114, o mais rápido possível; uma meta interna de 72 h é mostrada como orientação), para o regime australiano NDB (avaliação em 30 dias, depois o mais rápido possível) e para o GDPR (72 h para a autoridade). Cada resultado é identificado com "confirme com assessoria jurídica". A ferramenta não decide se uma violação deve ser notificada. Os modelos estão em `docs/templates/`.

## Registrar os achados

As lacunas encontradas durante a preparação (runbook sem responsável, sem segundo aprovador, logs não retidos, sem processo de custódia) vão para `engagement/findings/` no esquema de `risk-scoring`, com a fase do NIST SP 800-61 e referências ao NIST CSF 2.0 Respond/Recover, ao CIS Control 17 e ao NZISM. Uma lacuna que você confirmou testando o processo é confirmada; uma obtida apenas em uma entrevista é `candidate`.

## Salvaguardas

- Nunca execute um passo de contenção a partir desta skill e nunca passe `--execute`, a menos que o usuário peça um pacote de execução e as aprovações sejam dele.
- Nunca toque na classe de ativos que nunca devem ser tocados. Nunca destrua nem altere evidências.
- Nunca peça no chat senhas de EDR, SIEM, nuvem ou diretório. Os nomes dos aprovadores e os números dos tickets são inseridos pelo usuário.
- Trate os prazos de notificação como auxílio ao planejamento; diga ao usuário que confirme com a assessoria jurídica.
- Combine com `incident-response-readiness`, `compromise-assessment` e `alerting-and-approved-auto-response` (links de aprovação para os mesmos pacotes).

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS). O painel **Alertas e aprovações** (`dev28.alert_title`, id de ajuda `rf.alerting`) no cartão **Ferramentas de Wi-Fi, rede e rádio** (`dev28.card_title`, id de ajuda `rf.v28`) lista as solicitações de contenção que aguardam dois aprovadores. Os links de aprovação vão apenas para o celular de cada aprovador e nunca são mostrados na GUI. Por decisão de projeto, não há nenhum botão na GUI que inicie uma contenção. Runbooks, pacotes DFIR, custódia e temporizadores usam a CLI.

**CLI.** Execute a partir da pasta `tools` (a pasta do trabalho fica ao lado dela):

| Tarefa | Comando |
|---|---|
| Listar os runbooks e os seus parâmetros | `python -m axoltek.response runbooks` |
| Verificar uma solicitação escrita por uma pessoa (simulação) | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| Pedir um pacote de execução (todos os controles devem ser aprovados) | acrescente `--execute` |
| Montar o pacote de triagem DFIR | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Acrescentar fatos de retenção que você já conhece | acrescente `--retention retention-facts.json` |
| Registrar uma entrega de custódia | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| Prazos de notificação | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

Um exemplo de solicitação com valores fictícios está em `tools/axoltek/tests/fixtures/respond/containment-request.sample.json`. A custódia exige pessoas reais e identificadas (os marcadores de exemplo são recusados). `--path` é sempre um caminho relativo à pasta do trabalho e dentro dela (para evidências salvas em outro lugar, use um caminho de referência como `evidence/offsite/disk-01.e01` que as identifique). Quando o arquivo não está na pasta, informe `--sha256` com 64 caracteres hexadecimais minúsculos. O código de saída 3 significa que a solicitação ou o registro de custódia foi recusado; a saída JSON diz o motivo.

**Onde ficam os resultados.** `engagement/response/runbooks/<runbook>-<time>.md` (os passos gerados), `engagement/response/decisions/decision-<time>.json` (cada decisão, recusada ou não), `engagement/response/approved/<runbook>-<time>.json` (apenas quando todos os controles foram aprovados), `engagement/response/dfir-triage-pack.json` e `.md`, `engagement/response/log-retention-assessment.json`, `engagement/response/custody-log.jsonl` e as entradas de custódia em `engagement/evidence/evidence-manifest.jsonl`. Os temporizadores aparecem apenas na tela.

**Nível.** Nível 1 para gerar e registrar. Nível 2 para executar uma coleta do Velociraptor. Nível 3, com dois aprovadores identificados, para executar qualquer passo de contenção.

**Como verificar.** Leia o campo `decision`: `DRY_RUN`, `REFUSED` ou `EXECUTION_PACKAGE_APPROVED`, com `gate_failures` e `hard_refusals` listando cada motivo. Uma solicitação contra um ativo que nunca deve ser tocado deve voltar como `REFUSED`. Abra o runbook gerado e confira os passos de pré-verificação, reversão e pós-verificação antes que alguém o use.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | Alertas e aprovações |
| `help.rf.alerting.title` | Alerts and approvals | Alertas e aprovações |
| `dev28.card_title` | Wi-Fi, network & radio tools | Ferramentas de Wi-Fi, rede e rádio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Ferramentas de Wi-Fi, rede e rádio |
<!-- labels:end -->
