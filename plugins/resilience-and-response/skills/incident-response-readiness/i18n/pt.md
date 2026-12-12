<!-- translation: lang=pt source=plugins/resilience-and-response/skills/incident-response-readiness/SKILL.md source-sha256=42b12bfbb9c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Preparação para resposta a incidentes

> Tradução para português de `SKILL.md` (skill `incident-response-readiness`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Um incidente não é o momento de descobrir que o plano está desatualizado e que ninguém sabe a quem ligar. Esta skill avalia se a organização conseguiria realmente conduzir um incidente de ponta a ponta (detectá-lo, decidir, contê-lo, recuperar-se e aprender) segundo o ciclo de vida do NIST SP 800-61: preparação; detecção e análise; contenção, erradicação e recuperação; e atividades pós-incidente.

**Pré-requisitos:** o escopo foi aprovado, a documentação de resposta a incidentes, os contratos de SOC/MDR e as ferramentas de casos/DFIR dentro do escopo estão indicados em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. Revisar planos, playbooks, contratos e registros de exercícios é Nível 1 (somente leitura, autônomo). Qualquer caça a ameaças ao vivo ou coleta DFIR em produção é intrusiva, coordenada com a blue team, e pertence ao Nível 2 (aprovação humana explícita). Nunca desative controles, nunca destrua evidências e nunca faça nada que simule um incidente real ou uma ação destrutiva (Proibido em qualquer nível).

## Avaliar a preparação

- **Plano e playbooks.** Confirme que existe um plano de resposta a incidentes, que está atualizado (revisado em um intervalo razoável) e que é apoiado por playbooks de cenários: ransomware, comprometimento de e-mail corporativo, violação de dados, comprometimento de conta na nuvem. Um plano que não indica passos concretos é uma aspiração, não algo operacional.
- **Funções e escalonamento.** Quem é o comandante do incidente? As escalas de plantão, os caminhos de escalonamento, os contatos fora de banda e a autoridade de decisão (isolar, tirar sistemas do ar, notificar) estão definidos e acessíveis? Verifique se as notificações às áreas jurídica, de comunicação, de privacidade e à diretoria estão integradas, incluindo as obrigações de notificação de violações e de relato da Nova Zelândia.
- **Acordos de SOC/MDR.** Se o monitoramento é interno, gerenciado ou híbrido; horário de cobertura; SLAs de resposta; e a passagem de responsabilidade entre o provedor e a organização. Confirme que o contrato permite as ações que os playbooks pressupõem.

## Avaliar a detecção, a análise e a preparação forense

- Confirme que o caminho do alerta até o incidente triado funciona; é aqui que esta skill se apoia em `detection-and-logging-coverage` para saber se o sinal sequer existe para detectar o incidente.
- **Preparação forense.** As fontes de logs, a retenção e o acesso necessários para investigar estão disponíveis antes de um incidente? Existe um processo documentado e sólido de tratamento de evidências e de cadeia de custódia, para que as conclusões resistam a questionamentos?
- Ferramentas ilustrativas, executadas pela equipe: Velociraptor (DFIR e caça em endpoints), TheHive com Cortex (gestão de casos e análise de observáveis; observe que o TheHive 5 é comercial e o Cortex é código aberto), Wazuh (SIEM/XDR aberto para telemetria de referência). Registre a ferramenta e a versão; elas apoiam a revisão e as caças coordenadas, não atacam nem simulam um incidente.

## Avaliar a recuperação e o aprendizado pós-incidente

- A recuperação se integra com `backup-and-ransomware-resilience`: o plano de resposta a incidentes deve apontar para procedimentos de restauração testados, e não apenas supor que os backups funcionam.
- **Frequência dos exercícios de mesa (tabletop).** Os exercícios são feitos com frequência regular, envolvem os tomadores de decisão além dos responsáveis pela resposta, e as lições são acompanhadas até o fechamento?
- Confirme que uma etapa real pós-incidente (lições aprendidas) leva as correções de volta às detecções, aos playbooks e aos controles: é o ciclo que transforma um incidente em menos incidentes futuros.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (referência mascarada de sistema/equipe/contrato), evidência (trecho do plano, registro de exercício ou nota de uma caça coordenada; nunca a saída de um incidente simulado), impacto no negócio (detecção mais lenta, recuperação malfeita, obrigações não cumpridas), remediação e referências de frameworks: fase do ciclo de vida do NIST SP 800-61; NIST CSF 2.0 Respond e Recover; CIS Control 17 (Incident Response Management); NZISM; NZ PSR. Elimine duplicidades pela causa raiz e marque os itens não verificados como `candidate` (plausível).

## Salvaguardas

- Por padrão, revisão. Nada aqui simula um incidente real, implanta ransomware real ou realiza uma ação destrutiva (Proibido em qualquer nível): a preparação é avaliada a partir da documentação, dos processos e de uma revisão coordenada.
- Qualquer caça ao vivo ou coleta DFIR em produção é Nível 2, coordenada com a blue team e registrada em `activity-log.md`; trate qualquer segredo ou dado pessoal capturado conforme `safety-ruleset` (mascarar, nunca colar).
- Combine com `detection-and-logging-coverage` para o lado da detecção e com `backup-and-ransomware-resilience` para a recuperação; pontue via `risk-scoring`, compare via `maturity-benchmark` e informe `engagement-orchestrator`.

## Execute com o Axoltek

A revisão da preparação (plano, funções, contrato de SOC/MDR, registros de exercícios de mesa) é **somente metodologia**: leia os documentos e registre os achados. O Axoltek acrescenta quatro auxiliares que transformam o plano no papel em algo que pode ser testado. Cada um tem a sua própria skill com os detalhes: `containment-and-dfir`, `compromise-assessment`, `deception-and-canary-tokens` e `alerting-and-approved-auto-response`.

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

- **Alertas e aprovações** (`dev28.alert_title`, id de ajuda `rf.alerting`), um painel dentro do cartão **Ferramentas de Wi-Fi, rede e rádio** (`dev28.card_title`, id de ajuda `rf.v28`). Clique em **Atualizar** para ver se o serviço de alertas está em execução, quantos aprovadores estão configurados e quais solicitações de contenção aguardam dois aprovadores. A falta de um segundo aprovador é, por si só, um achado de preparação.
- **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`): em **Frameworks no relatório** (`wiz.fw_title`, id de ajuda `frameworks`), escolha NIST CSF 2.0, CIS Controls v8 ou NZISM para mapear os achados de resposta a incidentes, e gere o **Pacote de evidências para auditor** (`wiz.pack_title`, id de ajuda `auditorpack`) com as evidências do plano e dos exercícios. Apenas mapeamento, nunca um parecer de conformidade.

Ainda não há um cartão dedicado à resposta a incidentes; use a CLI abaixo para o resto.

**CLI.** Execute a partir da pasta `tools` (a pasta do trabalho fica ao lado dela):

| Tarefa | Comando |
|---|---|
| Pacote de preparação forense e checklist de retenção de logs | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Quais runbooks de contenção existem (o plano os cobre?) | `python -m axoltek.response runbooks` |
| Prazos de notificação de violações para um exercício de mesa | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| Os alertas estão configurados com segurança? | `python -m axoltek.alerting status --engagement ../engagement` |
| A trilha de auditoria dos alertas está íntegra? | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json` contém apenas as datas que você fornece, por exemplo `{"aware_at": "2026-01-10T09:00:00Z"}`. A saída dos temporizadores é um auxílio ao planejamento identificado com "confirme com assessoria jurídica"; não é aconselhamento jurídico e não decide se uma violação deve ser notificada. Os modelos de cada regime estão em `docs/templates/`.

**Onde ficam os resultados.** `engagement/response/dfir-triage-pack.json` e `.md` (a lista de artefatos do Velociraptor e a ordem de coleta "voláteis primeiro"), `engagement/response/log-retention-assessment.json` (verificações de retenção a responder), os seus achados em `engagement/findings/` e o relatório em `engagement/report/`.

**Nível.** Revisar documentos e gerar o pacote DFIR, a lista de runbooks e os temporizadores é Nível 1: eles apenas gravam arquivos na pasta do trabalho e não tocam nenhum sistema. Executar uma caça ao vivo ou uma coleta do Velociraptor em produção é Nível 2, coordenado com a blue team. Qualquer ação de contenção é Nível 3, com dois aprovadores humanos identificados (consulte `containment-and-dfir`). Nunca peça ao usuário senhas de SOC, EDR ou SIEM no chat; a coleta com credenciais usa apenas o assistente da GUI (`credentialed-host-collection`).

**Como verificar.** Abra `dfir-triage-pack.md` e percorra o plano do cliente com base nele: conseguem realmente coletar cada artefato, e as respostas sobre retenção de logs atendem ao que uma investigação precisa? Uma verificação de retenção que você não conseguiu confirmar continua `candidate`, não confirmada. `alerting verify` deve informar `"ok": true`.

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
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
<!-- labels:end -->
