<!-- translation: lang=pt source=plugins/reporting-and-benchmark/skills/remediation-plans-and-change-tickets/SKILL.md source-sha256=2c7affae17b9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Planos de remediação e tickets de mudança

> Tradução para português de `SKILL.md` (skill `remediation-plans-and-change-tickets`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Encontrar problemas é metade do trabalho. Esta skill cobre como o Axoltek transforma os achados em um plano e em solicitações de mudança que a sua equipe de TI pode aprovar. **O Axoltek nunca aplica uma correção por conta própria.** Tudo aqui é um conselho, um arquivo para uma pessoa revisar ou uma solicitação que aguarda a aprovação de uma pessoa identificada.

## Os três níveis

| Nível | O que o usuário recebe | Quem age |
|---|---|---|
| **Nível 1, guiado** | Passos em linguagem simples ("abra Configurações, ative ...") por ordem de prioridade | O usuário, manualmente |
| **Nível 2, assistido** | Um comando fixo do catálogo assinado, com uma pré-verificação, uma simulação, uma pós-verificação e uma reversão, mostrado para revisão | Uma pessoa aprova; depois, o caminho com intervenção humana o executa |
| **Nível 3** | O mesmo que o Nível 2, mais uma referência de ticket de mudança e a aprovação formal do CISO | Comitê de mudanças |

Regras que a ferramenta aplica:

- **Os comandos vêm apenas do catálogo** (`data/remediation-commands.json`), nunca de um modelo de IA. Um modelo local só pode reformular os passos do Nível 1, e apenas quando `AXOLTEK_REMEDIATION_LLM=1` está definido e um Ollama local está em execução.
- **O catálogo deve estar assinado.** Se não estiver assinado ou se a assinatura falhar, a execução de Nível 2 é recusada e apenas a orientação de Nível 1 é oferecida.
- **A aprovação fica vinculada ao comando exato.** Cada solicitação guarda o SHA-256 da lista exata de argumentos, da reversão e do catálogo. Se qualquer um deles mudar depois da aprovação, o comando não é executado.
- **Os ativos que nunca devem ser tocados automaticamente** (controladores de domínio, servidores de backup, hipervisores, OT) são sempre elevados ao Nível 3 e excluídos de qualquer automação.
- **Apenas pessoas identificadas.** As solicitações e as aprovações exigem um nome real; marcadores como "admin" são recusados. O aprovador deve confirmar que revisou o comando e a sua reversão.

## Tickets de mudança (apenas para revisão)

Para cada item de remediação, é montado um ticket com: resumo, gravidade, marcação KEV (KEV o transforma em uma mudança emergencial), CVE, ativo, data-limite a partir do SLA, a entrada do catálogo e o SHA-256 do seu argv, plano de implementação, plano de testes, plano de reversão e campos de aprovador em branco (solicitante, aprovador técnico, aprovador da mudança; mais o CISO e a referência do ticket de mudança para o Nível 3). Cada ticket traz a faixa **REVIEW-BEFORE-RUN**.

A saída é CSV (para importação em massa) e JSON para **Jira**, **ServiceNow** ou **TheHive**. O Axoltek nunca chama esses sistemas; o usuário importa o arquivo com as suas próprias ferramentas. As células são protegidas contra injeção de fórmulas em planilhas.

## Exportações de configuração (apenas para revisão)

A partir dos itens apoiados pelo catálogo, o Axoltek também pode gravar: um playbook do **Ansible** (que se recusa a executar até que `-e axoltek_review_ack=true` seja passado depois da revisão), uma linha de base de registro para **GPO / Intune** (texto `.reg` e JSON), definições do **Azure Policy** (primeiro auditoria, depois negação), uma **AWS SCP** e uma lista de aprovações do **WSUS**. Nada é enviado nem aplicado.

## Execute com o Axoltek

- **GUI:** depois de uma execução (`gui.btn_run`; id de ajuda `run.controls`), abra `gui.deliv_remediation` "Plano de Correção (Níveis 1 e 2)" no cartão `gui.card_deliverables` (id de ajuda `deliverables`). As exportações de tickets e de configuração e as solicitações de aprovação de Nível 2 ainda não têm botão na GUI (o servidor local da GUI tem os endpoints `/api/remediation/catalogue`, `/api/remediation/approval-request` e `/api/remediation/approve`, que outras ferramentas podem chamar).
- **CLI** (PowerShell, a partir da raiz do repositório, depois de `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Gerar de novo o plano de remediação junto com o relatório
  python -m axoltek.report.cli render ./engagement
  # Inspecionar o catálogo de comandos
  python -m axoltek.remediation list
  python -m axoltek.remediation validate
  # O Nível 2 é permitido? Mostra o status da assinatura; o código de saída 1 significa apenas Nível 1
  python -m axoltek.remediation verify --engagement ./engagement
  ```

  Para exportar tickets de mudança, escreva os itens que deseja como uma lista JSON (cada um com `id`, `title`, `asset`, `asset_os`, `entry_id`, `params`, `severity`, `kev`, `cve`, `finding_id`) e execute o comando `tickets`. Ele apenas escreve dois arquivos para revisão (`tickets-<system>.csv` e `tickets-<system>.json`) e nunca contacta o Jira, o ServiceNow ou o TheHive:

  ```powershell
  # Review-only change tickets: writes tickets-jira.csv and tickets-jira.json, sends nothing
  python -m axoltek.remediation tickets --items ./items.json --system jira --out-dir ./engagement/report
  ```

  Para preencher os campos de aprovadores, acrescente `--approvers ./approvers.json` (um objeto JSON com `requester`, `technical_approver`, `change_approver`, `ciso_approver` e `change_ticket_ref`). Sem essa opção, eles ficam em branco para as pessoas preencherem.

  Use `servicenow` ou `thehive` em vez de `jira` para os outros sistemas. As exportações de configuração ficam em `axoltek.remediation.exporters` (`export_ansible`, `export_gpo_baseline`, `export_azure_policy`, `export_aws_scp`, `export_wsus`).
- **Onde ficam os resultados:** `report/remediation-report.html` (o plano), scripts apenas para revisão por achado em `assets/remediation/`, solicitações e aprovações de Nível 2 em `approvals.json` e qualquer arquivo de ticket ou de exportação onde você o gravar (mantenha-o em `report/`).
- **Nível:** ler o plano e montar tickets não exige nenhum nível. Executar uma correção assistida é Nível 2 (Nível 3 para ativos que nunca devem ser tocados automaticamente) e exige sempre uma aprovação identificada dentro da janela autorizada.
- **Verificar o resultado:** cada linha de ticket começa com `REVIEW-BEFORE-RUN`; `python -m axoltek.remediation verify` diz se o Nível 2 é permitido; nenhuma solicitação em `approvals.json` está marcada como aprovada, a menos que uma pessoa identificada a tenha aprovado; depois de uma correção, execute de novo a avaliação e confirme que o achado passou para `retest_passed` (consulte `posture-drift-monitoring`).

## Regras

- Nunca cole um comando gerado em um terminal pelo usuário e nunca sugira contornar a faixa de revisão ou a confirmação do Ansible.
- Inclua sempre a reversão. Uma correção sem um caminho de volta testado não está pronta.
- Não prometa que uma correção fecha um achado até que um novo teste o mostre.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Plano de Correção (Níveis 1 e 2) |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
<!-- labels:end -->
