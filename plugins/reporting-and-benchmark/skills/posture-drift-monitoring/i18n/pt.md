<!-- translation: lang=pt source=plugins/reporting-and-benchmark/skills/posture-drift-monitoring/SKILL.md source-sha256=970aca4fa0c6 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Monitoramento da evolução da postura

> Tradução para português de `SKILL.md` (skill `posture-drift-monitoring`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Uma avaliação é um retrato. A liderança quer uma tendência: estamos melhorando, as correções funcionaram, apareceu algo novo? Esta skill compara um trabalho de **linha de base** com um trabalho **atual** e descreve a diferença com honestidade.

## As regras de honestidade para "corrigido"

- Os achados são associados por `check_id` + `asset_key`, e não pelos títulos.
- **Corrigido e verificado** apenas quando a *mesma verificação* foi executada de novo no *mesmo ativo* na execução atual e foi aprovada. Um achado que simplesmente não apareceu de novo **não foi testado novamente**: a verificação pode não ter sido executada, o host pode estar desligado ou a verificação pode ter falhado. Nunca o informe como corrigido.
- As decisões do analista (`false_positive`, `risk_accepted`) são listadas à parte e nunca contam como abertas nem como corrigidas.
- Dados de demonstração nunca são comparados com dados reais.
- Um achado potencial descartado por uma verificação com credenciais é fechado pelo sistema como falso positivo (motivo `credentialed-check`). Se ele aparecer de novo depois, é reaberto automaticamente. A decisão do próprio analista sempre prevalece sobre a do sistema.

## O que a comparação mostra

- Estados dos achados: corrigido e verificado, não testado novamente, novo, persistente.
- Evolução da superfície: portas novas ou fechadas, novos endpoints externos, mudanças no grafo de ataque.
- Ciclo de vida dos achados (a menos que se use `-NoTriage`): estados, tempo médio de correção, cumprimento de SLA e itens em atraso, a partir de `lifecycle/triage.json` (SLAs padrão: Crítico 7 dias, Alto 30, Médio 90, Baixo 180; KEV 14).
- Tendência de maturidade: consulte o limite conhecido abaixo.

O mascaramento também se aplica aqui: a menos que `reporting.credentialDisclosure` seja `full`, os nomes de contas e de hosts são substituídos por tokens.

## Reavaliação agendada

O Axoltek pode **gerar** (nunca instalar) um agendamento que executa de novo a avaliação sem interface com `tools/easy-run.ps1 -NonInteractive -ScanProfile Standard`: um XML do Agendador de Tarefas do Windows, um timer e um serviço systemd do Linux, uma linha de crontab ou um plist launchd do macOS, com frequência `daily`, `weekly` ou `monthly`, atraso aleatório e um limite de tempo. A execução sem interface se recusa a iniciar enquanto a política de uso aceitável não tiver sido aceita uma vez, é executada no Nível 1 (o padrão de `easy-run.ps1`) e permanece dentro do escopo do trabalho: um agendamento nunca amplia a permissão. Um acionador pontual separado executa de novo apenas a descoberta de Nível 1 (perfil Quick, `-Delta`) para os ativos afetados por CVEs recém-adicionadas à lista CISA KEV; os ativos que nunca devem ser tocados automaticamente são listados para uma pessoa. O trabalho de Nível 2 e de Nível 3 continua exigindo uma aprovação identificada.

Antes de instalar um agendamento, confirme com o usuário que a autorização por escrito cobre testes repetidos nessas datas e horários.

## Execute com o Axoltek

- **GUI:** o cartão `gui.card_deliverables` ("04 · Entregáveis & Central Executiva"; id de ajuda `deliverables`) tem `gui.deliv_baseline` "Diferença de Linha de Base & Validação". Atualmente, ele mostra o comando a executar (abaixo); não executa a comparação por conta própria. A geração de agendamentos ainda não tem botão na GUI (o servidor local da GUI tem um endpoint `/api/schedule/generate`).
- **CLI** (PowerShell, a partir da raiz do repositório):

  ```powershell
  # Comparar duas pastas de trabalho (grava em report/ da pasta ATUAL)
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4
  # O mesmo, sem tocar em lifecycle/triage.json
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4 -NoTriage
  # Apenas o ciclo de vida (depois de $env:PYTHONPATH = 'tools')
  python -m axoltek.lifecycle.store update ./engagements/2026-Q4 --baseline ./engagements/2026-Q3
  python -m axoltek.lifecycle.store metrics ./engagements/2026-Q4
  ```

  Para gerar, para revisão, uma definição de agendamento semanal do Windows (nada é registrado):

  ```powershell
  python -c "from axoltek.drift.scheduler import generate_task_scheduler_xml; open('axoltek-reassess.xml', 'w', encoding='utf-16').write(generate_task_scheduler_xml(cadence='weekly', start_time='02:00:00'))"
  ```

  O arquivo é gravado em UTF-16 porque o XML declara essa codificação.

  Outros geradores em `axoltek.drift.scheduler`: `generate_systemd_timer`, `generate_crontab`, `generate_launchd_plist` e `generate_kev_delta_rescan_trigger` para a via rápida KEV.
- **Onde ficam os resultados:** `report/posture-delta.md`, `report/posture-delta.html` e `report/posture-delta.json` no trabalho atual, mais `lifecycle/triage.json`. Um arquivo de agendamento fica onde você o redirecionar; revise-o antes de registrá-lo com `schtasks`, `systemctl` ou `launchctl`.
- **Nível:** a própria comparação não precisa de nenhum (ela lê duas pastas). Uma nova execução agendada é uma avaliação de Nível 1. As novas verificações com credenciais são Nível 2 e são executadas por uma pessoa a partir da GUI, com chaves de host aprovadas e um login que o usuário digita ali, nunca no chat.
- **Verificar o resultado:** o console mostra um resumo de uma linha (`Fixed`, `NotRetested`, `New`, `Persistent`). Cada item "corrigido" tem um novo teste aprovado em `assets/correlation-coverage.json` da execução atual; a seção de notas lista qualquer entrada que não pôde ser lida.
- **Limite conhecido:** a tendência de maturidade lê `report/maturity.json`, que o gerador de relatórios atual não grava; por isso, o lado atual mostra "n/a" e o console diz "maturity not compared". Cite a maturidade a partir de `report/report-model.json` (`maturity_scorecard`) de cada trabalho e diga que a linha de tendência ainda não é automatizada.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `gui.deliv_baseline` | Baseline Diff & Validation | Diferença de Linha de Base & Validação |
<!-- labels:end -->
