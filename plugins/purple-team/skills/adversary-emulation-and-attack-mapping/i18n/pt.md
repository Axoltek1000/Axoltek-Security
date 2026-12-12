<!-- translation: lang=pt source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Emulação de adversários e mapeamento de ataques

> Tradução para português de `SKILL.md` (skill `adversary-emulation-and-attack-mapping`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Um controle só vale o que vale o seu comportamento diante de uma técnica real. Esta skill de purple team executa emulações combinadas e não destrutivas de comportamentos conhecidos de adversários, para que a blue team possa provar, técnica por técnica, que a telemetria é capturada e que as detecções disparam. Também dá a todo o trabalho uma linguagem comum, mapeando os achados para o MITRE ATT&CK.

**Pré-requisitos:** o escopo foi aprovado, e uma lista de técnicas combinada, os hosts/segmentos dentro do escopo e um ponto de contato da blue team estão registrados em `engagement/scope.md`; você trabalha sob `safety-ruleset`. Mapear achados para o ATT&CK a partir da mesa é Nível 1. **Toda execução de emulação é Nível 2**: aprovação humana explícita por execução, lista de técnicas combinada, blue team informada, execução em laboratório ou em alvo com escopo cuidadosamente definido, apenas atomics não destrutivos e limpeza depois. Ransomware, wipers, impacto real em dados, exfiltração de credenciais e persistência deixada no lugar são Proibidos em qualquer nível: trata-se de validar a detecção e a resposta, nunca de um ataque real.

## Planejar a emulação

- Selecione técnicas a partir de um perfil orientado por ameaças (o que realmente visa o governo da Nova Zelândia), não a matriz inteira. Combine primeiro, por escrito, cada técnica do ATT&CK.
- Confirme o raio de impacto: prefira um laboratório ou um alvo explicitamente no escopo e fora de produção; identifique a reversão e a limpeza de cada passo antes de executar qualquer coisa.
- Informe a blue team dentro do escopo combinado (ela deve saber que há um exercício autorizado em andamento, mesmo em um exercício de "testar a resposta" em que os alertas individuais não são anunciados).

## Executar emulações controladas e não destrutivas

- Ferramentas ilustrativas, executadas pela equipe: MITRE CALDERA (emulação orquestrada e registrada) e Atomic Red Team via Invoke-Atomic (atomics pequenos, revisáveis, por técnica). Registre a ferramenta + versão e os IDs exatos das técnicas executadas.
- Execute apenas atomics não destrutivos; leia cada um antes de executá-lo e pule qualquer um que danifique dados, degrade o serviço ou deixe persistência.
- Observação: kits ofensivos antigos, como o PowerSploit, estão arquivados e sem manutenção; prefira frameworks de emulação controlados e mantidos, com rotinas de limpeza.
- Limpe os artefatos após cada execução e confirme que o alvo voltou à linha de base.

## Validar a detecção e mapear os resultados

- Para cada técnica, trabalhe com `detection-and-logging-coverage` para confirmar que a fonte de logs a capturou e que a detecção disparou e foi triada: esse é o objetivo real.
- Mapeie os resultados da emulação e todos os outros achados do trabalho para táticas e técnicas do ATT&CK, para que as lacunas sejam expressas como um mapa de calor de cobertura, e não em texto corrido.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: qual técnica, onde (host/segmento mascarado, ID do ATT&CK), evidência (foi registrado em log? gerou alerta? tempo até a detecção), impacto no negócio, remediação (adicionar telemetria, ajustar a detecção, reforçar o controle) e referências de frameworks (MITRE ATT&CK, NIST CSF 2.0 Detect e Respond, metodologia PTES / OSSTMM). Trate qualquer segredo capturado conforme `safety-ruleset`.

## Execute com o Axoltek

O Axoltek não executa o CALDERA nem o Atomic Red Team por você. Ele oferece duas pequenas verificações de detecção de Nível 3 integradas, um plano de replay de ações inofensivas claramente identificadas e um grafo de ataque mapeado para o ATT&CK no relatório. O Axoltek trata essas verificações integradas como **Nível 3** (dois aprovadores diferentes, um ticket de mudança e um plano de reversão), o que é mais rigoroso do que o Nível 2 que esta skill exige para uma emulação executada pela equipe.

**Caminho na GUI (inicie o painel com `tools/easy-run.ps1 -Gui`):**

1. Cartão **"02 · Nível de Execução & Governança"** (rótulo `gui.card_tier`, ajuda `tier`): escolha o Nível 3.
2. **"Tarefas de Nível 3 que você aprova (nenhuma é aprovada por padrão)"** (rótulo `gui.legend_t3`; a ajuda das duas listas de tarefas é `tier.tasks`): marque apenas o que foi combinado:
   - `T3-PURPLE-TELEMETRY-01`: um comando de descoberta inofensivo (`whoami /groups`) no computador que executa o Axoltek, mais uma verificação de que o registro de logs local e o Defender/Sysmon estão em execução. Ele mostra um ID de correlação para o SOC.
   - `T3-TELEMETRY-REPLAY-01`: grava apenas um **plano** de replay. Nada é executado por você.
3. **"Governança com Aprovação Dupla de Nível 3 & Registro de Auditoria"** (rótulo `gui.tier3_heading`, ajuda `tier.tier3`): dois aprovadores diferentes, o ticket de mudança e o plano de reversão. Antes disso, `tier3Governance` em `scope.json` também precisa ser editado manualmente.
4. O cartão **"Ferramentas de Segurança"** (rótulo `gui.card_tools`, ajuda `tools`) pode instalar o MITRE CALDERA e o Atomic Red Team. Eles são oferecidos com um aviso de uso autorizado; executá-los continua sendo um passo da equipe, sob as regras de Nível 2 desta skill.
5. Cartão **"04 · Entregáveis & Central Executiva"** (rótulo `gui.card_deliverables`, ajuda `deliverables`): o painel HTML mostra o grafo de ataque e os IDs do ATT&CK em cada achado.

**CLI:**

```powershell
# Execução de Nível 3 das verificações integradas (todos os valores de aprovação explícitos; 'ALL' é recusado)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Auxiliar do plano de replay (lê <engagement>/replay/replay-config.json, se existir)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Registrar o que o SOC viu para um canário de Nível 3 (não executa nada de novo, não envia tráfego)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...ou -SiemNoAlert em vez de -SiemAlertId quando nada disparou (registra uma lacuna de detecção)

# Reconstruir o relatório, o grafo de ataque e o mapeamento ATT&CK
./tools/build-report.ps1 -EngagementDir ./engagement
```

As ações de replay são `test_account` (conta identificada com expiração rígida de no máximo 4 horas, nunca adicionada a um grupo), `dns_canary` e `owned_endpoint` (apenas nomes da organização em `scope.inScopeDomains`) e `caller_identity` (no máximo 20 chamadas, com pelo menos 3 segundos de intervalo). Em `verify-cleanup`, `--output` é o texto exato que a pós-verificação do plano mostrou; só é aceito quando esse texto é `NOT FOUND`.

**Onde ficam os resultados (pasta do trabalho):**

- `replay/replay-plan-<run>.md` e `.json`: o plano a executar manualmente na janela.
- `replay/replay-results.json`: IDs de alerta por ação e a verificação de limpeza.
- `assets/tier23-validation-results.json`: os registros das tarefas de Nível 3 e as declarações.
- `assets/attack-graph.json`: o grafo de ataque construído com o relatório.
- `report/`: os relatórios gerados.

**Como verificar o resultado (seja honesto sobre o que está provado):**

- Um registro de canário indica `CANARY_EXECUTED_AWAITING_CONFIRMATION` até que o resultado do SOC seja registrado. Só uma declaração o transforma em `TELEMETRY_VERIFIED` (o alerta disparou) ou `GAP_CONFIRMED` (`-SiemNoAlert`). Um sensor local em execução **não** prova que o SIEM gerou alerta.
- A tarefa de replay registra sempre `NOT_EXECUTED`, porque é o operador quem a executa.
- Execute `overdue` depois de cada replay. Qualquer execução listada ali tem uma conta de teste com a expiração vencida e sem exclusão verificada: faça a limpeza antes de fechar a janela.

## Salvaguardas

- Nenhuma emulação sem aprovação de Nível 2 por execução, uma lista de técnicas combinada e um plano de limpeza testado. Pare e confirme de novo se a execução se desviar da lista aprovada.
- Nunca execute técnicas destrutivas, ransomware/wipers reais, exfiltração de dados ou persistência que dure além do exercício: provar uma lacuna não exige causar impacto.
- Mantenha-se nos alvos dentro do escopo; não faça movimentos laterais para mostrar alcance. Registre cada execução em `activity-log.md`; escale os passos duvidosos via `engagement-orchestrator`.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | Tarefas de Nível 3 que você aprova (nenhuma é aprovada por padrão) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Governança com Aprovação Dupla de Nível 3 & Registro de Auditoria |
| `gui.card_tools` | Security Tools | Ferramentas de Segurança |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
<!-- labels:end -->
