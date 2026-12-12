<!-- translation: lang=pt source=plugins/security-architecture/skills/zero-trust-architecture-review/SKILL.md source-sha256=60d6c23a98e3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão da arquitetura Zero Trust

> Tradução para português de `SKILL.md` (skill `zero-trust-architecture-review`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

O Zero Trust substitui a confiança implícita na rede por uma verificação contínua, a cada solicitação. Esta revisão compara a arquitetura real da organização com os pilares do Zero Trust, atribui a cada um um nível de maturidade e mostra onde uma confiança ampla ou implícita ainda permite que um atacante circule livremente depois de entrar. É uma avaliação de arquitetura, não um inventário de controles: o que importa é a cobertura.

**Pré-requisitos:** o escopo foi aprovado, a arquitetura e a documentação dentro do escopo estão em `engagement/scope.md`, e você trabalha sob `safety-ruleset` (a revisão do desenho e da configuração é Nível 1; qualquer teste ao vivo é feito sob a sua própria skill).

## Associar os controles aos pilares

Avalie cada pilar do CISA ZTMM v2 (Identidade, Dispositivos, Redes, Aplicações e cargas de trabalho, Dados) e também as capacidades transversais Visibilidade e análise, Automação e orquestração, e Governança. Obtenha as evidências de base de `active-directory-review`, `entra-m365-review`, `internal-network-pentest` e `cloud-posture-review`, em vez de deduzi-las de novo.

- **Reconheça com honestidade os controles compensatórios.** A organização já usa firewalls e um intermediário de acesso zero trust Zscaler. Dê crédito a eles quando realmente aplicam o acesso por solicitação, mas avalie a cobertura real (quais usuários, aplicações e locais estão atrás deles) em vez de supor que a ferramenta equivale a um Zero Trust completo.

## Encontrar as lacunas de confiança implícita

- Redes internas planas, em que alcançar um segmento implica confiar nele.
- Acesso amplo no estilo VPN, que dá a um dispositivo a rede inteira em vez de uma aplicação.
- Dispositivos não gerenciados ou sem atestação que alcançam recursos sensíveis.
- Aplicações e dados sem autorização própria depois que o perímetro é ultrapassado.

## Avaliar a maturidade de cada pilar

Atribua a cada pilar um nível na escala do ZTMM v2 (Traditional, Initial, Advanced, Optimal), com uma justificativa de uma linha e o próximo passo de maior impacto. Use o NIST SP 800-207 como referência para o modelo de estado-alvo.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (pilar e escopo afetado, mascarado), evidência (observação de configuração/desenho e a skill de origem), impacto no negócio, remediação (o controle específico do pilar a acrescentar ou reforçar) e referências de frameworks (corresponde ao NIST SP 800-207, ao CISA Zero Trust Maturity Model v2, ao NZISM e ao NIST CSF). Envie os níveis por pilar para `maturity-benchmark`; pontue via `risk-scoring`; organize a sequência via `engagement-orchestrator`.

## Salvaguardas

- Trata-se de uma revisão de desenho e de configuração (Nível 1); ela não exercita, não contorna nem testa a aplicação de nenhum controle. Quando a aplicação de um controle é afirmada mas não comprovada, registre-a como `candidate` (plausível), e não como confirmada.
- Não suponha que uma ferramenta implantada implica cobertura completa do pilar: avalie a diferença entre a capacidade licenciada e a aplicação real.
- Trate os detalhes de arquitetura que ajudariam um atacante conforme `safety-ruleset` e registre a revisão em `activity-log.md`.

## Execute com o Axoltek

O Axoltek não tem uma calculadora de maturidade Zero Trust: a avaliação por pilar é o seu julgamento, escrito manualmente. O Axoltek fornece evidências para vários pilares.

| Pilar | Evidências que o Axoltek pode produzir |
|---|---|
| Redes | Tarefa de Nível 2 `T2-VLAN-ISOLATION-01` (é possível alcançar SMB/RDP de um segmento para outro?) e `T2-EGRESS-POSTURE-01` (os servidores conseguem alcançar categorias de webhook, túnel, paste ou API de IA? Usa os próprios nomes canário da organização e apenas resolve DNS, a menos que o HTTPS seja ativado). |
| Dispositivos | Regras de reforço com credenciais (firewall, criptografia de disco, LAPS, assinatura SMB, configurações de SSH); consulte `host-hardening-benchmark`. |
| Identidade | Evidências de identidade de `active-directory-review` e `entra-m365-review`. |
| Visibilidade | Pré-requisitos de telemetria (política de auditoria, registro do PowerShell, Sysmon, tamanho dos logs, sincronização de horário) de uma execução normal. |

Os resultados de uma tarefa de alcance são honestos quanto aos limites: "INCONCLUSIVE" significa que o teste não conseguiu distinguir uma porta bloqueada de um host desligado. Não dê crédito à segmentação com base em um resultado inconclusivo.

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS). Em **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier`), escolha o Nível 2 e marque `T2-VLAN-ISOLATION-01` em **Tarefas de Nível 2 que você aprova** (`gui.legend_t2`, id de ajuda `tier.tasks`); depois clique em **Executar Avaliação de Segurança** (`gui.btn_run`, id de ajuda `run.controls`). Leia os resultados em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`).

**CLI.** Execute a partir da raiz do repositório. Antes dos comandos `python -m axoltek...`, defina `$env:PYTHONPATH='tools'` no PowerShell ou `PYTHONPATH=tools` no bash.

| Tarefa | Comando |
|---|---|
| Execução de Nível 2 com a tarefa de segmentação aprovada | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-VLAN-ISOLATION-01` |
| Tarefa de saída (egress) dentro de uma execução (apenas linha de comando; avise o SOC antes) | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -Execute -ApproveTask T2-EGRESS-POSTURE-01 -ApprovedBy "<approver name>" -SocDeconflictionTicket <ticket id>` |
| Teste de postura de saída isolado (exige `<eng>/egress/egress-config.json` com nomes canário da organização dentro do escopo) | `python -m axoltek.egress --engagement <eng>`; acrescente `--https` para também abrir uma conexão TCP com o canário HTTPS da própria organização (nenhum dado é enviado) |
| Gerar o relatório de novo | `python -m axoltek.report.cli render <eng> --frameworks NIST-CSF-2.0` |

A tarefa de saída ainda não é oferecida na GUI, porque exige um ticket de desconflito com o SOC que o painel não coleta. A execução a recusa sem esse ticket.

**Onde ficam os resultados.** Registros das tarefas de Nível 2: `<eng>/assets/tier23-validation-results.json`. Resultado de saída: `<eng>/findings/egress-posture.json`. Verificações de telemetria: `<eng>/findings/telemetry-prereqs.json`. Reforço: `<eng>/findings/f-harden-*.md`. As suas avaliações por pilar e os seus achados: `<eng>/findings/`. Relatório: `<eng>/report/`.

**Nível.** A própria revisão da arquitetura é Nível 1. As tarefas de alcance e de saída e a coleta com credenciais são Nível 2.

**Como verificar.** Cada registro de tarefa tem um `outcome`: `CONTROL_VERIFIED`, `GAP_CONFIRMED`, `INCONCLUSIVE` ou `NOT_EXECUTED`. Apenas `CONTROL_VERIFIED` permite dar crédito a um controle. Mantenha as avaliações por pilar coerentes com esses resultados.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprovação de tarefas de Nível 2 / Nível 3 |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
<!-- labels:end -->
