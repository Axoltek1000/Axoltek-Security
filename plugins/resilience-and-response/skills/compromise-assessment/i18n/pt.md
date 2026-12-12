<!-- translation: lang=pt source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Avaliação de comprometimento

> Tradução para português de `SKILL.md` (skill `compromise-assessment`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Uma varredura de vulnerabilidades limpa não prova que ninguém já está lá dentro. Esta skill procura o que um intruso deixa para trás: programas que "ligam para casa" em ritmo regular, novos serviços e tarefas agendadas, novos administradores, novas chaves SSH, web shells e contas de nuvem ou de IA gastando dinheiro que ninguém aprovou. O resultado é um conjunto de pistas com um grau de confiança honesto, e não um veredito de que um sistema está "limpo" ou "comprometido".

**Pré-requisitos:** o escopo foi aprovado, os hosts e as fontes de logs dentro do escopo estão indicados em `engagement/scope.md`, e você trabalha sob `safety-ruleset`. Coletar telemetria somente leitura no computador que executa o Axoltek e importar logs que um administrador exportou é Nível 1. Coletar de outros computadores é Nível 2 e só é feito pelo assistente de verificações com credenciais ou por um pacote de coletor fixo, fixado por hash. Remover malware, encerrar processos, bloquear tráfego ou desativar contas é contenção, não avaliação: passe para `containment-and-dfir` (Nível 3, dois aprovadores).

## Coletar telemetria

- **Este computador.** Sockets ativos e o processo por trás de cada um (caminho, SHA-256, assinatura), persistência (serviços, chaves Run, tarefas agendadas) e o cache de DNS.
- **Outros computadores.** Use `credentialed-host-collection` (Nível 2). O usuário digita os seus próprios dados de login no assistente da GUI; o Linux usa apenas chaves SSH, e o usuário aprova na GUI a impressão digital da chave de cada host antes da primeira conexão. Uma chave alterada bloqueia o host até que alguém verifique o motivo. Nunca peça uma senha no chat e nunca coloque uma senha em uma linha de comando.
- **Logs de rede e de identidade.** Importe exportações em vez de entrar nos sistemas: `conn.log` do Zeek, `eve.json` do Suricata, logs de DNS do Windows, EVTX do Windows salvos como XML ou JSON, exportações de logins do Entra, Unified Audit Log do Microsoft 365, logs do AWS CloudTrail e do Azure Activity. O conteúdo dos arquivos é tratado como dado não confiável; XML com declarações DOCTYPE/ENTITY é recusado. Os identificadores podem ser mascarados com tokens estáveis antes do armazenamento.

## Analisar

- **Classificação de fluxos.** Cada fluxo de saída é identificado como MALICIOUS, SUSPICIOUS, UNKNOWN ou LEGITIMATE. Uma correspondência com a inteligência de ameaças (abuse.ch, lista de saída do Tor) define um piso MALICIOUS que nenhum outro sinal pode baixar. Binários sem assinatura em pastas temporárias e processos pais estranhos aumentam a suspeita.
- **Beaconing.** Conexões regulares com pouca variação (desvio-padrão dividido pelo intervalo médio abaixo de cerca de 0,15) parecem automatizadas. Muitos agentes de atualização também fazem beaconing; por isso, verifique o processo e o destino antes de chamá-lo de hostil.
- **Categorias de saída.** Os destinos são classificados em serviços de webhook, OAST, túnel e API de LLM, os canais que um intruso assistido por IA usa para exfiltrar dados ou receber ordens.
- **Caça pós-correção.** Depois que uma falha conhecida e explorada (KEV) é corrigida com atraso, procure, entre a data de divulgação e a correção, novos scripts na raiz web, novos administradores locais ou do AD, novas tarefas, serviços e `authorized_keys`, e saídas suspeitas. Cada verificação informa `pass`, `fail` ou `not_assessed`; assim, a falta de dados aparece como "Não avaliado", nunca como aprovado.
- **Gastos com LLM.** A partir das exportações de uso dos provedores (OpenAI, Anthropic, Azure OpenAI, Bedrock, LiteLLM): picos de gasto, novas chaves, novos modelos, novas regiões e rotatividade de chaves. As APIs de faturamento deliberadamente não são chamadas.

**Os feeds importam.** O classificador e as listas de saída usam o cache de inteligência local. Verifique primeiro a sua atualidade (`intel-feed-management`); feeds desatualizados significam menos correspondências, o que não é o mesmo que menos ameaças. Diga isso no relatório quando o cache for antigo.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (host e processo mascarados), evidência (registro do fluxo, hash, entrada de persistência, referência da linha do log), impacto no negócio, remediação e referências de frameworks (técnica do MITRE ATT&CK, NIST CSF 2.0 Detect DE.CM / DE.AE, CIS Control 13). O grau de confiança é explícito:

- **Confirmado** apenas quando uma pessoa verificou a evidência; por exemplo, o hash é de um malware conhecido, a entrada de persistência não tem um responsável no negócio ou o administrador nunca foi aprovado.
- **Potencial** (`candidate`) para todo o resto, incluindo um rótulo MALICIOUS do classificador que ninguém examinou ainda e beacons que podem ser atualizadores legítimos.

Se encontrar sinais de uma intrusão ativa, pare e diga isso claramente ao usuário. Passe para o plano de resposta a incidentes (`incident-response-readiness`) e para `containment-and-dfir`; inicie ali a contagem dos prazos de notificação de violações.

## Salvaguardas

- Somente leitura. Nunca apague arquivos, encerre processos, bloqueie endereços nem desative contas a partir desta skill. A contenção é Nível 3, com dois aprovadores humanos identificados.
- Nunca execute o coletor em modo de demonstração em um trabalho real e nunca apresente os fluxos de exemplo integrados como resultados.
- Nunca cole no chat logs brutos, tokens, chaves de API ou dados pessoais; mascare conforme `safety-ruleset`. Registre cada passo em `activity-log.md`.
- Combine com `detection-and-logging-coverage` (teriam conseguido ver?), `threat-intel-and-vuln-prioritisation` (KEV) e `attack-graph-and-tempo` (com que rapidez se moveu), e informe `engagement-orchestrator`.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS). Uma execução normal com **Executar Avaliação de Segurança** (`gui.btn_run`), acompanhada no cartão **Etapas de Execução & Status ao Vivo** (`gui.card_stepper`, id de ajuda `stepper`), coleta a telemetria de "ligações para casa" do computador Windows que executa o Axoltek durante a fase de auditoria do host. O relatório mostra então a seção de fluxos de saída e os fluxos no grafo de ataque. Para outros computadores, use **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`, Nível 2).

Ainda não há um cartão dedicado ao comprometimento. A GUI tem um endpoint de dados somente leitura para os fluxos, mas, quando não existe arquivo de telemetria, ele retorna fluxos de exemplo integrados: nunca os cite como achados. Use o relatório ou os arquivos abaixo.

**CLI.**

| Tarefa | Comando |
|---|---|
| Coletar a telemetria deste computador (Windows, PowerShell 7) | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement` (nunca acrescente `-DemoMode` em um trabalho real) |
| Gerar o relatório de novo com os fluxos | `python -m axoltek.report.cli render ../engagement` (a partir da pasta `tools`) |

A caça pós-correção e a análise de gastos com LLM ainda não têm comando próprio; chame as funções Python a partir da pasta `tools`:

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` contém os dados que você coletou de cada computador: um objeto por host (um único objeto ou uma lista) ou `{"hosts": [...]}`. Cada objeto de host tem `hostname`, `collected_at`, `web_root_files`, `local_admins` e/ou `ad_admins`, `scheduled_tasks` e `services` (ou um snapshot `persistence`), `authorized_keys`, `connections` e `dns_cache`. Qualquer campo que você omitir deixa a verificação correspondente como `not_assessed`. Substitua `2026-01-15` pela data em que a vulnerabilidade foi divulgada e `CVE-YYYY-NNNNN` pelo seu número de CVE.

`hunt_for_kev_items` executa a caça para cada item KEV de `engagement/intel/kev-emergency.json` marcado como corrigido, e apenas propõe atualizações de estado.

**Onde ficam os resultados.** `engagement/assets/call-home-telemetry.json` e `engagement/assets/persistence-inventory.json` (com `"synthetic": false` para dados reais), entradas encadeadas por hash em `engagement/evidence/evidence-manifest.jsonl`, `engagement/findings/post-patch-hunt.json`, `engagement/findings/llm-spend-anomalies.json` e o relatório em `engagement/report/`.

**Nível.** Nível 1 para este computador e para os logs importados. Nível 2 para a coleta em outros computadores (assistente com credenciais, aprovação da chave do host, nenhuma senha no chat). A contenção não faz parte desta skill.

**Como verificar.** Confira `"synthetic": false` no arquivo de telemetria. No relatório, as contagens de fluxos de saída devem corresponder ao arquivo. Cada verificação da caça deve ser `pass`, `fail` ou `not_assessed`; informe cada `not_assessed` com honestidade como uma lacuna no que foi examinado. Não apresente `summary.verdict: clean` como "tudo limpo" quando `summary.not_assessed` for maior que 0: diga quantas verificações não puderam ser avaliadas e por quê (normalmente, os dados não foram coletados).

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `gui.card_stepper` | Execution Stepper & Live Status | Etapas de Execução & Status ao Vivo |
| `help.stepper.title` | Live status | Status ao vivo |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `help.cred.wizard.title` | Look inside your computers | Olhar dentro dos seus computadores |
<!-- labels:end -->
