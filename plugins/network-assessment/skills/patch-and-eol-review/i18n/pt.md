<!-- translation: lang=pt source=plugins/network-assessment/skills/patch-and-eol-review/SKILL.md source-sha256=ee3b94141c51 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão de atualizações e de fim de vida (EOL)

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Os sistemas sem atualizações e sem suporte são a fraqueza explorada com mais regularidade em qualquer ambiente — não por serem sutis, mas por estarem em todo lado e serem fáceis de encontrar. Esta skill transforma os dados brutos de versões em um quadro claro do que está atrasado, do que já não pode ser corrigido de todo e do que corrigir primeiro.

**Pré-requisitos:** escopo aprovado, alvos em `engagement/scope.md`, resultados de varreduras autenticadas e o inventário de `asset-discovery` disponíveis, e trabalho sob o `safety-ruleset` (esta revisão é Nível 1, uma análise somente leitura).

## Montar o quadro do estado das atualizações

1. **Comece pelos dados com credenciais.** As varreduras autenticadas de `vulnerability-scanning` e o inventário de `asset-discovery` dão as versões e os níveis de atualização realmente instalados — muito mais confiáveis do que suposições remotas.
2. **Estabeleça o atual vs o instalado.** Para cada sistema operacional e aplicação importante, compare a versão/nível de atualização instalado com a linha de base atual com suporte. Agrupe pela causa raiz: "falta a atualização cumulativa deste mês em 60 hosts" é um achado com uma contagem de afetados.

## Identificar o que está em fim de vida e sem suporte

- **Sistemas operacionais, software, firmware e equipamentos.** Sinalize tudo o que já passou do fim de vida ou do fim de suporte do fabricante — já não recebe atualizações de segurança, por isso nenhuma correção fechará as suas vulnerabilidades futuras. Inclua equipamentos de rede, hipervisores e equipamentos embarcados/OT, que são fáceis de esquecer.
- **Distinga o fim de vida do simples atraso.** Um sistema atrasado mas com suporte pode ser atualizado; um sistema em fim de vida precisa de substituição, isolamento ou de uma aceitação de risco documentada. A correção é diferente, por isso o achado precisa dizer qual é o caso.

## Medir o atraso e priorizar

- **Atraso de atualização vs SLA.** Meça o tempo até a atualização em relação ao SLA da organização e aos prazos do Essential Eight. Um atraso sistêmico é um achado de processo, distinto de qualquer atualização isolada faltante.
- **Priorize por exposição + KEV.** Classifique pela exposição real (exposto à internet vs segmentado) e por a atualização faltante corrigir ou não um CVE do CISA KEV / ativamente explorado — não apenas pelo CVSS. Uma falha explorada em um equipamento em fim de vida exposto fica no topo da lista.

## Confirmado vs potencial, e quão atuais são os dados

- **Diga quão seguro é cada resultado.** Uma versão lida em um banner de rede é `potential` (potencial): o serviço pode ter sido corrigido por um backport que o banner não mostra. Uma versão lida fazendo login no host é `likely (credentialed version)` ou `confirmed (credentialed)` (confirmado). Informe-as assim; nunca apresente uma correspondência potencial como uma atualização faltante confirmada.
- **Os resultados com credenciais substituem as suposições anteriores.** Quando uma verificação com credenciais encontra o mesmo CVE no mesmo host, o achado potencial é absorvido por ela. Quando os dados do fabricante mostram que a correção está instalada, o achado potencial é removido e listado em "Descartados pela verificação com credenciais". Os hosts em que não foi possível fazer login mantêm os seus achados potenciais, com uma nota que explica porquê.
- **O fim de vida precisa de versões obtidas com credenciais.** O Axoltek só cria achados de fim de vida para os hosts em que fez login (a partir dos dados do endoflife.date). Os hosts não autenticados nunca são marcados como em fim de vida.
- **Verifique primeiro a atualidade dos dados.** As conclusões sobre atualizações e fim de vida só são tão atuais quanto os dados de vulnerabilidade baixados (MSRC para Windows, OSV para distribuições Linux, endoflife.date). Se os dados faltarem ou forem antigos, diga isso no relatório em vez de afirmar que o ambiente está atualizado.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (contagens de afetados mascaradas), evidência (referência da varredura, versão, data de fim de vida), impacto no negócio, correção (atualização específica, caminho de upgrade, substituição ou isolamento) e referências de frameworks (corresponde à maturidade do Essential Eight "Patch Operating Systems" e "Patch Applications", ao CIS Control 7 "Continuous Vulnerability Management", às atualizações do NZISM e ao NIST CSF Identify e Protect). Obtenha os dados de entrada de `asset-discovery` e `vulnerability-scanning`; pontue com `risk-scoring`; ordene o trabalho através do `engagement-orchestrator`.

## Salvaguardas

- Esta revisão é uma análise somente leitura de dados já coletados (Nível 1); não atualiza, altera nem reinicia nada. A correção cabe ao processo de mudanças da organização.
- Não confie apenas em banners de versão remotos para conclusões de fim de vida quando existirem dados com credenciais — confirme antes de declarar um sistema sem suporte.
- Trate os detalhes de fim de vida e de atualizações faltantes (que nomeiam hosts fracos específicos) conforme o `safety-ruleset`; registre a execução da análise em `activity-log.md`.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. **Este computador.** Em **Status de Correções e Atualizações** (chave de rótulo `gui.patch_title`, id de ajuda `patch`), pressione **Verificar meu status de atualizações agora** (`gui.patch_check`). Lê o nível de atualização deste computador e as atualizações pendentes. É somente leitura; nada é instalado.
2. **Outros computadores (Nível 2).** Use **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`); consulte `credentialed-host-collection`. Os hosts Windows dão o seu build, a última atualização e as atualizações pendentes; os hosts Linux dão as versões dos pacotes.
3. **Dados de vulnerabilidade.** Na etapa 5 desse assistente, **Dados de vulnerabilidade neste computador** (`wiz.cw_vuln_title`, id de ajuda `vulndata`) mostra a idade dos dados do MSRC, OSV e endoflife.date. **Baixar os dados de vulnerabilidade mais recentes** (`wiz.cw_vuln_download`) atualiza-os; **Verificar de novo** (`wiz.cw_vuln_refresh`) lê novamente o estado. Consulte `vulnerability-content-and-correlation`.
4. **Verificar de novo sem contatar os hosts.** Em **Resultados com credenciais** (`wiz.cw_res_title`, id de ajuda `cred.results`), **Verificar novamente com os dados de vulnerabilidade mais recentes** (`wiz.cw_rematch_btn`) executa de novo a correspondência offline e o relatório.

**CLI.** Execute a partir da raiz do repositório; os módulos `python -m` são executados a partir da pasta `tools`.

| Tarefa | Comando |
|---|---|
| Postura de atualizações deste computador | `python -m axoltek.patch.os_patch --engagement ../engagement` (opcional `--now YYYY-MM-DD`) |
| Baixar dados de vulnerabilidade (rede, apenas feeds públicos) | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| Mostrar a atualidade dos dados (sem rede) | `python -m axoltek.intel.vuln_content_sync --status` |
| Verificação de fim de vida (offline) | `python -m axoltek.intel.eol ../engagement` (adicione `--sync` para baixar primeiro os dados do endoflife.date) |
| Executar de novo todas as correspondências offline e o relatório | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**Onde ficam os resultados (pasta do engajamento).**

- `assets/patch-posture.json` e `findings/F-PATCH-*.md`: este computador.
- `assets/remote-patch-results.json` e `findings/f-patch-remote-*.md`: hosts Windows acessados via WinRM (IDs de verificação `credentialed-os-patch-age`, `credentialed-pending-updates`).
- `findings/f-eol-*.md`: fim do suporte do fabricante (ID de verificação `credentialed-eol`).
- `assets/host-vuln-status.json` e `findings/f-vuln-cred-*.md`: correções faltantes por host.
- Os próprios dados baixados ficam em `data/intel-cache/` neste computador, fora do engajamento, e nunca são distribuídos.

**Nível.** Ler este computador e analisar os dados coletados é Nível 1. Fazer login noutros hosts é Nível 2, com um registro de autorização escrito. Nunca peça ao usuário para digitar uma senha ou uma chave no chat; a GUI recolhe os dados de login para uma única execução.

**Como verificar.** Cada achado tem uma linha `confidence`: verifique se os achados potenciais não são descritos como confirmados. Execute `python -m axoltek.intel.vuln_content_sync --status` e cite as datas `as_of` no relatório. A lista "Descartados pela verificação com credenciais" do relatório explica cada achado potencial que desapareceu.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Status de Correções e Atualizações |
| `help.patch.title` | Patch & Update Status | Status de Correções e Atualizações |
| `gui.patch_check` | Check my patch status now | Verificar meu status de atualizações agora |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `help.cred.wizard.title` | Look inside your computers | Olhar dentro dos seus computadores |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Dados de vulnerabilidade neste computador |
| `help.vulndata.title` | Vulnerability data | Dados de vulnerabilidade |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Baixar os dados de vulnerabilidade mais recentes |
| `wiz.cw_vuln_refresh` | Check again | Verificar de novo |
| `wiz.cw_res_title` | Credentialed results | Resultados com credenciais |
| `help.cred.results.title` | Credentialed results | Resultados com credenciais |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Verificar novamente com os dados de vulnerabilidade mais recentes |
<!-- labels:end -->
