<!-- translation: lang=pt source=plugins/reporting-and-benchmark/skills/report-cli-and-variants/SKILL.md source-sha256=c7dc16b27bc8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# CLI de relatórios e versões por público

> Tradução para português de `SKILL.md` (skill `report-cli-and-variants`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Cada execução do Axoltek termina com um relatório, mas muitas vezes você precisa dele de novo: em outro idioma, para outro leitor, com outros frameworks ou depois que um analista alterou um achado. Gerar de novo é seguro e rápido, porque apenas lê a pasta do trabalho. Isso nunca contata um alvo; por isso, não exige nível nem nova permissão.

Use `posture-report-generator` para saber o que um bom relatório deve dizer. Use esta skill para saber **como produzir os arquivos**.

## O que você pode gerar

| Saída | Para que serve | Arquivo na pasta do trabalho |
|---|---|---|
| Relatório de postura | O entregável completo: resumo executivo, registro de riscos, caminhos de ataque, maturidade, roteiro, cobertura | `report/posture-report.html`, `report/posture-report.md` |
| Plano de remediação | Passos em linguagem simples por ordem de prioridade (Nível 1 guiado, Nível 2 assistido, revisar antes de executar) | `report/remediation-report.html` |
| Modelo de fatos | Cada número que o relatório mostra, em JSON; outras ferramentas o leem | `report/report-model.json` |
| Versão `board` | Uma página para a diretoria: as poucas coisas que importam | `report/variant-board.html` |
| Versão `regulator` | Para um regulador ou auditor; escolhe os frameworks a partir de `reporting.jurisdictions` e `reporting.sectors` em `scope.json` | `report/variant-regulator.html` |
| Versão `insurer` | Respostas às perguntas mais comuns de seguros cibernéticos | `report/variant-insurer.html` |
| Versão `itadmin` | Uma lista de tarefas para segunda-feira de manhã para o administrador de TI | `report/variant-itadmin.html`, `report/variant-itadmin.md` |
| Versão `auditor` | A página inicial HTML do pacote de evidências para o auditor | `report/variant-auditor.html` |

Todas as versões são geradas a partir do mesmo modelo de fatos; por isso, os seus números sempre coincidem com os do relatório principal. A GUI oferece diretoria, regulador/auditor, seguradora e administrador de TI; a página inicial `auditor` é gerada pela linha de comando.

## Idiomas

O texto do relatório pode ser produzido em `en`, `es`, `fr`, `de`, `it`, `pt`, `ja`, `ko`, `zh-Hans` e `zh-Hant`. Os títulos, os rótulos e as faixas vêm do catálogo de textos revisado. Os ids dos controles, as atribuições dos frameworks, os comandos e os nomes de arquivos permanecem em inglês. Por enquanto, os títulos dos controles dos frameworks são dados em inglês (estão previstos títulos por idioma nos arquivos de dados dos controles); assim, um relatório traduzido pode mostrar o título de um controle em inglês ao lado de títulos traduzidos. Diga ao leitor que isso é esperado.

## Mascaramento (quem pode ver os nomes)

A menos que `scope.json` defina `reporting.credentialDisclosure` como `full`, os nomes de contas, os nomes de redes Wi-Fi e os nomes de hosts encontrados durante o trabalho são substituídos por tokens estáveis, como `ACCT-01`, `SSID-01` e `HOST-01`, em todos os arquivos de relatório e em todas as versões. O mapa de tokens é gravado em `assets/report-mask-map.json`, fora de `report/`, para não ser compartilhado por engano. Mantenha-o com o avaliador. Não mude para `full` só para deixar um relatório "mais fácil de ler"; isso exige a aprovação descrita em `posture-report-generator`.

## Execute com o Axoltek

- **GUI:**
  - O relatório é gerado automaticamente no fim de uma execução (`gui.btn_run`, "Executar Avaliação de Segurança"; id de ajuda `run.controls`), no idioma escolhido no menu de idiomas da GUI.
  - Abra os arquivos no cartão `gui.card_deliverables` ("04 · Entregáveis & Central Executiva"; id de ajuda `deliverables`).
  - Gere as versões para outros leitores no cartão "Defesa contra Adversários com IA" (`aad.title`), seção `aad.var_title` "Versões do relatório por público" (id de ajuda `aad.variants`): marque `aad.var_board` (Diretoria), `aad.var_regulator` (Regulador / auditor), `aad.var_insurer` (Seguradora) ou `aad.var_itadmin` (Administrador de TI) e depois clique em `aad.var_build` (Gerar versões selecionadas). É preciso ter primeiro um relatório concluído.
  - Escolha as visões de lacunas por framework em `wiz.fw_title` "Frameworks in the report" (id de ajuda `frameworks`) e depois gere de novo.
- **CLI** (PowerShell, a partir da raiz do repositório, depois de `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Nova geração completa em espanhol, mais as versões para a diretoria e para o administrador de TI
  python -m axoltek.report.cli render ./engagement --lang es --variant board,itadmin
  # Todas as versões de uma vez
  python -m axoltek.report.cli render ./engagement --variant all
  # Visões de lacunas para os frameworks escolhidos (chaves exatas; uma chave desconhecida para com o código de saída 2)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
  # Gerar de novo sem atualizar o ciclo de vida dos achados (seguro para uma olhada rápida)
  python -m axoltek.report.cli render ./engagement --no-lifecycle-write
  # Apenas os fatos
  python -m axoltek.report.cli model ./engagement
  # O wrapper do PowerShell usado pelo runner (acrescenta os nomes de arquivo da simulação)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang fr -Variant board
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  ```

  `--demo-mode` (ou `-DemoMode`) serve apenas para os dados de exemplo incluídos; acrescenta a faixa DEMO DATA. Nunca o use em um trabalho real.
- **Onde ficam os resultados:** consulte a tabela acima. Uma simulação grava apenas `report/posture-report.dryrun.md` e `.dryrun.html` e nunca substitui o relatório real. Os detalhes dos achados (títulos, descrições, passos de correção) ficam em inglês em todos os idiomas, e cada relatório traduzido avisa isso logo no início; diga ao leitor que isso é esperado.
- **Nível:** nenhum necessário. Gerar de novo apenas lê a pasta do trabalho.
- **Verificar o resultado:**
  1. O comando mostra uma linha por arquivo gravado; abra cada um.
  2. A contagem de achados do resumo executivo é igual à do registro de riscos em `report/report-model.json`.
  3. Procure em uma cópia compartilhada um nome de host ou de conta real do trabalho; com o mascaramento ativado, você deve encontrar apenas tokens.
  4. Os domínios que a execução não testou dizem "Não avaliado"; as visões de lacunas dizem "Indicador de alinhamento, não certificação".

## Regras

- Gere de novo, não edite manualmente. Se um número estiver errado, corrija o arquivo do achado ou o estado do analista e depois gere de novo, para que o modelo de fatos e todas as versões continuem coerentes.
- Compartilhe a versão mais curta que responda à pergunta do leitor. A diretoria não precisa de nomes de hosts; o administrador de TI precisa.
- Todo relatório contém detalhes sensíveis sobre a rede. Nunca envie relatórios ao git e nunca cole o conteúdo de um relatório em um chat com um serviço de nuvem, a menos que o usuário tenha concordado.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `aad.title` | AI-Adversary Defence | Defesa contra Adversários com IA |
| `aad.var_title` | Audience versions of the report | Versões do relatório por público |
| `help.aad.variants.title` | Report versions for different readers | Versões do relatório para diferentes leitores |
| `aad.var_board` | Board | Diretoria |
| `aad.var_regulator` | Regulator / auditor | Regulador / auditor |
| `aad.var_insurer` | Insurer | Seguradora |
| `aad.var_itadmin` | IT admin | Administrador de TI |
| `aad.var_build` | Build selected versions | Gerar versões selecionadas |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
<!-- labels:end -->
