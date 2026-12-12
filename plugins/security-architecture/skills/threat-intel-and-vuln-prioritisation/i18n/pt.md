<!-- translation: lang=pt source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Inteligência de ameaças e priorização de vulnerabilidades

> Tradução para português de `SKILL.md` (skill `threat-intel-and-vuln-prioritisation`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Uma pontuação base do CVSS diz quão grave uma falha poderia ser em teoria; não diz nada sobre se alguém a está explorando. Esta skill enriquece os achados do ambiente com inteligência de ameaças (status de exploração conhecida e probabilidade de exploração), para que a organização corrija primeiro o que importa, em vez de perseguir números altos de CVSS que nenhum atacante usa.

**Pré-requisitos:** o escopo foi aprovado, e os achados de `vulnerability-scanning` e de `patch-and-eol-review` estão disponíveis em `engagement/findings/`. Trata-se de uma análise somente leitura de dados já coletados (Nível 1) sob `safety-ruleset`.

## Enriquecer os achados

1. **Primeiro o CISA KEV.** Tudo o que está no catálogo Known Exploited Vulnerabilities está sendo explorado na prática: trate como correção prioritária, seja qual for o CVSS.
2. **Acrescente o EPSS.** O Exploit Prediction Scoring System da FIRST dá a probabilidade de uma CVE ser explorada no curto prazo; use-o para ordenar a longa cauda que (ainda) não está no KEV.
3. **Dados de correção do fornecedor antes das suposições do NVD.** Quando os hosts foram lidos com credenciais, use os dados de correção do próprio fornecedor: Microsoft Security Response Center (MSRC) para o Windows, avisos de distribuição do OSV.dev para pacotes Linux (nunca o NVD para pacotes Linux: as distribuições aplicam correções retroativamente, e os intervalos de versão do NVD geram falsos positivos) e endoflife.date para produtos que já não recebem correções.
4. **Compartilhamento de inteligência opcional.** O MISP pode receber e correlacionar IOCs e inteligência da comunidade quando a organização participa de uma comunidade de compartilhamento. Aqui, as ferramentas são executadas pela equipe e ilustrativas.

## Ponderar o grau de certeza de cada achado

Priorize pela força da evidência e também pela exploração. O Axoltek identifica cada achado de CVE com o seu grau de confiança:

- **confirmed (credentialed)** (confirmado, com credenciais): a versão instalada foi lida no host e os dados do fornecedor dizem que ela é vulnerável. Aja primeiro sobre estes.
- **likely (credentialed version)** (provável, versão lida com credenciais): a versão foi lida no host, mas a correspondência é menos exata (por exemplo, uma instalação por usuário ou um mapeamento de produto aproximado).
- **potential (version-based)** (potencial, baseado na versão): deduzido apenas de um banner de rede. Nunca o chame de confirmado. Uma leitura posterior com credenciais o confirma (mesclado em um único achado), o descarta (listado no apêndice de descartados do relatório, não excluído) ou o deixa sem resolução.

Uma CVE listada no KEV que é apenas "potencial" continua sendo urgente de *verificar*, mas a ação é "confirmar no host", e não "este host está comprometido".

## Decidir com uma lógica no estilo SSVC

Combine três eixos em uma decisão, e não em um único número:

- **Exploração**: ativa (KEV) / EPSS alto / nenhuma observada.
- **Exposição**: exposto à internet, segmentado ou apenas interno.
- **Impacto no negócio**: criticidade do sistema e dos dados afetados.

Associe a combinação a **agir agora / agendar / adiar**. Uma falha explorada conhecida em um sistema crítico exposto é "agir agora", mesmo com CVSS moderado; um problema com CVSS alto em um host isolado, de pouco valor e com EPSS quase zero pode ser agendado ou adiado.

## Registrar os achados

Escreva o enriquecimento de volta em `engagement/findings/` no esquema de `risk-scoring`: acrescente a cada achado afetado o status no KEV, o percentil do EPSS, a decisão no estilo SSVC e a justificativa, ajustando a gravidade conforme necessário. Referências de frameworks: CISA KEV, FIRST EPSS, SSVC, NIST CSF Identify, CIS Control 7 "Continuous Vulnerability Management". Esta skill complementa e alimenta explicitamente `risk-scoring`: ela altera gravidades e a ordem de execução, não cria um conjunto separado de achados. Organize a sequência via `engagement-orchestrator`.

## Salvaguardas

- Trata-se apenas de análise de achados existentes (Nível 1); não varre, não sonda e não explora nada para confirmar a explorabilidade.
- A inteligência de ameaças envelhece rápido: registre a data do snapshot do KEV/EPSS para que um enriquecimento desatualizado nunca seja confundido com atual. Uma inteligência com mais de 7 dias não deve ser descrita como atual.
- A existência de uma prova de conceito pública nunca aumenta a prioridade nem encurta um prazo por si só; baseie a decisão no KEV, no EPSS, na exposição e no impacto.
- Trate como sensível a informação sobre quais sistemas específicos têm falhas exploradas; trate-a conforme `safety-ruleset` e registre a análise em `activity-log.md`.

## Execute com o Axoltek

A maior parte disso acontece automaticamente: cada geração do relatório enriquece cada achado de CVE com o status no CISA KEV, a pontuação EPSS e uma decisão no estilo SSVC a partir do cache de inteligência offline (`data/intel-cache/`). O seu trabalho é manter os dados atualizados e ler o resultado com honestidade.

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. Confira o indicador **INTEL** no cartão **Defesa contra Adversários com IA** (`aad.title`, id de ajuda `aad`). FRESH = menos de 24 horas, STALE = até 7 dias, NOT CURRENT = mais antigo. Quando não estiver FRESH, atualize antes de confiar na ordenação.
2. No assistente de verificações com credenciais, o passo 5 mostra **Dados de vulnerabilidade neste computador** (`wiz.cw_vuln_title`, id de ajuda `vulndata`). **Baixar os dados de vulnerabilidade mais recentes** (`wiz.cw_vuln_download`) baixa os dados públicos do MSRC, OSV e endoflife.date. Apenas dados públicos são baixados; nada sobre a rede é enviado.
3. Depois de um download, clique em **Verificar novamente com os dados de vulnerabilidade mais recentes** (`wiz.cw_rematch_btn`) em **Resultados com credenciais** (id de ajuda `cred.results`). Isso refaz a correspondência offline, sem novo login.
4. Abra o relatório em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`). Os achados mostram o KEV, o EPSS, a decisão SSVC e o selo de confiança.

Ainda não há botão na GUI para a via rápida KEV nem para os feeds de avisos governamentais; use a CLI abaixo.

**CLI.** Execute a partir da raiz do repositório. Antes dos comandos `python -m axoltek...`, defina `$env:PYTHONPATH='tools'` no PowerShell ou `PYTHONPATH=tools` no bash.

| Tarefa | Comando |
|---|---|
| Atualizar KEV, lista de saída do Tor e abuse.ch Feodo | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Atualizar o EPSS e o índice de produtos do NVD | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| Atualizar MSRC, OSV e endoflife.date | `./tools/Update-Utilities.ps1 -UpdateVulnContent` ou `python -m axoltek.intel.vuln_content_sync` |
| Mostrar a atualidade dos dados de vulnerabilidade (sem rede) | `python -m axoltek.intel.vuln_content_sync --status` |
| Refazer offline a correspondência de um trabalho | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Lista de emergência KEV com prazos (offline) | `python -m axoltek.intel.kev_fastlane <eng>`; acrescente `--delta-only` para as CVEs adicionadas desde o último snapshot do KEV |
| Baixar os avisos governamentais e depois compará-los com o inventário | `python -m axoltek.intel.advisories --update` e depois `python -m axoltek.intel.advisories --engagement <eng>` |
| Gerar o relatório de novo com o novo enriquecimento | `python -m axoltek.report.cli render <eng>` |

Os downloads são explícitos e exigem acesso à internet. As correspondências e a geração de relatórios são offline.

**Onde ficam os resultados.** Caches dos feeds: `data/intel-cache/` (apenas em tempo de execução, nunca distribuídos; atualidade em `data/intel-cache/manifest.json`). Por trabalho: `<eng>/assets/host-vuln-status.json` (status por host e por CVE), `<eng>/findings/f-vuln-cred-*.md` (com credenciais), `<eng>/findings/f-vuln-*.md` (potenciais, baseados em banners), `<eng>/findings/f-eol-*.md` (fim de vida), `<eng>/intel/kev-emergency.json` e `<eng>/intel/kev-version-checks.json` (via rápida), `<eng>/intel/advisory-matches.json` (avisos). A visão enriquecida está em `<eng>/report/`.

**Nível.** Nível 1. Baixar feeds públicos não toca nenhum alvo; toda a correspondência é local.

**Como verificar.** `vuln_content_sync --status` e o indicador INTEL dão a idade de cada feed. A via rápida mostra `KEV emergency items: N`; cada item tem um prazo em horas (por padrão, 24 h para KEV ligado a ransomware, 48 h para ativos expostos à internet, 7 dias para internos). No relatório, confira se os achados listados no KEV têm a marca KEV e se os achados "potenciais" não são descritos como confirmados. Se faltar um feed, diga que a verificação relacionada não foi avaliada.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Defesa contra Adversários com IA |
| `help.aad.title` | AI-Adversary Defence | Defesa contra Adversários com IA |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Dados de vulnerabilidade neste computador |
| `help.vulndata.title` | Vulnerability data | Dados de vulnerabilidade |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Baixar os dados de vulnerabilidade mais recentes |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Verificar novamente com os dados de vulnerabilidade mais recentes |
| `help.cred.results.title` | Credentialed results | Resultados com credenciais |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
<!-- labels:end -->
