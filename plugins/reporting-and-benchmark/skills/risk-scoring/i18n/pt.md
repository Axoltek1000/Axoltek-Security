<!-- translation: lang=pt source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Pontuação de risco

> Tradução para português de `SKILL.md` (skill `risk-scoring`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

A consistência é o ponto central: a mesma fraqueza deve receber a mesma classificação, seja qual for a frente de trabalho ou a sessão que a encontrou. Pontue todos os achados da mesma forma e registre-os no mesmo esquema, para que o relatório final ordene uma única lista comparável.

## Como classificar: gravidade técnica × contexto do negócio

**1. Gravidade técnica (comece pelo CVSS).** Pontue a vulnerabilidade com **uma única** versão do CVSS por trabalho e registre qual. Use o CVSS v3.1 por padrão (a maioria dos avisos de fornecedores e dos dados do NVD ainda o publica); use a v4.0 apenas se todo o trabalho usar a v4.0. Nunca misture versões em um mesmo registro, porque o mesmo vetor dá números diferentes. Regras:

- Registre a **string do vetor** e `cvss_version`; a pontuação é calculada a partir do vetor com a calculadora oficial da FIRST (ou com código que a reproduza), nunca digitada manualmente nem deduzida de uma palavra de gravidade.
- Quando existir um vetor do fornecedor ou do NVD para a CVE, use-o e cite a fonte. Caso contrário, escreva o seu próprio vetor e explique qualquer métrica sobre a qual tenha dúvidas.
- Se não for possível montar um vetor (por exemplo, uma lacuna de configuração ou de processo), escreva `cvss: n/a (not scored)` e `cvss_version: n/a`, e classifique o achado com as definições do passo 3. Não use 5.0 como padrão.

A pontuação base dá uma faixa inicial defensável:

| CVSS base | Faixa inicial |
|---|---|
| 9.0–10.0 | Crítico |
| 7.0–8.9 | Alto |
| 4.0–6.9 | Médio |
| 0.1–3.9 | Baixo |

**2. Ajuste pelo contexto do negócio** (suba ou desça uma faixa e justifique no achado):

- **Exposição**: exposto à internet ou acessível a qualquer funcionário → sobe; isolado em uma VLAN de gestão segmentada, acessível a poucos → desce.
- **Sensibilidade dos dados / da função**: envolve dados pessoais, sistemas financeiros, dados oficiais de terras/registros ou um sistema de importância nacional → sobe.
- **Explorabilidade imediata**: existe um exploit público, não exige autenticação, está no catálogo Known Exploited Vulnerabilities (KEV) da CISA ou tem probabilidade EPSS alta → sobe. Registre o status no KEV, a pontuação/percentil do EPSS e a data do snapshot (consulte `threat-intel-and-vuln-prioritisation`); a inteligência de ameaças fica desatualizada.
- **Controles compensatórios**: realmente mitigado por segmentação, MFA, WAF, intermediação zero trust do Zscaler, EDR ou monitoramento que o detectaria → desce (indique o controle e como você verificou que ele realmente se aplica).
- **Encadeamento de caminhos de ataque**: um achado Médio que é o pivô de um caminho de ataque Crítico é informado com a gravidade do caminho, com referência cruzada.

**3. Confira com as definições:**

- **Crítico**: trivialmente explorável, alto impacto, provavelmente leva ao comprometimento do domínio/tenant/dados; corrija agora (mudança emergencial).
- **Alto**: grave, explorável com esforço ou condições modestos; corrija em dias.
- **Médio**: fraqueza real, que exige uma cadeia ou condições; corrija em semanas.
- **Baixo**: menor / defesa em profundidade / reforço; corrija quando houver oportunidade.
- **Informativo**: sem risco direto; registrado para conhecimento.

**4. Decida a resposta com uma lógica no estilo SSVC** (para achados baseados em CVE): combine o status de exploração (ativa / PoC / nenhuma), a exposição e o impacto na missão em uma `ssvc_decision` de **Act**, **Attend**, **Track\*** ou **Track** (escreva `not assessed` quando não tiver tomado uma decisão). A decisão define o prazo de remediação; a faixa de gravidade define a ordenação. Os achados mais antigos que usam a chave `ssvc` continuam sendo lidos por `build-report.ps1` (alias legado); escreva `ssvc_decision` nos achados novos.

Qualquer gravidade final diferente da faixa inicial do CVSS exige uma justificativa por escrito que indique o fator do contexto do negócio que a alterou. Coloque-a em `severity_rationale` (uma linha), que o relatório mostra ao lado do contexto de risco.

## Esquema dos achados (um arquivo por achado em `engagement/findings/`)

É o mesmo contrato de `tools/templates/finding.template.md`, que `tools/ConvertTo-Findings.ps1` grava e `tools/build-report.ps1` mostra. Use exatamente estes nomes de chave; uma chave que o relatório não conhece não é mostrada. Cada valor fica em uma única linha. Os nomes das chaves e os valores permitidos permanecem em inglês:

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

### Confirmado ou potencial (verificações com credenciais)

O grau de certeza de que uma fraqueza existe é separado da sua gravidade. Mantenha os dois:

- **potential** (potencial): correspondência feita a partir de um banner de versão visto pela rede (`nvd-banner`). Correções retroativas e patches de fornecedores muitas vezes enganam os banners; por isso, trate-o como "possível".
- **likely (credentialed version)** (provável): a versão exata instalada foi lida com um login, mas os dados do aviso não permitiram ter certeza.
- **confirmed (credentialed)** (confirmado): uma fonte oficial (dados de atualização da Microsoft, os avisos de pacotes da distribuição via OSV, endoflife.date ou uma regra de reforço) e a versão instalada coincidem.

A coleta com credenciais (WinRM ou SSH com um login) é **Nível 2**. Ela exige a autorização assinada, uma chave de host SSH aprovada na GUI antes do primeiro contato e um login que o usuário digita apenas na GUI ou em variáveis de ambiente no seu próprio computador (o Linux usa chaves SSH, nunca senhas). Nunca peça ao usuário uma senha, chave ou token no chat.

Quando uma verificação com credenciais confirma um achado potencial, o relatório os mescla em um único achado. Quando dados oficiais mostram que a correção já está instalada, o achado potencial é descartado e listado à parte, com a sua fonte e a data dos dados. Não aumente a gravidade porque um achado passou a confirmado, nem a reduza porque é apenas potencial: o grau de confiança muda a redação e a urgência de testar de novo, não o vetor CVSS.

Uma correção de pacote ausente **sem correção do fornecedor ainda** continua sendo um achado (classifique-o pela sua pior CVE; a remediação é mitigação e monitoramento).

### Atualidade dos feeds

KEV, EPSS, os dados de atualização da Microsoft, os avisos do OSV e endoflife.date são snapshots. Escreva sempre a data do snapshot em `kev` e `epss` e diga quão antigos eram os dados quando o relatório foi gerado. Um status KEV obtido de dados com mais de alguns dias pode estar errado: atualize os dados antes de confiar em "no (not in KEV)".

## Regras

- Mantenha o status honesto. **candidate** = sinal bruto de ferramenta ou heurística aguardando validação do analista; **validated** = uma observação determinística somente leitura; **confirmed** = um analista o confirmou e descreveu o caminho de exploração/observação. A automação grava apenas `candidate` ou `validated`; só um analista grava `confirmed`. Nunca promova um achado para aumentar a sua gravidade. Os resultados automáticos de scanners, as heurísticas e tudo o que a evidência marca como "não confirmado" começam como `candidate`. Dados sintéticos / de demonstração (`synthetic: true`) nunca são um achado em um relatório real.
- Cada achado Crítico/Alto precisa de evidência e de uma remediação concreta, pronta para o responsável: um achado sobre o qual a equipe não consegue agir é só meio achado.
- Elimine duplicidades: a mesma causa raiz em 40 hosts é um único achado com a contagem de afetados, e não 40 achados. Mantenha cada ativo afetado listado (ou contado, com um ponteiro para a lista completa), para que a eliminação de duplicidades nunca esconda um host da remediação.

## Execute com o Axoltek

- **GUI:** a pontuação acontece automaticamente durante uma execução (`gui.btn_run`, "Executar Avaliação de Segurança"; id de ajuda `run.controls`). Mantenha os dados de vulnerabilidade atualizados na seção `wiz.cw_vuln_title` "Vulnerability data on this computer" (id de ajuda `vulndata`). Os resultados com credenciais aparecem em `wiz.cw_res_title` "Credentialed results" (id de ajuda `cred.results`). Leia a lista pontuada no cartão `gui.card_deliverables` (id de ajuda `deliverables`).
- **CLI** (PowerShell, a partir da raiz do repositório, depois de `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Reconstruir o modelo de fatos (acrescenta KEV, EPSS e SSVC a cada achado) sem gerar HTML
  python -m axoltek.report.cli model ./engagement
  # Calcular uma pontuação CVSS v3.1 a partir de um vetor, em vez de digitá-la
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Registrar uma decisão do analista (risco aceito ou falso positivo exige um nome)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  O auxiliar de CVSS mostra `(base score, severity, impact, exploitability)`, por exemplo `(9.8, 'Critical', 5.87, 3.89)`.
- **Onde ficam os resultados:** os arquivos de achados em `findings/` (um por achado), os fatos enriquecidos em `report/report-model.json` (`in_cisa_kev`, `epss_score`, `epss_percentile`, `confidence_badge`, `disproved_findings`) e os estados do analista, as datas-limite de SLA e o tempo de correção em `lifecycle/triage.json`.
- **Nível:** a própria pontuação não exige nenhum (apenas lê arquivos). A evidência com credenciais por trás de um achado *confirmado* foi coletada no Nível 2.
- **Verificar o resultado:** cada achado Crítico/Alto em `report/report-model.json` tem evidência e uma remediação; `kev` e `epss` trazem a data do snapshot; nenhum achado com `confidence: potential` é descrito como confirmado; `lifecycle.store metrics` mostra a contagem de itens em atraso que você espera.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Dados de vulnerabilidade neste computador |
| `help.vulndata.title` | Vulnerability data | Dados de vulnerabilidade |
| `wiz.cw_res_title` | Credentialed results | Resultados com credenciais |
| `help.cred.results.title` | Credentialed results | Resultados com credenciais |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
<!-- labels:end -->
