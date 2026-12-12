<!-- translation: lang=pt source=plugins/ai-adversary-defense/skills/ai-governance-admin-pack/SKILL.md source-sha256=d53018a57df9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Pacote administrativo de governança de IA

> Tradução para português de `SKILL.md` (skill `ai-governance-admin-pack`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Os modelos para preencher ficam em `docs/templates/` (índice: `docs/templates/ADMIN-PACK.md`). Esta skill ajuda o usuário a escolhê-los, adaptá-los e acompanhá-los. Ela apenas escreve documentos; nunca altera sistemas.

## Regras

- **Alinhamento, não certificação.** Cada documento e cada tabela de correspondência que você produzir deve dizer isso. Nunca diga ao usuário que ele está "em conformidade" ou "certificado".
- Os modelos são pontos de partida em linguagem simples. Recomende uma revisão jurídica / de privacidade / de RH antes da adoção, e diga isso para as notificações a reguladores e clientes.
- Preencha os marcadores (`[[...]]`) apenas com fatos que o usuário lhe der. Deixe o que for desconhecido como marcador e liste-os no fim; nunca invente nomes, números ou prazos.
- Os prazos de notificação são obrigações legais: indique os modelos de prazos de notificação de violações e diga ao usuário que confirme com a assessoria jurídica.

## Escolher os modelos pelo perfil da organização

Use `tools/axoltek/profiles.py` (`get_profile(id)["adminPack"]`):

| Perfil | Comece por |
|---|---|
| home | Uso aceitável de IA, segredos, retorno de chamada contra deepfakes |
| small-office | + acesso de MSP/RMM, checklist contra ClickFix |
| smb, msp, enterprise, regulated | O pacote completo: `policies/`, `tabletops/`, `comms/` |

## Associar as lacunas aos documentos

| Achado / lacuna | Modelo |
|---|---|
| Ferramentas MCP curinga, servidores MCP sem versão fixada, hooks de agentes em repositórios (C14) | `policies/ai-agent-mcp-governance.md`, exercício de mesa 3 |
| Chaves de IA ou de nuvem vazadas, sem limites de gasto (C13) | `policies/secrets-and-api-key-management.md`, exercício de mesa 2 |
| Correção lenta de KEV / equipamentos de borda (C02, C03) | `policies/vulnerability-sla-policy.md`, `policies/poc-handling-policy.md`, exercício de mesa 4 |
| Administradores sem MFA resistente a phishing (C06, C08) | `policies/privileged-access.md`, exercício de mesa 1 |
| Redefinições no help desk só pela palavra de quem liga, risco de deepfake (C15) | `comms/helpdesk-identity-verification.md`, `comms/deepfake-callback-protocol.md`, exercício de mesa 5 |
| Iscas ClickFix / "cole este comando" (C15) | `comms/clickfix-endpoint-controls-checklist.md` |
| Saída irrestrita dos servidores, uso de APIs de IA por processos desconhecidos (C10, C12) | `policies/egress-policy.md` |
| Acesso de terceiros / RMM (C06) | `policies/msp-rmm-third-party-access.md` |
| Backups acessíveis e não testados (C19) | exercício de mesa 6 |
| Nenhum canal de divulgação de vulnerabilidades | `policies/vulnerability-disclosure-policy.md`, `policies/security.txt.sample` |
| Tempo de contenção lento (C16) | exercício de mesa 1 e a pontuação de `tabletops/README.md` |

## Tabela de correspondência de controles

Use `tools/axoltek/governance/crosswalk.py`: `controls_for_counter("C14")`, `controls_for_check("F-INJECTION-PROBE")`, `build_ai_compliance_rows(report_model)`. Os catálogos estão em `data/controls/`; cada controle tem um `confidence` (`high`, `medium`, `unverified`). Mostre as associações `medium` e `unverified` com esse rótulo.

## Conduzir exercícios de mesa

Siga `docs/templates/tabletops/README.md`: RACI, cronograma das injeções, pontuação de 0 a 2, tempo para detectar / decidir / conter. Os exercícios de mesa são apenas discussão; nunca tocam em sistemas reais.

## Frameworks e o pacote de evidências para o auditor

Os catálogos de governança de IA (NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, OWASP Agentic Threats, MITRE ATLAS, Google SAIF, NZ PSR) alimentam as linhas de conformidade de IA do relatório por meio de `build_ai_compliance_rows`. Com exceção do NZ PSR, eles **não** são chaves para as visões de lacunas por framework do relatório. Ali só podem ser escolhidos os frameworks gerais (por exemplo ISO-27001-2022, SOC2-TSC, PCI-DSS-4.0.1, NIST-CSF-2.0, NZ-PSR, GDPR). Se o usuário pedir uma "visão de lacunas da ISO 42001", explique isso e ofereça, em vez disso, as linhas de conformidade de IA mais os modelos de política correspondentes.

Quando um auditor pedir provas, indique ao usuário o pacote de evidências para o auditor. Ele contém o escopo e o registro de permissão, como as verificações foram feitas, os achados associados aos frameworks escolhidos e as impressões digitais dos arquivos de evidência, para que alterações posteriores possam ser detectadas. É uma entrega que revela adulterações, **não um parecer de auditoria nem uma certificação**. Os arquivos de evidência (que podem conter dados pessoais) ficam de fora por padrão; acrescente-os com `--include-evidence` (e o documento de permissão com `--include-authorization-doc`) apenas quando o auditor precisar deles e o usuário tiver permissão para compartilhá-los.

## Execute com o Axoltek

**Nível:** Nível 1. Escolher e preencher modelos e conduzir exercícios de mesa nunca tocam em sistemas reais. Nenhum cartão da GUI preenche os modelos por você: essa parte é **somente metodologia, sem automação integrada** (os modelos estão em `docs/templates/`).

**Caminho na GUI** (inicie a GUI com `tools/easy-run.ps1`):

| O quê | Cartão > rótulo | Id de ajuda (`data-help`) |
|---|---|---|
| Perfil da organização (decide por quais modelos começar) | Defesa contra Adversários com IA > Perfil da organização | `aad.profile` |
| Para quais frameworks o relatório associa os achados | 04 · Entregáveis & Central Executiva > Frameworks in the report | `frameworks` |
| Gerar o pacote do auditor | 04 · Entregáveis & Central Executiva > Frameworks in the report > Auditor evidence pack | `auditorpack` |
| Versões do relatório para a diretoria e para o regulador | Defesa contra Adversários com IA > Versões do relatório por público | `aad.variants` |

**CLI** (a partir da raiz do repositório, depois de `$env:PYTHONPATH='tools'` no PowerShell ou `PYTHONPATH=tools` no bash):

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings` apenas propõe associações candidatas para uma pessoa revisar; nunca altera o mapa de verificações por conta própria.

**Onde ficam os resultados:** os documentos preenchidos vão para onde o usuário guarda as políticas (sugira uma pasta fora do trabalho, porque as políticas duram mais do que ele). As linhas de conformidade de IA estão em `report/posture-report.html`; o pacote é `report/auditor-evidence-pack.zip`; a escolha do perfil é `org-profile.json` na pasta do trabalho (nunca em `scope.json`).

**Como verificar:** procure em cada documento preenchido os marcadores `[[...]]` que sobraram e liste-os para o usuário. No relatório, confira se cada associação `medium` ou `unverified` traz esse rótulo. Os testes dos modelos e da tabela de correspondência são executados com `python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
<!-- labels:end -->
