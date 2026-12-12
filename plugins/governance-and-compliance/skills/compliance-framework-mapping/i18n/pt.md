<!-- translation: lang=pt source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Mapeamento de frameworks de conformidade

> Tradução para português de `SKILL.md` (skill `compliance-framework-mapping`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

Esta skill explica, em palavras simples, a quais controles de um framework um achado se relaciona e sobre quais controles uma varredura simplesmente não consegue dizer nada. Ela nunca dá um veredito de aprovado ou reprovado sobre um framework e nunca diz que um controle está atendido. Apenas um auditor credenciado (e, no caso do PCI DSS, um QSA ou um ASV) pode dar esse tipo de parecer.

Cada resultado traz o rótulo **"Indicador de alinhamento, não certificação"**. Mantenha essa redação ao resumir os resultados para o usuário.

## O que você pode dizer com honestidade

- "Estes achados se relacionam com estes controles" (um mapeamento).
- "Para este controle, a avaliação observou uma lacuna" ou "não observou lacunas no que testou".
- "Uma varredura não consegue testar este controle; a sua organização precisa apresentar evidências para ele."
- "Este controle não foi avaliado neste trabalho."

## O que você nunca deve dizer

- "Em conformidade", "aprovado", "atendido", "certificado", "atestado", "pronto para auditoria", "relatório SOC 2", "Declaração de Aplicabilidade", "varredura ASV" ou "avaliação de QSA".
- Uma porcentagem de conformidade. A visão de lacunas tem um valor de **cobertura técnica**: a parcela dos controles tecnicamente avaliáveis que foram realmente testados. Informe-o sempre com o seu rótulo e explique que não é uma nota.

## Os frameworks incluídos

Os catálogos ficam em `data/controls/` (esquema `axoltek.control-catalog/2`, ou `/1` para CIS v8, Essential Eight, NZ PSR e os catálogos de IA). Cada um contém os IDs dos controles mais **títulos curtos escritos pelo próprio Axoltek** (no máximo 90 caracteres). Nenhum texto da ISO, do AICPA, do PCI SSC ou do CIS é distribuído. Se o usuário precisar da redação oficial, deve ler a sua própria cópia licenciada do padrão.

| Chave do framework (use exatamente) | O que é | Observações |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022, os 93 controles do Anexo A mais as cláusulas 4-10 | As cláusulas são apenas referências (uma varredura não consegue testá-las) |
| `SOC2-TSC` | AICPA SOC 2 Trust Services Criteria (2017, pontos de foco revisados em 2022) | Evidências de preparação, nunca um relatório SOC 2 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | Muitos controles só se aplicam ao ambiente de dados do titular do cartão (veja abaixo). Alguns números de requisitos estão marcados como *(referência a ser verificada)* |
| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | O **eixo** para o qual todos os outros catálogos apontam |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020: IPP1-13, IPP3A e as obrigações sobre violações da Parte 6 | Os IDs das obrigações sobre violações trazem `ref_status: "verify"` até que os números das seções sejam confirmados |
| `GDPR` | Artigos do GDPR da UE sobre segurança, responsabilização, violações e transferências | O Art. 32(1)(d) é apenas `partial`: um trabalho é um teste, não um processo regular |
| `MX-LFPDPPP-2025` | LFPDPPP do México (DOF 2025-03-20), IDs baseados em princípios | Os números dos artigos ainda precisam ser verificados. Cite sempre a data do DOF, porque a lei de 2010 tem o mesmo nome |
| `NZISM-NZPA`, `NZ-PSR`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8` | Outros frameworks com visão de lacunas | As linhas do CIS trazem apenas números e nomes curtos próprios |

`ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`, `MITRE-ATLAS` e `Google-SAIF` são catálogos de governança de IA; para eles, use a skill `ai-governance-admin-pack`.

**Traduções.** Hoje, os títulos dos controles são dados em inglês. Está previsto, em uma versão futura, um mapa de títulos por idioma nos arquivos de catálogo. Até lá, traduza a explicação para o usuário, mas mantenha os IDs dos controles e as chaves dos frameworks em inglês.

## Como o mapeamento funciona

1. **Mapa de verificações para controles** (`data/check-control-map.json`, esquema `axoltek.check-control-map/2`). Cada ID de verificação (exato, ou um padrão como `vuln-osv-*`) lista os controles para os quais fornece evidência, por framework, como `direct` ou `supporting`. Cada entrada é associada ao NIST CSF 2.0 e à ISO, ao SOC 2 e ao PCI, ou dá um motivo `na` honesto.
2. **Apenas a evidência direta define uma situação.** As associações `supporting` e os controles apenas "Possivelmente relacionado (via o eixo do NIST CSF)" são mostrados como contexto e nunca alteram uma situação.
3. **Os achados não associados são listados como não associados.** A ferramenta nunca adivinha um controle.

### Situações da visão de lacunas (uma por controle, vale a primeira regra que se aplicar)

| Situação | Significado simples |
|---|---|
| `not_assessable` | Uma varredura não consegue testá-lo (políticas, pessoas, contratos). A organização deve apresentar evidências. |
| `out_of_cde_scope` | Apenas PCI: aplica-se ao ambiente de dados do titular do cartão, e nenhum host no escopo está marcado como parte dele. |
| `gap_observed` | Um achado (ainda aberto) ou uma verificação reprovada está associado diretamente a este controle. |
| `partial_evidence` | Uma verificação foi aprovada, mas uma varredura só consegue cobrir parte deste controle. |
| `no_gap_observed` | Todas as verificações diretamente associadas que foram executadas foram aprovadas. Isso **não** é "em conformidade": cobre apenas o que foi testado. |
| `coverage_unknown` | Há verificações associadas, mas nenhuma delas deixou um registro de resultado. |
| `not_assessed` | Nenhuma associação direta, ou as verificações associadas deram erro ou foram puladas. |

### PCI DSS: ambiente de dados do titular do cartão (CDE)

Os controles marcados como exclusivos do CDE mostram `out_of_cde_scope`, a menos que o arquivo de escopo marque hosts dentro do escopo como CDE. Pergunte ao usuário quais hosts armazenam, processam ou transmitem dados de cartões e peça que ele registre isso em `scope.json`, em `reporting.cde.hosts` (endereços IP) ou `reporting.cde.cidrs`. Um host do CDE só conta se também estiver no escopo. Nunca adivinhe quais hosts fazem parte do CDE.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS), escolha o trabalho e vá até o cartão **04 · Entregáveis & Central Executiva** (chave de rótulo `gui.card_deliverables`, id de ajuda `deliverables`). Em **Frameworks no relatório** (`wiz.fw_title`, id de ajuda `frameworks`):

1. Marque os frameworks que o usuário segue. A lista mostra a versão de cada catálogo e quantos controles uma varredura consegue testar.
2. Clique em **Salvar a escolha de frameworks** (`wiz.fw_save`). Isso apenas grava `reporting.frameworks` no `scope.json` do trabalho.
3. Gere o relatório normalmente. Agora ele tem uma seção de visão de lacunas para cada framework escolhido.

Se o usuário não salvar nada, o relatório usa o padrão do perfil da organização (`data/org-profiles.json`) ou não mostra seções de frameworks.

**CLI.** Execute a partir da pasta `tools/` (a raiz de importação do Python) ou defina `PYTHONPATH=tools` a partir da raiz do repositório.

| Tarefa | Comando |
|---|---|
| Relatório com visões de lacunas para os frameworks escolhidos | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| O mesmo, em outro idioma | acrescente `--lang de` (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant) |
| Também a visão para a diretoria ou para o regulador | acrescente `--variant board` ou `--variant regulator` |
| Mantenedor: sugerir novas associações para revisão | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

As chaves de `--frameworks` devem corresponder exatamente a um catálogo carregado (a tabela acima); qualquer outra coisa é recusada. `suggest_mappings` apenas grava um CSV de revisão com candidatos encontrados por meio do eixo do NIST CSF. Ele nunca edita `data/check-control-map.json`: uma pessoa revisa cada linha e edita o mapa manualmente.

**Onde ficam os resultados.** As visões de lacunas estão dentro de `<engagement>/report/posture-report.html` e `.md` (e em qualquer arquivo de versão). A escolha dos frameworks fica em `scope.json`.

**Nível.** Nível 1. Isto apenas lê arquivos locais (catálogos, o mapa, o modelo do relatório e os resultados das verificações). Nunca acessa a rede nem um alvo.

**Como verificar o resultado.** Abra a seção de frameworks do relatório e confirme: o rótulo "Indicador de alinhamento, não certificação" está presente; os controles que uma varredura não consegue testar mostram `not_assessable`; o valor de cobertura tem o seu rótulo; e aparece uma lista "Achados não associados a um controle de framework" se algum achado não tiver associação.

## Regras

- O mapeamento é uma orientação com as palavras do próprio Axoltek. Diga isso sempre que os resultados forem para um cliente, um auditor ou a diretoria.
- Nunca copie texto de um padrão para um achado, um mapeamento, um catálogo ou uma resposta no chat, mesmo de uma cópia licenciada que o usuário tenha. Cite o ID do controle.
- Trate *(referência a ser verificada)* com honestidade: diga ao usuário que o ID ainda pode mudar.
- Para um parecer formal, indique ao usuário um auditor credenciado (um organismo de certificação ISO 27001, uma firma de CPA para o SOC 2, um QSA ou ASV para o PCI DSS, ou um advogado especializado em privacidade para as leis de privacidade).
- Para entregar as evidências a um auditor, use a skill `auditor-evidence-pack`.
- Para solicitações de privacidade sobre os próprios dados do trabalho, use a skill `privacy-dsar-pii-retention`.

Mais detalhes: [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) e [docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md).

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela a seguir. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `wiz.fw_save` | Save framework choice | Salvar a escolha de frameworks |
<!-- labels:end -->
