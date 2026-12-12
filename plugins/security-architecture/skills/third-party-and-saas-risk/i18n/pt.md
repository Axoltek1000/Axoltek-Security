<!-- translation: lang=pt source=plugins/security-architecture/skills/third-party-and-saas-risk/SKILL.md source-sha256=7fdc068f3ef4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Risco de terceiros e de SaaS

> Tradução para português de `SKILL.md` (skill `third-party-and-saas-risk`). A versão em inglês é a de referência. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês.

A segurança de uma organização é tão forte quanto o fornecedor mais fraco que guarda os seus dados ou está conectado ao seu tenant. É uma área cada vez mais auditada no governo, e o elo fraco costuma ser um pequeno aplicativo SaaS conectado ou uma integração com permissões excessivas que ninguém administra. Esta skill monta o retrato dessa superfície de ataque externa e avalia o quão bem cada dependência é governada.

**Pré-requisitos:** o escopo foi aprovado, os fornecedores/SaaS/integrações dentro do escopo estão anotados em `engagement/scope.md`, e os contratos, as declarações de conformidade (attestations) e as exportações do tenant estão disponíveis. Trata-se de uma revisão de governança e de documentos (Nível 1) sob `safety-ruleset`: não toca em nenhum sistema de terceiros.

## Inventariar fornecedores, SaaS e integrações

- Liste os fornecedores, os produtos SaaS e as integrações, e os dados que cada um guarda ou acessa (classificação, dados pessoais, se é crítico para a organização).
- Enumere as concessões a aplicativos OAuth e as conexões de entidades de serviço (service principals) no tenant, obtidas de `entra-m365-review`, sinalizando consentimentos com permissões excessivas, não usados ou sem responsável identificado.

## Avaliar a postura de segurança dos fornecedores

- **Declarações em vez de questionários.** Prefira um relatório SOC 2 Type II ou um certificado ISO 27001 em vigor; use questionários estruturados (por exemplo, SIG) quando não houver nenhum. Anote o escopo e a data: uma declaração vencida ou de escopo restrito é uma lacuna.
- **Contrato e obrigações.** Verifique as cláusulas de segurança, os prazos de notificação de violações, o direito de auditoria e a divulgação de subprocessadores.
- **Residência e soberania dos dados.** Confirme onde os dados do governo da Nova Zelândia são armazenados e processados, em relação às expectativas de soberania e do NZ PSR.

## Avaliar o risco de concentração e de dependência

Identifique pontos únicos de falha críticos: um fornecedor que sustenta muitos serviços, ou um provedor comum do qual vários fornecedores dependem. A concentração é um achado por si só, separado da postura de qualquer fornecedor individual.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema de `risk-scoring`: o quê, onde (fornecedor/integração e dados salvos), evidência (referência da declaração, registro do consentimento, cláusula contratual), impacto no negócio, remediação (revogar ou ajustar um consentimento, obter uma declaração, acrescentar uma cláusula contratual, reduzir uma dependência) e referências de frameworks (corresponde ao NIST CSF Govern, gestão de riscos da cadeia de suprimentos cibernética; NIST SP 800-161; requisitos para fornecedores do NZISM e do NZ PSR; CIS Control 15 "Service Provider Management"). Pontue via `risk-scoring`; organize a sequência via `engagement-orchestrator`.

## Salvaguardas

- Nunca teste, varra ou sonde ativamente os sistemas de um terceiro sem a autorização desse próprio terceiro: isso está fora do escopo aqui e pertence a um trabalho separado e autorizado. Esta skill revisa documentos, contratos e o tenant da própria organização.
- Baseie as conclusões sobre a postura em evidências (declarações, contratos), não no marketing do fornecedor.
- Trate as listas de fornecedores e os detalhes sobre os dados salvos conforme `safety-ruleset`; registre a revisão em `activity-log.md`.

## Execute com o Axoltek

**Somente metodologia, sem automação integrada.** O Axoltek não coleta declarações de fornecedores, não revisa contratos nem inventaria SaaS conectados. Faça esta revisão manualmente e escreva você mesmo os resultados como achados. Duas partes da plataforma ajudam:

- **As evidências de OAuth e de entidades de serviço do lado do tenant** vêm de `entra-m365-review` e de `non-human-identity-and-oauth-review`. Observe o limite: a tarefa de Nível 2 `T2-NHI-OAUTH-01` apenas conta as contas de serviço legadas do Active Directory. Ela registra que as entidades de serviço e as concessões de consentimento OAuth **não** foram avaliadas; por isso, nunca a apresente como uma revisão de consentimentos.
- **Mapeamento de frameworks no relatório.** Os achados que você escrever são mapeados para controles pela escolha de frameworks do relatório. Frameworks úteis aqui são `ISO-27001-2022` (relações com fornecedores), `SOC2-TSC` e `NIST-CSF-2.0` (Govern, risco da cadeia de suprimentos).

**Caminho na GUI.** Em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`), abra **Frameworks no relatório** (`wiz.fw_title`, id de ajuda `frameworks`), marque os frameworks e clique em **Salvar a escolha de frameworks** (`wiz.fw_save`). O mapeamento mostra como os achados se relacionam com os controles. Não é uma certificação nem um parecer de auditoria.

**CLI.** Execute a partir da raiz do repositório. Antes dos comandos `python -m axoltek...`, defina `$env:PYTHONPATH='tools'` no PowerShell ou `PYTHONPATH=tools` no bash.

| Tarefa | Comando |
|---|---|
| Gerar o relatório com os frameworks escolhidos | `python -m axoltek.report.cli render <eng> --frameworks ISO-27001-2022,SOC2-TSC` |

**Onde ficam os resultados.** Escreva cada achado de fornecedor como um arquivo Markdown em `<eng>/findings/` usando o esquema de `risk-scoring`; mantenha os contratos e as declarações fora da pasta do trabalho, a menos que o cliente permita, e faça referência a eles por nome e data. O relatório é gerado em `<eng>/report/`.

**Nível.** Nível 1: revisão de documentos e contratos mais os dados do tenant da própria organização. Nenhum sistema de terceiros é contatado, nunca.

**Como verificar.** Gere o relatório de novo e confira se cada achado de fornecedor aparece com a referência da evidência e a data da declaração em que se baseia. Qualquer fornecedor sem evidência atual deve aparecer como uma lacuna, e não como "em conformidade".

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
