<!-- translation: lang=pt source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão da postura de identidades não humanas (NHI) e de consentimento OAuth

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Nas empresas modernas, grandes e médias, as identidades não humanas (contas de serviço, registros de aplicações no Entra, funções IAM da AWS, contas de serviço do Kubernetes, tokens de CI/CD e integrações OAuth) são 10 a 50 vezes mais numerosas do que os funcionários humanos. Como as NHIs não conseguem usar MFA interativo e raramente trocam as credenciais, são o principal vetor de persistência e de escalonamento de privilégios em violações na nuvem e em ambientes híbridos (como as campanhas Midnight Blizzard e Scattered Spider).

**Pré-requisitos:** `scope-and-authorization` aprovado e trabalho sob o `safety-ruleset`.

## Nível 1 — Inventário autônomo somente leitura de NHIs e OAuth
1. **Concessões de consentimento de aplicações OAuth no Entra ID / M365 e no Google Workspace:**
   - Enumere todas as Enterprise Applications (`ServicePrincipal`) e as `OAuth2PermissionGrants`.
   - Sinalize permissões delegadas ou de aplicação de alto risco concedidas a editores não verificados ou de terceiros: `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` e `AppRoleAssignment.ReadWrite.All`.
   - Confirme se o **consentimento dos usuários** está desativado ou restrito a editores verificados, com um fluxo de aprovação pelo administrador (`CIS M365 5.1.5`).
2. **Higiene de credenciais de service principals e registros de aplicações:**
   - Identifique registros de aplicações e service principals com credenciais de senha ativas (client secrets) ou certificados com validade superior a 365 dias, ou vários segredos sobrepostos que nunca são trocados.
   - Sinalize qualquer service principal com funções de diretório da camada 0 (`Global Administrator`, `Application Administrator`, `Cloud Application Administrator`, `Privileged Role Administrator`).
3. **Contas de serviço do AD local:**
   - Identifique contas de usuário interativas usadas como contas de serviço (`servicePrincipalName` preenchido + `DONT_EXPIRE_PASSWORD`). Recomende a migração para **Group Managed Service Accounts (gMSA)** ou **Delegated Managed Service Accounts (dMSA)**.
4. **Federação de identidades de cargas de trabalho na nuvem (AWS / Azure / GCP):**
   - Audite chaves de acesso estáticas de usuários IAM (`AKIA...`), chaves JSON de contas de serviço do GCP e chaves de contas de armazenamento do Azure. Recomende substituir os segredos estáticos pela **OIDC Workload Identity Federation**, de curta duração, para GitHub Actions, GitLab CI e pods AKS/EKS/GKE.

## Nível 2 — Validação de tokens e escopos aprovada pelo operador
Requer aprovação explícita do operador em `approvals.json`:
1. **Verificação de NHIs inativas e com privilégios excessivos:**
   - Correlacione os logs de login e de atividade (logins de service principals do Entra, AWS IAM Access Advisor, GCP Policy Analyzer) com as permissões concedidas, para identificar concessões de privilégio elevado não usadas e prontas para serem revogadas.

## Nível 3 — Verificação, muito restrita, da detecção de ameaças à identidade (ITDR)
Requer a dupla assinatura de Admin + CISO, aviso ao SOC e uma janela de mudanças:
1. **Verificação dos alertas de consentimento OAuth e de reutilização de tokens:**
   - Registre uma aplicação de teste inofensiva em um tenant de não produção/canário, ou simule uma solicitação anômala de token de service principal a partir de um ASN inesperado, para verificar se o Microsoft Defender for Cloud Apps / SIEM dispara imediatamente um alerta de alta gravidade (`MITRE T1528`, `T1098.001`).

## Referências de frameworks
- **MITRE ATT&CK:** `T1528` (Steal Application Access Token), `T1550.001` (Use Alternate Authentication Material: Application Access Token), `T1098.001` (Additional Cloud Credentials)
- **OWASP Non-Human Identities Top 10 (2025):** NHI1 (Improper Offboarding), NHI2 (Secret Leakage), NHI3 (Vulnerable Third-Party NHI), NHI5 (Overprivileged NHI)
- **CIS Controls v8 e CISA SCuBA:** Control 5.2, 5.3, 6.8; CISA MS.AAD.5.1v1

## Execute com o Axoltek

Seja honesto com o usuário sobre a cobertura. Hoje o Axoltek automatiza apenas a parte local (on-premises) desta revisão. **Service principals, registros de aplicações, client secrets, concessões de consentimento OAuth, Google Workspace, chaves de acesso de nuvem e federação de cargas de trabalho são apenas metodologia**: revise-os manualmente com ferramentas somente leitura e registre os seus próprios achados.

**O que é automatizado.**

- **Nível 1, somente leitura:** a fase 3b de cada execução completa (`tools/Invoke-ExpandedDiscovery.ps1`, módulo 2) conta as contas de usuário que têm SPNs (contas de serviço que deveriam passar a gMSA ou dMSA) e conta as gMSAs. Isso exige que o PC da avaliação esteja associado ao domínio e que o domínio esteja listado em `engagement/scope.json` em `identityScope.adDomains`. Consulte `active-directory-review`.
- **Nível 2, `T2-NHI-OAUTH-01`:** reutiliza essa evidência do diretório. Não envia nada de novo. `GAP_CONFIRMED` significa que existem contas de usuário com SPN; `CONTROL_VERIFIED` significa que não foi encontrada nenhuma **apenas para essa verificação**. O seu resumo diz que os service principals e as concessões de consentimento OAuth não foram avaliados; repita isso no relatório.
- **Nível 3, `T3-NHI-CANARY-01`:** apenas um plano, registrado como `NOT_EXECUTED`; nada é enviado. O operador faz o login canário da identidade de carga de trabalho em uma janela de mudanças aprovada e depois registra o que o SIEM fez (veja a CLI abaixo).
- **Segredos em código e configuração:** consulte `secrets-and-exposure-scanning` para chaves e client secrets vazados em repositórios.

**Os segredos ficam fora do chat.** Nunca peça ao usuário para digitar um client secret, uma chave de acesso, um token ou uma senha no chat e nunca coloque nenhum deles em uma linha de comando. Registre apenas o ID, o responsável e a data de expiração de um segredo, mascarados conforme o `safety-ruleset`.

**Caminho na GUI** (`python tools/gui_server.py`, ou `easy-gui.bat` / `easy-gui.sh`):

1. Cartão `gui.card_scope` ("01 · Escopo & Engajamento", ajuda `scope`): configure e autorize o engajamento (`gui.btn_apply_auth`, ajuda `scope.authorize`).
2. Cartão `gui.card_tier` ("02 · Nível de Execução & Governança", ajuda `tier`): escolha o Nível 2 e, em `gui.legend_t2` (ajuda `tier.tasks`), marque `T2-NHI-OAUTH-01`. Para o Nível 3, a aprovação dupla fica em `gui.tier3_heading` (ajuda `tier.tier3`), onde é possível marcar `T3-NHI-CANARY-01`.
3. Pressione `gui.btn_run` ("Executar Avaliação de Segurança") e leia o cartão `gui.card_deliverables` (ajuda `deliverables`).

**CLI** (a partir da raiz do repositório):

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

Os módulos Python são executados a partir da pasta `tools` (não estão instalados como pacote), por isso a pasta do engajamento fica um nível acima:

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

O atestado é recusado se a tarefa de Nível 3 não tiver sido executada antes, e um atestado existente nunca é substituído em silêncio.

**Onde ficam os resultados** (dentro da pasta do engajamento):

| Arquivo | O que contém |
|---|---|
| `assets/ad-identity-posture.json` | Contas de usuário com SPN e número de gMSAs |
| `assets/tier23-validation-results.json` | Resultados e atestados de `T2-NHI-OAUTH-01` e `T3-NHI-CANARY-01` |
| `findings/F-*.md` | "Service accounts use SPN-bearing user accounts instead of gMSA" e achados de identidade relacionados |
| `report/posture-report.html` | O relatório |

**Confirmado versus potencial.** Um SPN em uma conta de usuário é um fato confirmado; não se sabe se a sua senha é fraca, a menos que um teste aprovado o tenha mostrado. `TELEMETRY_VERIFIED` vem apenas de um atestado do operador, nunca de uma sonda por si só.

**Frameworks e evidências.** Escolha os frameworks em `wiz.fw_title` ("Frameworks in the report", ajuda `frameworks`) e gere a entrega para o auditor em `wiz.pack_title` ("Auditor evidence pack", ajuda `auditorpack`) ou, a partir da pasta `tools`, com `python -m axoltek.report.cli auditor-pack ../engagement`.

**Como verificar o resultado.** Em `assets/tier23-validation-results.json`, procure `T2-NHI-OAUTH-01`. Se o resultado for `NOT_EXECUTED`, o diretório não foi lido: corrija `identityScope.adDomains` e execute novamente. Garanta que o relatório diz claramente quais áreas de NHI foram revistas manualmente e quais não foram revistas de todo.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.btn_apply_auth` | Apply Authorization | Aplicar Autorização |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Governança com Aprovação Dupla de Nível 3 & Registro de Auditoria |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
<!-- labels:end -->
