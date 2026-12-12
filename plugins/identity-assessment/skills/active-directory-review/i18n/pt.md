<!-- translation: lang=pt source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão do Active Directory

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

O Active Directory é a joia da coroa: autentica os usuários e concede os direitos em que todo o resto confia. Uma única conta com privilégios excessivos ou uma ACL mal configurada pode entregar o domínio inteiro a um atacante. Esta revisão encontra esses caminhos de forma defensiva e associa cada um à sua correção, antes que alguém mal-intencionado os encontre.

**Pré-requisitos:** escopo aprovado, domínios/florestas alvo em `engagement/scope.md` e trabalho sob o `safety-ruleset`. A enumeração somente leitura com uma conta de privilégio mínimo é Nível 1 (autônoma). Qualquer teste de credenciais, password spraying ou validação real de escalonamento de privilégios é Nível 2 (aprovação humana explícita, sem risco de bloqueio de contas, de preferência com provas somente leitura). Ações destrutivas, DoS ou exfiltração de dados são proibidos em todos os níveis. Coordene com `internal-network-pentest` para o contexto ao nível dos hosts.

## Higiene dos grupos privilegiados e das camadas de administração

- Enumere os membros de Domain Admins, Enterprise Admins, Schema Admins, Administrators e Account/Backup Operators. Sinalize contas em excesso, inativas e contas humanas que poderiam perder privilégios. Correção: manter os grupos de camada 0 quase vazios e com acesso just-in-time.
- Siga os grupos aninhados — um grupo inofensivo aninhado em Domain Admins é um caminho oculto.
- Verifique a separação em camadas de administração: os administradores da camada 0 (controle do domínio/DC) devem usar contas dedicadas e uma **origem limpa** (estações de trabalho de acesso privilegiado), nunca iniciando sessão em hosts das camadas 1/2, onde as credenciais podem ser coletadas. Correção: impor restrições de logon e silos de políticas de autenticação.

## Contas, contas de serviço e exposição do Kerberos

- Identifique contas obsoletas/inativas (sem logon há mais de 90 dias), desativadas mas privilegiadas, e contas órfãs (sem responsável/de pessoas que saíram). Correção: desativar e depois remover.
- Revise as contas de serviço: as que têm SPNs são vulneráveis a Kerberoasting, e as contas com "não exigir pré-autenticação" são vulneráveis a AS-REP roasting. O verdadeiro risco são senhas fracas ou antigas nessas contas. Correção: usar group Managed Service Accounts (gMSA), senhas longas e aleatórias, e remover SPNs / exceções de pré-autenticação desnecessários.
- Delegação: sinalize a delegação **sem restrições** (maior risco) e revise a delegação restrita e a delegação restrita baseada em recursos (RBCD) em busca de alvos amplos demais. Correção: remover a delegação sem restrições; marcar as contas da camada 0 como sensíveis/não delegáveis.

## ACLs, GPO e administradores locais

- Procure ACLs de objetos perigosas (GenericAll/WriteDACL/WriteOwner) em usuários, grupos e OUs privilegiados que permitam a uma conta com poucos privilégios reescrever direitos — um caminho de escalonamento comum e discreto. Correção: repor o privilégio mínimo e auditar o AdminSDHolder.
- Revise a segurança das GPOs: quem pode editar GPOs vinculadas e GPOs que aplicam configurações ou senhas fracas. Correção: restringir os direitos de edição e remover segredos embutidos.
- Confirme que o LAPS (ou o Windows LAPS) torna aleatórias as senhas de administrador local de cada host e que o acesso de leitura é restrito. Correção: implantar o LAPS; eliminar senhas de administrador local compartilhadas.

Descreva os caminhos de escalonamento no nível de configuração incorreta e correção, não como ferramentas de ataque prontas. As ferramentas somente leitura de grafos/configuração que a equipe executa com autorização são exemplos: BloodHound/SharpHound para o grafo de caminhos de ataque, PingCastle e Purple Knight para verificações de postura com pontuação. Registre a ferramenta e a versão. Validar um caminho escalonando de fato é Nível 2.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (contagens de contas/hosts mascaradas), evidência (saída da enumeração ou ID da ferramenta mais a sua nota), impacto no negócio, correção (alteração de configuração específica) e referências de frameworks (Essential Eight "Restrict administrative privileges" e "Multi-factor authentication", CIS Controls 5 e 6, controle de acesso do NZISM, NZ PSR, NIST CSF 2.0 Protect). Trate qualquer credencial encontrada conforme o `safety-ruleset`: mascare, nunca cole.

## Execute com o Axoltek

O Axoltek automatiza parte desta revisão. Diga claramente ao usuário o que está coberto e o que não está.

**O que é executado automaticamente (Nível 1, somente leitura).** A fase 3b de cada execução completa (`tools/Invoke-ExpandedDiscovery.ps1`, módulo 2) lê o diretório via LDAP: contas inativas, senhas que nunca expiram, contas com "senha não obrigatória", contas de usuário com SPNs (vulneráveis a Kerberoasting), delegação sem restrições, contas `adminCount=1` obsoletas, computadores sem LAPS, templates AD CS ESC1, direitos de DCSync fora do padrão, contas da camada 0 fora de Protected Users e uso de gMSA. Ela é executada **como o usuário do Windows com sessão iniciada no PC da avaliação**, e apenas quando:

- o PC da avaliação está associado ao domínio, e
- esse domínio está listado em `engagement/scope.json` em `identityScope.adDomains` (por exemplo `"identityScope": { "adDomains": ["corp.example.test"] }`). Hoje a GUI não preenche esta lista, por isso adicione-a manualmente ao `scope.json`. Um domínio não listado é ignorado e o log da execução diz "not in scope".

As leituras do registro dos controladores de domínio (assinatura LDAP, channel binding, auditoria de NTLM) também exigem `identityScope.readDcRegistry: true` no `scope.json`, porque os controladores de domínio nunca são tocados sem uma ativação explícita.

**O que exige Nível 2.** Ler configurações nos computadores membros (uso do LAPS, membros do grupo de administradores locais, WDigest, proteção LSA, LM/NTLMv1, assinatura SMB, Print Spooler em um DC) é uma verificação do Windows com credenciais via WinRM. É Nível 2: o operador a ativa na GUI e digita os dados da conta de serviço apenas na GUI. **Nunca peça ao usuário para digitar uma senha, um segredo ou um hash no chat.** Se ele começar a fazê-lo, interrompa-o e indique o campo da GUI. Use uma conta de serviço dedicada com direitos de administrador local na OU no escopo (não Domain Admin) e desative-a quando a análise terminar.

**Caminho na GUI** (`python tools/gui_server.py`, ou `easy-gui.bat` / `easy-gui.sh`):

1. Cartão `gui.card_scope` ("01 · Escopo & Engajamento", ajuda `scope`): configure e autorize o engajamento (`gui.btn_apply_auth`, ajuda `scope.authorize`).
2. Cartão `wiz.cw_title` ("Look inside your computers (credentialed checks)", ajuda `cred.wizard`): marque `wiz.cw_domain_label` ("Windows domain", ajuda `cloud.domain`), preencha `wiz.cw_2a_title` ("Windows computers", ajuda `cred.windows_depth`) e depois use "Test on one computer" antes da execução completa.
3. Cartão `gui.card_tier` ("02 · Nível de Execução & Governança", ajuda `tier`): escolha o Nível 2 para as verificações de hosts com credenciais. Em `gui.legend_t2` (ajuda `tier.tasks`), marque `T2-CRED-AUDIT-01` apenas se o aprovador concordou com a verificação local da postura de credenciais. O canário ITDR de Nível 3 `T3-IAM-CANARY-01` (em `gui.tier3_heading`, ajuda `tier.tier3`) é apenas um plano: nada é enviado; o operador aciona o canário e registra o resultado do SIEM.
4. Pressione `gui.btn_run` ("Executar Avaliação de Segurança").
5. Leia os resultados no cartão `gui.card_deliverables` (ajuda `deliverables`) e em `wiz.cw_res_title` ("Credentialed results", ajuda `cred.results`).

**CLI** (a partir da raiz do repositório):

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

Os módulos Python são executados a partir da pasta `tools` (não estão instalados como pacote), por isso a pasta do engajamento fica um nível acima:

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

A coleta de hosts com credenciais (WinRM) só é executada pela GUI ou pelo runner, porque a senha nunca deve ser passada em uma linha de comando.

**Onde ficam os resultados** (dentro da pasta do engajamento):

| Arquivo | O que contém |
|---|---|
| `assets/ad-identity-posture.json` | Contagens do diretório e amostras mascaradas; `queryErrors` e `skippedReason` dizem o que não foi avaliado |
| `assets/host-config.json` | Configurações por host lidas via WinRM (Nível 2) |
| `assets/tier23-validation-results.json` | Resultados das tarefas de Nível 2/3 (`GAP_CONFIRMED`, `CONTROL_VERIFIED`, `NOT_EXECUTED`) |
| `findings/F-*.md` | Achados do AD (exposição a Kerberoasting, contas inativas, senhas que não expiram, delegação sem restrições, ESC1, DCSync, Protected Users, assinatura LDAP) e regras de hosts `F-HARDEN-*`, como `AXH-WIN-009` (LAPS), `AXH-WIN-013` (administradores locais a mais), `AXH-WIN-014` (WDigest), `AXH-WIN-015` (proteção LSA), `AXH-WIN-016` (LM/NTLMv1) |
| `report/posture-report.html` | O relatório, com as visões de lacunas por framework |

**Confirmado versus potencial.** Uma contagem lida diretamente do diretório (por exemplo "12 contas com delegação sem restrições") é um fato confirmado. "Vulnerável a Kerberoasting" significa que a conta *poderia* ser atacada offline; o Axoltek não quebra nada, por isso não afirme que uma senha é fraca a menos que um teste aprovado de Nível 2 o tenha mostrado. Uma contagem `null` ou uma entrada em `queryErrors` significa "não avaliado", nunca "limpo".

**Frameworks e evidências.** Escolha os frameworks em `wiz.fw_title` ("Frameworks in the report", ajuda `frameworks`). Para entregar os resultados a um auditor, gere o pacote em `wiz.pack_title` ("Auditor evidence pack", ajuda `auditorpack`) ou execute, a partir da pasta `tools`, `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Como verificar o resultado.** Abra `assets/ad-identity-posture.json` e confirme que `domainJoined` é `true` e que `skippedReason` está vazio. Se o domínio foi ignorado, corrija `identityScope.adDomains` e execute novamente. Cada achado indica o seu arquivo de evidência; confira uma contagem no Active Directory Users and Computers ou no PingCastle antes de informá-la.

## Salvaguardas

- Por padrão, faça apenas enumeração somente leitura com uma conta de privilégio mínimo; nunca modifique objetos do AD, GPOs ou membros de grupos durante a revisão.
- Nada de password spraying nem de testes de credenciais sem aprovação de Nível 2 e um plano que evite bloqueios de contas (respeite os limites de bloqueio; limite muito o ritmo).
- Nunca exfiltre a base de dados do diretório nem material de credenciais. Registre cada ação em `activity-log.md`; escale as etapas duvidosas através do `engagement-orchestrator`.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.btn_apply_auth` | Apply Authorization | Aplicar Autorização |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `wiz.cw_domain_label` | Windows domain | Domínio do Windows |
| `wiz.cw_2a_title` | Windows computers | Computadores Windows |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Governança com Aprovação Dupla de Nível 3 & Registro de Auditoria |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `wiz.cw_res_title` | Credentialed results | Resultados com credenciais |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
<!-- labels:end -->
