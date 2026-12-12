<!-- translation: lang=pt source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão do Entra ID / Microsoft 365

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

A identidade na nuvem é a joia da coroa de um tenant moderno: o Entra ID intermedeia o acesso a caixas de correio, arquivos e todas as aplicações SaaS por trás do login único. Um único Global Admin permanente, um caminho de autenticação legada sem proteção ou uma concessão OAuth ilícita podem tomar o tenant em silêncio. Esta revisão encontra essas falhas de forma defensiva e associa cada uma à sua correção.

**Pré-requisitos:** escopo aprovado, tenant(s) alvo em `engagement/scope.md` e trabalho sob o `safety-ruleset`. A revisão somente leitura via Microsoft Graph e portais de administração, com uma função de leitor de privilégio mínimo, é Nível 1 (autônoma). Qualquer alteração de política, ativação de função ou teste de credenciais/MFA é Nível 2 (aprovação humana explícita, sem risco de bloqueio de contas, de preferência com provas somente leitura). Ações destrutivas, DoS ou exfiltração de dados são proibidos em todos os níveis. Os tenants híbridos interagem com o ambiente local — combine com `active-directory-review`.

## Funções privilegiadas e Conditional Access

- Revise as atribuições de funções privilegiadas: conte os Global Admins (o objetivo é um conjunto pequeno e nominal) e verifique se as funções são **permanentes** ou **elegíveis** via PIM, com aprovação e limites de ativação. Correção: passar os administradores permanentes para elegíveis/JIT, exigir MFA na ativação e manter entre dois e quatro Global Admins.
- Avalie a cobertura do Conditional Access em busca de lacunas: MFA obrigatório em todo lado (não apenas em algumas aplicações), autenticação legada bloqueada, requisitos de conformidade / de dispositivos gerenciados, políticas de login baseadas em risco e nenhuma exclusão acidental de "todos os usuários". Correção: concluir as políticas em modo apenas relatório ou sem atribuição; verificar que não há buracos na cobertura.
- Confirme se são usados os security defaults ou um CA personalizado — um tenant sem nenhum dos dois está exposto. Correção: se não usar CA personalizado, ative os security defaults.

## Métodos de autenticação, contas de emergência e autenticação legada

- Revise os métodos de MFA/sem senha registrados; incentive os métodos resistentes a phishing (FIDO2/passkeys, Windows Hello, baseados em certificados) em vez de SMS/voz. Correção: definir a política de Authentication Methods para dar preferência aos fatores resistentes a phishing.
- Verifique se existem contas de emergência (break-glass), se estão excluídas do CA que poderia bloqueá-las, se usam credenciais longas e únicas e se são monitoradas. Correção: duas contas de emergência apenas na nuvem, com alerta quando forem usadas.
- Detecte protocolos de autenticação legada (IMAP/POP/SMTP AUTH, versões antigas do Office). Eles contornam o MFA. Correção: bloquear a autenticação legada via CA e desativar os protocolos.

## Convidados, aplicações, consentimento e sincronização híbrida

- Revise o acesso de convidados/externos (B2B) e as configurações entre tenants — direitos de convite amplos demais e convidados obsoletos. Correção: restringir quem pode convidar, revisar as configurações de colaboração externa e expirar os convidados obsoletos.
- Revise os registros de aplicações e os service principals, bem como as concessões de consentimento OAuth, em busca de risco de consentimento ilícito (aplicações com permissões excessivas ou não verificadas, com permissões delegadas/de aplicação). Correção: exigir consentimento do administrador para escopos arriscados e restringir o consentimento dos usuários.
- Revise a exposição do Entra Connect / cloud sync: o servidor de sincronização é um ativo da camada 0; verifique password-hash-sync vs pass-through e se um administrador local não consegue saltar para a nuvem. Correção: proteger o host de sincronização como ativo da camada 0.

Ferramentas somente leitura de exemplo que a equipe executa com autorização: Microsoft Secure Score, Maester, ScubaGear (linhas de base CISA SCuBA) e consultas somente leitura ao Graph. Registre a ferramenta e a versão. Ativar de fato uma função ou testar uma credencial é Nível 2.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (identificadores de contas/aplicações mascarados), evidência (saída do portal/Graph ou ID da ferramenta mais a sua nota), impacto no negócio, correção (configuração específica) e referências de frameworks (Essential Eight "Multi-factor authentication" e "Restrict administrative privileges", CIS Controls 5 e 6, NZISM, NZ PSR, NIST CSF 2.0 Protect/Detect). Os órgãos públicos da Nova Zelândia também devem seguir as linhas de base de hardening do M365 aplicáveis. Trate qualquer credencial encontrada conforme o `safety-ruleset`: mascare, nunca cole.

## Execute com o Axoltek

Seja honesto com o usuário sobre a cobertura: **hoje, a maior parte desta revisão é apenas metodologia.** O Axoltek ainda não lê Conditional Access, PIM, métodos de autenticação, convidados, concessões de consentimento OAuth, logins com autenticação legada, contas de emergência nem as configurações do Entra Connect. Faça essas verificações manualmente com as ferramentas somente leitura indicadas acima e registre você mesmo os achados.

**O que o Axoltek automatiza (Nível 2, somente leitura).** O coletor de nuvem (`axoltek.cloud.cloud_posture`) é executado na fase 5 de uma execução de Nível 2 quando o Microsoft Entra / Azure está autorizado no escopo do engajamento e os dados do leitor foram fornecidos. Ele:

- executa uma sonda somente leitura para confirmar que o acesso de leitor funciona e aplica duas regras iniciais (sem Security Defaults e sem MFA via Conditional Access; mais de cinco Global Administrators) apenas quando esses sinais estão disponíveis;
- lê os recursos da assinatura do Azure através do Resource Graph e do Defender for Cloud (por exemplo acesso por chave compartilhada ao armazenamento, credenciais básicas de publicação de aplicações web, portas de administração abertas);
- registra "Entra ID sign-in and audit logs exported by a diagnostic setting" (`D0-ENTRA-DIAG-SETTINGS`) como **não avaliado**, porque a lista de permissões somente leitura não consegue lê-lo. Verifique-o no centro de administração do Entra.

O coletor usa a CLI do Azure (`az`). Confirme que o `az` está instalado e com login feito pelo operador, no seu próprio terminal, no tenant autorizado e apenas com uma função de leitor.

**As credenciais ficam fora do chat.** O client secret do registro da aplicação é digitado apenas na GUI. É passado à execução apenas para essa execução e nunca é salvo. **Nunca peça ao usuário para digitar um segredo, uma senha ou um token no chat** e nunca coloque nenhum deles em uma linha de comando. Se o usuário começar a compartilhar um, interrompa-o e indique o campo da GUI.

**Caminho na GUI** (`python tools/gui_server.py`, ou `easy-gui.bat` / `easy-gui.sh`):

1. Cartão `gui.card_scope` ("01 · Escopo & Engajamento", ajuda `scope`): configure e autorize o engajamento (`gui.btn_apply_auth`, ajuda `scope.authorize`).
2. Cartão `wiz.cw_title` ("Look inside your computers (credentialed checks)", ajuda `cred.wizard`): se `gui.env_cloud_detected` ("Ambiente de nuvem / híbrido detectado", ajuda `cloud.cloud`) não aparecer, abra `gui.env_more_summary` (ajuda `cloud.manual`) e marque `gui.env_opt_entra` ("Microsoft Entra / Azure"). Marque "Autorizar a descoberta somente leitura de Microsoft Entra / Azure" e preencha Azure Client ID, Azure Tenant ID e Azure Client Secret de um registro de aplicação **apenas de leitura**.
3. Cartão `gui.card_tier` ("02 · Nível de Execução & Governança", ajuda `tier`): escolha o Nível 2.
4. Pressione `gui.btn_run` ("Executar Avaliação de Segurança") e leia o cartão `gui.card_deliverables` (ajuda `deliverables`).

Para tenants híbridos, execute também `active-directory-review`; o servidor do Entra Connect é um ativo da camada 0.

**CLI** (a partir da pasta `tools`, porque os módulos Python não estão instalados como pacote, por isso a pasta do engajamento fica um nível acima; só é executada com Nível 2 ou superior, com o tenant autorizado no `scope.json` em `credentialedScope.cloudTenants` e com os dados do leitor presentes no ambiente do processo, que a GUI define para uma execução):

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

Se não houver dados do leitor, o módulo mostra uma nota "skipped" e não escreve nada. Isso é seguro e esperado.

**Onde ficam os resultados** (dentro da pasta do engajamento):

| Arquivo | O que contém |
|---|---|
| `assets/cloud-tenant-posture.json` | Resultados normalizados do plano de controle, marcados com a proveniência |
| `findings/F-CLOUD-*.md` | Regras iniciais de identidade (MFA básico, número de Global Admins) quando há sinais |
| `findings/F-CPOST-*.md` | Achados do plano de controle do Azure |
| `findings/telemetry-prereqs.json` | Pré-requisitos de logs, incluindo a configuração de diagnóstico do Entra não avaliada |
| `report/posture-report.html` | O relatório, com as visões de lacunas por framework |

**Confirmado versus potencial.** Uma configuração lida do tenant é um fato confirmado. Uma verificação que o coletor não conseguiu ler é "não avaliada", nunca "aprovada". Os achados manuais que você adicionar devem indicar qual ferramenta e versão produziram a evidência.

**Frameworks e evidências.** Escolha os frameworks em `wiz.fw_title` ("Frameworks in the report", ajuda `frameworks`). Gere a entrega para o auditor em `wiz.pack_title` ("Auditor evidence pack", ajuda `auditorpack`) ou, a partir da pasta `tools`, com `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Como verificar o resultado.** Abra `assets/cloud-tenant-posture.json` e confirme que o tenant Entra/Azure aparece sem nota de erro. Se o log da execução disser "no authorized cloud tenants in scope" ou "no credentials in environment", corrija a autorização ou os dados do leitor e execute novamente.

## Salvaguardas

- Por padrão, faça apenas revisão somente leitura com um leitor de privilégio mínimo; nunca altere políticas de CA, funções ou configurações do tenant durante a revisão.
- Nada de testes de credenciais ou de MFA, nem de password spraying, sem aprovação de Nível 2 e um plano que evite bloqueios de contas (respeite o Smart Lockout; limite o ritmo).
- Nunca exfiltre dados ou tokens do tenant. Registre cada ação em `activity-log.md`; escale as etapas duvidosas através do `engagement-orchestrator`.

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
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Ambiente de nuvem / híbrido detectado |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Meu ambiente também inclui… (revelar manualmente se não detectado automaticamente) |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
<!-- labels:end -->
