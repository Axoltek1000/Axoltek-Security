<!-- translation: lang=pt source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Coleta do plano de controle de nuvem

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Os endereços na nuvem mudam o tempo todo e ficam atrás de NAT, por isso varrer faixas de IP de nuvem é lento e deixa de fora a maior parte do quadro. Em vez disso, o Axoltek pergunta à própria API de gerenciamento do provedor de nuvem, com uma identidade **somente leitura**, o que está configurado. Esta skill conduz esses coletores. `cloud-posture-review` é o método mais amplo (o que procurar e como avaliar); esta skill é o complemento sobre "como executar a ferramenta e ler a sua saída".

**Pré-requisitos:** escopo aprovado, as contas ou assinaturas de nuvem listadas em `engagement/scope.md` e trabalho sob o `safety-ruleset`. A coleta é uma verificação com credenciais de **Nível 2**: ela apenas lê, mas faz login na nuvem do cliente, por isso uma pessoa a aprova. Nunca cria, altera ou exclui nada. Explorar um achado ou alterar um recurso está fora do escopo desta skill.

## O que os coletores leem

Cada comando passa por uma lista de permissões somente leitura antes de ser executado (apenas os verbos `get`, `list`, `describe`, `show`, `query`); qualquer coisa que pareça uma escrita é recusada.

| Provedor | Fontes somente leitura | Resultado |
|---|---|---|
| AWS | `sts get-caller-identity`, achados ativos do Security Hub, achados ativos do Inspector2, regras não conformes do Config, instâncias EC2 e security groups, detalhes de autorização do IAM, o relatório de credenciais do IAM mais recente (nunca gerado pela ferramenta), trails do CloudTrail e seletores de eventos | `findings/F-CPOST-NN.md`, ativos de nuvem, verificações de telemetria |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md` (MFA da conta root, chaves de acesso da conta root, usuários IAM sem MFA) |
| Azure (marque "Microsoft Entra / Azure") | `account show`, avaliações do Defender for Cloud, Resource Graph (recursos, NSGs, aplicações web, contas de armazenamento), configurações de diagnóstico da assinatura | `findings/F-CPOST-NN.md`, ativos de nuvem, verificações de telemetria |
| Entra ID, Google Cloud | uma sonda de login em cada um | apenas confirma o acesso; a sonda sozinha não gera achados |

Regras do plano de controle aplicadas a esses dados:

- Azure App Service com credenciais básicas de publicação SCM/Kudu ou FTP permitidas.
- Azure Storage com acesso por chave compartilhada não desativado.
- Políticas IAM da AWS que permitem `iam:PassRole` sem uma condição `iam:PassedToService`.
- Chaves de acesso da AWS com mais de 90 dias e qualquer chave de acesso da conta root.
- Security groups / NSGs abertos a `0.0.0.0/0` em portas de gerenciamento ou de bancos de dados (SSH, RDP, SMB, SQL e semelhantes), mostrados tanto como achado quanto no ativo.

Pré-requisitos de telemetria (escritos como verificações, `pass` / `fail` / `not_assessed`): `D0-AWS-CLOUDTRAIL-MULTIREGION`, `D0-AWS-CLOUDTRAIL-DATA-EVENTS`, `D0-AZ-ACTIVITY-LOG-DIAG` e `D0-ENTRA-DIAG-SETTINGS` (sempre `not_assessed`, porque os verbos de leitura permitidos não conseguem lê-lo).

## Credenciais: tratamento seguro

- **Nunca peça ao usuário para digitar ou colar uma chave, um client secret ou uma senha neste chat.** Nunca coloque nenhum deles em uma linha de comando, em um script, no `scope.json` ou em qualquer arquivo do repositório. Se o usuário oferecer um no chat, diga-lhe para não o fazer e sugira que o troque.
- Peça uma identidade dedicada somente leitura: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure `Reader` + `Security Reader`, Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset Viewer`. Nunca uma identidade de proprietário ou de administrador.
- Na GUI, os campos de credenciais são preenchidos no momento da execução, passados à execução como variáveis de ambiente padrão do provedor, nunca são salvos e são apagados quando a execução termina.
- O `scope.json` guarda apenas *quais* provedores estão autorizados (`credentialedScope.cloudTenants`), nunca um segredo.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. **01 · Escopo & Engajamento** (`gui.card_scope`, id de ajuda `scope`): escolha o engajamento.
2. **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier`): escolha o Nível 2. Abaixo do Nível 2, os coletores não são executados.
3. **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`): o painel **Ambiente de nuvem / híbrido detectado** (`gui.env_cloud_detected`, id de ajuda `cloud.cloud`) lista as nuvens detectadas. Se a sua não aparecer, abra **Meu ambiente também inclui…** (`gui.env_more_summary`, id de ajuda `cloud.manual`) e marque **AWS**, **Microsoft Entra / Azure** ou **Google Cloud**.
4. Marque **Autorizar a descoberta somente leitura de {provider}** (`js.cloud_authorize`). Isso registra a autorização no `scope.json`. Preencha os campos de credenciais somente leitura que aparecem (ID da chave, segredo e região opcional da AWS; client ID, tenant ID e segredo do Azure; ou o caminho de um arquivo de chave de conta de serviço do GCP).
5. Pressione **Executar Avaliação de Segurança** (`gui.btn_run`).
6. Revise em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`); relacione os achados com **Frameworks no relatório** (`wiz.fw_title`, id de ajuda `frameworks`) e entregue as evidências com **Pacote de evidências para auditor** (`wiz.pack_title`, id de ajuda `auditorpack`).

**CLI.** Execute a partir da pasta `tools`. Primeiro adicione a autorização ao `scope.json`, por exemplo `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}` (provedores: `aws`; `azure` ou `entra`, que executam ambos o coletor Azure Defender/Resource Graph, sendo que `entra` executa também a sonda de login do Entra; `gcp`. A opção "Microsoft Entra / Azure" da GUI grava `entra`). Defina as variáveis de ambiente padrão do provedor na sua própria sessão de terminal (não em um arquivo nem no chat). Para o Azure, faça também login da CLI `az` com a identidade somente leitura, porque os comandos do Azure usam a sessão da própria CLI.

| Tarefa | Comando |
|---|---|
| Execução guiada completa | `./easy-run.ps1 -Tier 2` |
| Apenas os coletores, engajamento existente | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marcação de demonstração (uso de desenvolvimento; continua fazendo login na nuvem real com credenciais reais, e os resultados F-CPOST marcados são filtrados dos relatórios reais) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Registrar que a conta de nuvem é sua | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Gerar novamente o relatório | `python -m axoltek.report.cli render <engagement>` |
| Pistas de portais esquecidos a partir de uma exportação de Certificate Transparency que você salvou (offline; apenas domínios verificados) | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

Não existe um modo offline com dados de exemplo para os coletores de nuvem; `--demo-mode` não impede chamadas reais à API. Para o registro de propriedade, a pasta do engajamento é obtida de `--scope`; o prefixo do provedor em `--cloud-target` precisa ser `aws`, `azure` ou `gcp` (use `azure` com o tenant ID para um tenant do Entra), `--recorded-by` não pode estar vazio e o comando deve mostrar `PASS`.

O runner chama o mesmo módulo na sua fase de correlação, apenas em uma execução real de Nível 2 ou superior e apenas quando existe uma variável de credencial de nuvem.

**Onde ficam os resultados** (dentro da pasta do engajamento):

- `findings/F-CLOUD-NN.md` e `findings/F-CPOST-NN.md`: achados no esquema do relatório, com os identificadores de contas e recursos mascarados.
- `assets/cloud-tenant-posture.json`: por provedor, a conta (mascarada), as contagens e os `errors`.
- `assets/inventory.json`: os recursos de nuvem incorporados à lista de ativos.
- `findings/telemetry-prereqs.json`: as verificações de telemetria D-0, combinadas com as verificações de hosts que outras fases escrevem (cada produtor substitui apenas os IDs das suas próprias verificações).
- `assets/cloud-posture.json`: uma verificação de Nível 1 separada e mais antiga, que só olha para sessões da CLI de nuvem já iniciadas neste computador para os IDs listados em `cloudScope` no `scope.json`. Não confunda as duas.

**Como verificar.**

1. A execução mostra `cloud IAM posture: ...` e `cloud control-plane posture: N finding(s), M asset(s) (...)`. Uma nota como `needs Tier 2+; skipped`, `no authorized AWS/Azure tenants in scope; skipped` ou `skipped (no creds)` diz exatamente qual condição não foi cumprida.
2. Abra `assets/cloud-tenant-posture.json`. Qualquer entrada em `errors` (CLI não instalada, falha de login, tempo esgotado, saída ilegível) significa que essa fonte **não foi avaliada**. Informe-a como uma lacuna de cobertura, nunca como "sem achados".
3. Os achados de nuvem são escritos com o status `candidate` e a confiança `confirmed (credentialed read-only)`: a API do provedor informou a condição, mas uma pessoa ainda a confirma na triagem antes de contar como achado confirmado. Tudo o que você deduzir além dos dados também fica como `candidate` até uma pessoa confirmar.
4. Achados ou ativos marcados como `synthetic` vêm de `--demo-mode` e nunca devem aparecer em um relatório real. Observe que `--demo-mode` marca apenas os achados, ativos e verificações de telemetria F-CPOST; os achados F-CLOUD não são marcados por `--demo-mode`, e todas as execuções (de demonstração ou não) consultam a conta de nuvem real.

## Descoberta de portais via Certificate Transparency (stub protegido)

`axoltek.cloud.ct_portals` transforma registros de Certificate Transparency em uma lista de pistas de portais esquecidos. Ele nunca contacta sozinho um log CT: não tem cliente de rede nem botão na GUI. Execute-o com `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>`; o arquivo é uma lista JSON de registros CT que você salvou antes (por exemplo, uma exportação de um site de pesquisa CT, salva à mão), cada um com `hostname`, `common_name`, `name_value` e, opcionalmente, `first_seen` e `issuer`. Funciona apenas para domínios com uma prova de propriedade válida (com menos de 30 dias, feita com o token do engajamento atual), descarta qualquer nome de host fora do domínio verificado e escreve `assets/ct-portal-candidates.json` com o status `assessed` ou `not_assessed`. Sem `--ct-export` ou sem prova, todos os domínios ficam `not_assessed`. Os candidatos são pistas para uma pessoa revisar e acrescentar ao escopo de propósito; nada os varre. Obter a exportação em si é a descoberta via CT manual descrita em `external-exposure-and-ddos-resilience`.

## Limites, com honestidade

- Os executores padrão da CLI não foram validados contra uma conta de nuvem real. As regras têm testes unitários com respostas gravadas dos provedores.
- A AWS precisa de variáveis de ambiente com chaves; um perfil ou um login SSO por si só não passa na verificação de credenciais.
- O Google Cloud e o Entra recebem apenas uma sonda de login. Use os serviços de postura nativos (Security Command Center, Entra ID Protection) e `entra-m365-review` para mais profundidade.
- Os resultados têm limites (200 achados do Security Hub, 100 achados do Inspector, 500 recursos, 40 aplicações web, 10 trails). Ambientes grandes precisam também do console nativo.

## Salvaguardas

- Sempre somente leitura. Nunca sugira um comando de escrita para "provar" um achado.
- Credenciais apenas pelos campos da GUI ou pela sessão de terminal do próprio usuário, nunca por este chat; registre as contas acessadas em `activity-log.md`.
- Respeite a política de testes de intrusão de cada provedor.
- Passe as regras abertas à internet para `external-exposure-and-ddos-resilience`, a análise detalhada de identidades para `entra-m365-review` e `non-human-identity-and-oauth-review`, pontue com `risk-scoring` e informe o andamento ao `engagement-orchestrator`.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Olhar dentro dos seus computadores (verificações com credenciais) |
| `help.cred.wizard.title` | Look inside your computers | Olhar dentro dos seus computadores |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Ambiente de nuvem / híbrido detectado |
| `help.cloud.cloud.title` | Cloud accounts | Contas em nuvem |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Meu ambiente também inclui… (revelar manualmente se não detectado automaticamente) |
| `help.cloud.manual.title` | My environment also includes... | Meu ambiente também inclui... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | Autorizar a descoberta somente leitura de {provider} |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
<!-- labels:end -->
