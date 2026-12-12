<!-- translation: lang=pt source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão da postura de nuvem

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

A maioria das violações na nuvem tem origem na configuração, não em uma exploração engenhosa: um bucket aberto, uma função com permissões demais, um banco de dados público, logs desligados. Esta skill revisa o *plano de controle e a configuração* das assinaturas/contas/projetos da própria organização para encontrar essas falhas antes de outra pessoa. É uma revisão somente leitura em relação a benchmarks, não um ataque.

**Pré-requisitos:** escopo aprovado, contas/assinaturas/projetos no escopo listados em `engagement/scope.md` e trabalho sob o `safety-ruleset`. A revisão somente leitura de configuração/API por meio de uma função de auditoria com privilégio mínimo (por exemplo AWS `SecurityAudit`/`ViewOnlyAccess`, Azure `Reader`/`Security Reader`, GCP `roles/viewer` + `securityReviewer`) é Nível 1 e autônoma. Qualquer alteração em um recurso, ou a exploração de um achado, é Nível 2 (aprovação humana). DoS, ações destrutivas e exfiltração de dados são proibidos em todos os níveis. Siga a política de testes de intrusão do próprio provedor — AWS, Azure e GCP publicam regras de testes, e alguns testes exigem aviso prévio; a revisão passiva de configuração geralmente não exige, mas confirme antes de qualquer etapa ativa.

## Revisar o plano de controle

1. **Identidade e acesso (privilégio mínimo).** Enumere o IAM/RBAC: funções com permissões demais, ações/recursos curinga (`*`), chaves de acesso não usadas ou de longa duração, principals obsoletos, confiança entre contas e caminhos de escalonamento de privilégios. Confirme o MFA na conta root/de emergência e em todas as identidades privilegiadas; sinalize administradores permanentes que deveriam ser just-in-time.
2. **Exposição pública.** Armazenamento aberto (buckets S3 / contêineres de blobs do Azure / buckets GCS públicos), snapshots de discos/AMIs/imagens públicos, security groups / NSGs / regras de firewall abertos a `0.0.0.0/0` e bancos de dados ou portas de gerenciamento acessíveis pela internet.
3. **Criptografia e gestão de chaves.** Criptografia em repouso em armazenamento/volumes/bancos de dados e em trânsito; chaves gerenciadas pelo cliente vs pelo provedor, rotação de chaves e política de acesso aos cofres (KMS / Key Vault / Cloud KMS).
4. **Logs e monitoramento.** CloudTrail / Azure Monitor + Activity Log / Cloud Logging ativados em todas as contas e regiões, integridade/retenção dos logs, e se os achados aparecem no serviço de postura nativo.
5. **Segmentação de rede.** Projeto de VPC/VNet, isolamento de sub-redes/camadas, peering e caminhos de saída, e se as cargas de trabalho sensíveis estão devidamente segmentadas.
6. **Segredos e metadados.** Segredos embutidos em user-data/metadados de instâncias, launch templates, configuração de ambiente ou IaC; postura do serviço de metadados de instâncias (por exemplo IMDSv2 obrigatório).

## Ferramentas (executadas pela equipe, somente leitura, exemplos)

Auditores multinuvem como ScoutSuite ou Prowler, e serviços de postura nativos da nuvem — AWS Security Hub, Microsoft Defender for Cloud, GCP Security Command Center — executados com a função de auditoria. Relacione os resultados com o benchmark CIS de nuvem correspondente (AWS/Azure/GCP Foundations) para medir os desvios. Registre a ferramenta, a versão e a versão do benchmark para o relatório. Tudo isso é somente leitura (Nível 1).

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (identificadores de contas/recursos mascarados), evidência (chamada de API ou caminho no console + qual verificação do benchmark falhou), impacto no negócio, correção (alteração de configuração específica) e referências de frameworks — IDs de controle do benchmark CIS de nuvem mais CIS Controls v8 3 (Data Protection), 4 (Secure Configuration), 5 (Account Management), 6 (Access Control); orientações de segurança na nuvem do NZISM; NZ PSR; NIST CSF 2.0. Elimine duplicados pela causa raiz (uma salvaguarda mal configurada em 40 recursos é um achado com uma contagem de afetados). Marque os resultados não verificados como `candidate` (plausível) até serem confirmados.

## Salvaguardas

- Somente leitura por padrão. Nunca modifique, desative ou exclua um recurso para demonstrar um achado — pare para pedir a aprovação de Nível 2 e prefira provas somente leitura.
- Respeite a política de testes de intrusão do provedor e avise quando necessário; a revisão passiva não é desculpa para ignorá-la.
- Nunca extraia nem copie dados reais de armazenamentos/bancos de dados para provar exposição (proibido); em vez disso, descreva a exposição a partir da configuração.
- Trate as credenciais da função de auditoria conforme o `safety-ruleset` e nunca as cole em lugar nenhum. Registre cada conta/projeto acessado em `activity-log.md`.
- Passe as exposições voltadas para a internet para `external-exposure-and-ddos-resilience`, obtenha a análise detalhada de identidades de `identity-assessment`, obtenha o escopo de `asset-discovery`, pontue com `risk-scoring` e informe o andamento ao `engagement-orchestrator`.

## Execute com o Axoltek

O Axoltek automatiza a parte de coleta somente leitura desta revisão para **AWS** e **Microsoft Azure**, além de uma sonda básica de login para **Entra ID** e **Google Cloud**. A explicação detalhada dos coletores (o que cada um lê, os seus limites e como resolver problemas) está na skill `cloud-control-plane-collection`. As etapas de julgamento acima (projeto de privilégio mínimo, segmentação, correspondência com benchmarks, eliminação de duplicados pela causa raiz) continuam sendo responsabilidade sua.

**Nível.** A coleta de nuvem é uma verificação com credenciais de **Nível 2**, embora apenas leia. Ela só é executada quando todas estas condições são verdadeiras: a execução é de Nível 2 ou superior, o provedor está marcado como autorizado no `scope.json` (`credentialedScope.cloudTenants`) e há uma credencial somente leitura para esse provedor nesta execução. Se faltar qualquer uma, esse provedor é ignorado e o motivo é registrado. Nunca altera nenhum recurso de nuvem.

**Credenciais.** Nunca peça ao usuário para digitar ou colar uma chave de nuvem, um client secret ou uma senha neste chat, e nunca coloque nenhum deles em uma linha de comando, em um script ou em um arquivo do repositório. O usuário a introduz nos campos da GUI (ou na sua própria sessão de terminal, como variáveis de ambiente padrão do provedor). Ela é usada apenas nessa execução e apagada depois. Peça ao usuário que crie uma identidade dedicada somente leitura: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure `Reader` + `Security Reader` e Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset Viewer`.

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS).

1. Em **01 · Escopo & Engajamento** (`gui.card_scope`, id de ajuda `scope`), escolha ou crie o engajamento.
2. Em **02 · Nível de Execução & Governança** (`gui.card_tier`, id de ajuda `tier`), escolha o Nível 2.
3. Em **Olhar dentro dos seus computadores (verificações com credenciais)** (`wiz.cw_title`, id de ajuda `cred.wizard`), encontre **Ambiente de nuvem / híbrido detectado** (`gui.env_cloud_detected`, id de ajuda `cloud.cloud`). Se a sua nuvem não foi detectada, abra **Meu ambiente também inclui…** (`gui.env_more_summary`, id de ajuda `cloud.manual`) e marque **AWS**, **Microsoft Entra / Azure** ou **Google Cloud**.
4. Marque **Autorizar a descoberta somente leitura de {provider}** (`js.cloud_authorize`) e preencha os campos de credenciais somente leitura que aparecem.
5. Pressione **Executar Avaliação de Segurança** (`gui.btn_run`).
6. Leia os resultados em **04 · Entregáveis & Central Executiva** (`gui.card_deliverables`, id de ajuda `deliverables`). Use **Frameworks no relatório** (`wiz.fw_title`, id de ajuda `frameworks`) para relacionar os achados de nuvem com ISO 27001:2022, SOC 2, PCI DSS v4.0.1, NIST CSF 2.0 ou NZISM, e **Pacote de evidências para auditor** (`wiz.pack_title`, id de ajuda `auditorpack`) para entregar as evidências a um auditor.

**CLI.** Execute a partir da pasta `tools` do repositório.

| Tarefa | Comando |
|---|---|
| Execução guiada completa com coleta de nuvem | `./easy-run.ps1 -Tier 2` (credenciais como variáveis de ambiente na sua própria sessão) |
| Apenas a coleta de nuvem, em um engajamento existente | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marcação de demonstração (uso de desenvolvimento; continua fazendo login na nuvem real com credenciais reais, e os resultados F-CPOST marcados são filtrados dos relatórios reais) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Registrar que uma conta de nuvem é sua | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Gerar novamente o relatório | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| Gerar o pacote de evidências para o auditor | `python -m axoltek.report.cli auditor-pack <engagement>` |

Para a CLI, adicione primeiro o tenant ao `scope.json`, por exemplo `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`.

Não existe um modo offline com dados de exemplo para os coletores de nuvem; `--demo-mode` não impede chamadas reais à API. Para o registro de propriedade, a pasta do engajamento é obtida de `--scope`; o prefixo do provedor em `--cloud-target` precisa ser `aws`, `azure` ou `gcp` (use `azure` com o tenant ID para um tenant do Entra), `--recorded-by` não pode estar vazio e o comando deve mostrar `PASS`.

**Onde ficam os resultados** (dentro da pasta do engajamento):

- `findings/F-CLOUD-NN.md`: o básico de identidades da AWS a partir do resumo da conta (MFA da conta root, chaves de acesso da conta root, usuários IAM sem MFA). Para o Entra e o Google Cloud, a sonda padrão apenas confirma que o login somente leitura funciona; sozinha, não gera achados (use `entra-m365-review` para a análise detalhada do Entra).
- `findings/F-CPOST-NN.md`: postura do plano de controle (Security Hub, Inspector, Config, Defender for Cloud, Resource Graph, security groups / NSGs abertos à internet, credenciais de publicação Kudu/FTP, acesso por chave compartilhada ao armazenamento, `iam:PassRole` sem condição de serviço, chaves de acesso antigas).
- `assets/cloud-tenant-posture.json`: contagens por provedor e quaisquer erros de coleta.
- `assets/inventory.json`: os recursos de nuvem incorporados à lista de ativos.
- `findings/telemetry-prereqs.json`: se o CloudTrail e as configurações de diagnóstico do Azure estão ativados (aprovado, reprovado ou não avaliado).
- `report/`: o relatório gerado e, se tiver sido criado, `report/auditor-evidence-pack.zip`.

**Como verificar.** O log da execução mostra uma linha por etapa, por exemplo `cloud control-plane posture: N finding(s), M asset(s) (...)`. Abra `assets/cloud-tenant-posture.json`: uma entrada em `errors` para um provedor significa que essa parte não foi avaliada (CLI ausente, falha de login ou tempo esgotado), o que não é o mesmo que "nenhum problema". Diga isso no relatório. Os achados de nuvem são escritos com o status `candidate` e a confiança `confirmed (credentialed read-only)`: a API do provedor informou a condição, mas uma pessoa ainda a confirma na triagem antes de contar como achado confirmado. Tudo o que for deduzido também fica como `candidate`. Os resultados marcados como sintéticos por `--demo-mode` (apenas achados e ativos F-CPOST, não F-CLOUD) são filtrados dos relatórios reais, embora venham da conta de nuvem real.

**Limites, com honestidade.** Os executores padrão da CLI não foram testados contra uma conta de nuvem real; as regras são testadas com respostas gravadas dos provedores. A verificação da AWS precisa de variáveis de ambiente com chaves (um perfil ou um login SSO por si só não passa na verificação de credenciais). Os comandos do Azure usam a sessão já iniciada da própria CLI `az`, por isso faça primeiro o login do `az` com a identidade somente leitura. O Google Cloud recebe apenas uma sonda básica do projeto (ainda não há coletor detalhado), por isso revise o GCP com o seu Security Command Center nativo. Os resultados têm limites (por exemplo 200 achados do Security Hub, 500 recursos), por isso ambientes muito grandes precisam também do serviço de postura nativo.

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
