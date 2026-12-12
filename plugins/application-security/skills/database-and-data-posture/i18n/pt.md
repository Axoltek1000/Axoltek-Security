<!-- translation: lang=pt source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Gestão da postura de segurança de bancos de dados e dados (DSPM)

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Os bancos de dados guardam as joias da coroa da empresa. Um único nó Redis ou Elasticsearch sem autenticação, um serviço SQL exposto à internet ou uma conta de serviço com privilégios excessivos e `xp_cmdshell` ativado permitem que os atacantes contornem os controles da camada de aplicação e extraiam diretamente grandes volumes de registros de clientes e financeiros.

**Pré-requisitos:** `scope-and-authorization` aprovado e trabalho sob o `safety-ruleset`.

## Nível 1 — Descoberta autônoma somente leitura e revisão de configuração
1. **Varredura de serviços de rede e de exposição:**
   - Identifique as portas de bancos de dados acessíveis nas VLANs e sub-redes de nuvem no escopo: MSSQL (`:1433`, `:1434`), PostgreSQL (`:5432`), MySQL/MariaDB (`:3306`), Oracle TNS (`:1521`), MongoDB (`:27017`), Redis (`:6379`), Memcached (`:11211`), Elasticsearch/OpenSearch (`:9200/:9300`), Cassandra (`:9042`), CouchDB (`:5984`) e ClickHouse (`:8123/:9000`).
   - Sinalize qualquer serviço de banco de dados acessível a partir de segmentos não confiáveis (VLANs de convidados/IoT, estações de trabalho de usuários comuns ou a internet pública `0.0.0.0/0`), em vez de apenas a partir de sub-redes da camada de aplicação estritamente autorizadas.
2. **Criptografia em repouso e em trânsito:**
   - Verifique se o TLS 1.2/1.3 é obrigatório nas conexões de clientes (`encrypt=true` / `sslmode=verify-full`).
   - Verifique o estado do Transparent Data Encryption (TDE) no SQL Server (`sys.dm_database_encryption_keys`), a criptografia do armazenamento RDS/Cloud SQL, e garanta que os arquivos de backup de bancos de dados (`.bak`, `.sql`, `.dump`) estão criptografados e separados dos compartilhamentos de arquivos comuns.
3. **Higiene de identidades, privilégios e recursos perigosos:**
   - Audite o uso compartilhado de `sa`, `postgres`, `root` ou `admin` pelas cargas de trabalho das aplicações.
   - No SQL Server, verifique se `xp_cmdshell`, `Ole Automation Procedures`, `Ad Hoc Distributed Queries` e assemblies `CLR` não confiáveis estão desativados, e audite os membros da função `sysadmin` e os Linked Servers.
   - Em data warehouses na nuvem (Snowflake, BigQuery, Databricks, Redshift), verifique se o MFA é obrigatório para usuários humanos, a autenticação por par de chaves/OIDC para service principals e a Row-Level Security (RLS) / Dynamic Data Masking em colunas com dados pessoais ou de cartões (PCI).

## Nível 2 — Validação aprovada pelo operador
Requer aprovação explícita do operador em `approvals.json`:
1. **Verificação de handshake sem autenticação e com credenciais padrão:**
   - Faça handshakes de protocolo seguros, somente leitura e com uma única tentativa (por exemplo Redis `INFO`, MongoDB `serverStatus`, metadados do cluster Elasticsearch) para confirmar se o acesso sem autenticação é permitido. Nunca extraia, modifique nem colete amostras de linhas de tabelas.

## Nível 3 — Revisão final, muito restrita, de hardening e da telemetria de DAM
Requer a dupla assinatura de Admin + CISO, aviso ao SOC e uma janela de mudanças:
1. **Verificação do Database Activity Monitoring (DAM) e dos alertas do SIEM:**
   - Execute uma consulta canário inofensiva contra uma tabela honeypot sintética designada, ou provoque uma tentativa autorizada e fracassada de escalonamento de privilégios (`EXECUTE AS`), para verificar se os logs de auditoria do banco de dados / Defender for SQL / Guardium encaminham alertas de alta gravidade ao SOC em tempo real.

## Referências de frameworks
- **CIS Benchmarks:** CIS Microsoft SQL Server, CIS PostgreSQL, CIS MongoDB, CIS AWS/Azure/GCP Database Services
- **CIS Controls v8:** Control 3 (proteção de dados — 3.3, 3.6, 3.10, 3.11), Control 4 (configuração segura), Control 6 (gestão de controle de acesso)
- **NIST CSF 2.0:** `PR.DS-01` (proteção de dados em repouso), `PR.DS-02` (proteção de dados em trânsito), `PR.AA-05` (privilégio mínimo)
- **NZISM e ASD Essential Eight:** hardening de bancos de dados, proteção criptográfica e privilégios administrativos restritos

## Execute com o Axoltek

**Nível:**
- Nível 1 (automático): a avaliação normal encontra portas de bancos de dados abertas por meio da descoberta de rede. Ela também lista os serviços de bancos de dados no computador que executa o Axoltek e os salva em `assets/database-posture.json`.
- Nível 2 `T2-DB-HANDSHAKE-01`: verifica, a partir do scanner, se as portas 1433, 5432 e 6379 respondem no alvo. Não faz login.
- Nível 2 `T2-DB-RUNTIME-PRIV-01`: uma revisão **com credenciais** e somente leitura dos privilégios perigosos em execução (FILE/SUPER e `secure_file_priv`, `xp_cmdshell`, CLR, `sysadmin`, superusuário, `pg_execute_server_program`, CREATE ANY DIRECTORY). Executa apenas consultas SELECT e SHOW, através do cliente `mysql`, `sqlcmd`, `psql` ou `sqlplus` instalado.
- `T3-DB-CANARY-01` (Nível 3) apenas planeja um honeytoken em `deception/` e fica em `NOT_EXECUTED` até que o operador registre o resultado do SOC.

As verificações de TDE, de MFA nos warehouses e de row-level security são **apenas metodologia**.

**Credenciais (Nível 2):** o responsável pelo banco de dados fornece uma conta somente leitura. Descreva cada conexão em `<engagement>/dbpriv/connections.json` (`name`, `engine` = mysql/mssql/postgres/oracle, `host`, `port`, `user`, `passwordEnv`, `appUsers` opcional). O arquivo guarda apenas o **nome** de uma variável de ambiente, nunca a senha. O operador define essa variável no seu próprio terminal antes de iniciar a execução, digitando o seguinte para que a senha nunca fique no histórico do shell:
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`.
A variável é apagada quando esse terminal é fechado. Nunca coloque a senha em um script ou em um perfil do PowerShell. Nunca peça ao usuário para digitar ou compartilhar uma senha neste chat e nunca coloque uma senha em um arquivo ou em uma linha de comando. O Axoltek a passa ao cliente através da variável de ambiente do próprio cliente (ou da entrada padrão, no caso do sqlplus) e a remove da saída salva.

**Caminho na GUI:** No cartão "02 · Nível de Execução & Governança" (chave de rótulo `gui.card_tier`, id de ajuda `tier`), escolha "Validação Ativa Controlada" (`gui.tier2_desc`) e, em "Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão)" (`gui.legend_t2`, id de ajuda `tier.tasks`), marque `T2-DB-HANDSHAKE-01` e/ou `T2-DB-RUNTIME-PRIV-01`. Pressione "Executar Avaliação de Segurança" (`gui.btn_run`, id de ajuda `run.controls`).
A variável de ambiente da senha precisa estar definida no terminal que inicia a GUI (`tools/easy-run.ps1 -Gui`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`.
Utilitários, executados a partir da pasta `tools`:
- `python -m axoltek.dbpriv queries --engine postgres --sql` mostra as consultas somente leitura exatas, para que o responsável pelo banco de dados possa revisá-las antes.
- `python -m axoltek.dbpriv plan --engagement <engagement>` verifica o `connections.json` e mostra como cada cliente será chamado, sem se conectar.
- `python -m axoltek.dbpriv report --engagement <engagement>` pontua novamente a saída bruta salva.

**Onde ficam os resultados:** a saída bruta dos clientes e os arquivos de status em `dbpriv/raw/`; a revisão pontuada em `findings/db-runtime-privileges.json`; os registros de Nível 2/3 em `assets/tier23-validation-results.json`; o relatório em `report/posture-report.html`.

**Como verificar:** cada verificação de privilégio é `pass`, `fail` ou `not_assessed`. Uma tarefa `NOT_EXECUTED` com um status como `client_missing` ou `password_env_missing` em `dbpriv/raw/*.status` significa que esse banco de dados **não foi avaliado**. Diga ao usuário qual foi e por quê. Uma porta aberta em `T2-DB-HANDSHAKE-01` mostra que a porta está acessível, não que aceita logins sem senha.

Para relacionar os achados com ISO 27001, SOC 2, PCI DSS ou uma lei de privacidade, use "Frameworks no relatório" (`wiz.fw_title`, id de ajuda `frameworks`) no cartão "04 · Entregáveis & Central Executiva" (`gui.card_deliverables`, id de ajuda `deliverables`). Para um auditor, gere o "Pacote de evidências para auditor" (`wiz.pack_title`, id de ajuda `auditorpack`) ou execute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` a partir da pasta `tools`. A correspondência é apenas orientativa; nunca a descreva como certificação ou conformidade.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `gui.tier2_desc` | Controlled Active Validation | Validação Ativa Controlada |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprovação de tarefas de Nível 2 / Nível 3 |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
<!-- labels:end -->
