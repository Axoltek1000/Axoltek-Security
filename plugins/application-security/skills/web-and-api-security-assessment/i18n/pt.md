<!-- translation: lang=pt source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Avaliação de segurança web e de APIs

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

As aplicações web e as APIs são a superfície de ataque mais exposta da organização e, para uma organização de dados e geoespacial, as APIs *são* o produto — endpoints de dados em massa, serviços de mapas/tiles e feeds de integração trazem mais risco do que qualquer interface isolada. Esta skill testa as aplicações e os serviços próprios contra as classes de ataque que os atacantes realmente usam e depois entrega cada falha à correção. São testes internos e autorizados, não invasões oportunistas.

**Pré-requisitos:** escopo aprovado, aplicações/APIs no escopo e os seus ambientes (de preferência teste/homologação que espelhe a produção) listados em `engagement/scope.md`, e trabalho sob o `safety-ruleset`. A revisão passiva, o spidering, a inspeção de TLS e o DAST em modo seguro são Nível 1. Fuzzing/injeção ativos contra aplicações em produção são Nível 2 (aprovação humana) — prefira provas não destrutivas e somente leitura; nunca envie payloads destrutivos e nunca exfiltre dados. DoS e ações destrutivas são proibidos em todos os níveis.

## Planejar a avaliação

1. **Mapeie primeiro.** Siga o OWASP WSTG: enumere endpoints, métodos, parâmetros, fluxos de autenticação e funções. Para APIs, obtenha a especificação OpenAPI/Swagger e o esquema GraphQL; os endpoints não testados são os que acabam sendo invadidos.
2. **Teste com e sem autenticação.** Teste sem autenticação para ver o que um atacante anônimo alcança e depois com autenticação, usando contas de teste com privilégio mínimo em várias funções, para expor falhas de controle de acesso (um usuário com poucos privilégios chegando a dados de privilégio elevado).
3. **Cubra os Top 10.** OWASP Top 10 — injeção, controle de acesso quebrado, configuração de segurança incorreta, SSRF, falhas criptográficas. OWASP API Security Top 10 — especialmente BOLA/autorização quebrada em nível de objeto (troque um ID de objeto e confirme se é devolvido o registro de outro cliente), autenticação quebrada e autorização quebrada em nível de propriedade do objeto.
4. **Verifique o TLS e a lógica de negócio.** Valide as versões de TLS, as cifras, a cadeia de certificados e o HSTS. Depois teste as falhas de lógica que as ferramentas não detectam: contorno de fluxos, atribuição em massa, abuso de limites de taxa e de cotas em endpoints de exportação de dados.

## Ferramentas (executadas pela equipe, exemplos)

OWASP ZAP (spider + análise ativa em modo seguro), Nikto (configurações incorretas do servidor), nuclei (verificações por templates) e testssl.sh (postura de TLS). O Burp Suite é comercial — verifique o licenciamento antes de depender dele. Registre a ferramenta, a versão e a data das regras/templates para o relatório. Elimine o ruído; a saída dos scanners é uma lista de pistas, não de achados.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (endpoint/host mascarado), evidência (trecho de requisição/resposta com os dados sensíveis mascarados, mais a sua nota de validação), impacto no negócio, correção (controle específico — consultas parametrizadas, verificação de autorização por objeto, alteração de cabeçalho/configuração) e referências de frameworks — IDs do OWASP Top 10 e do API Security Top 10, IDs de teste do OWASP WSTG, CIS Controls v8 (16 Application Software Security), NZISM, NIST CSF 2.0. Elimine duplicados pela causa raiz; marque os resultados não verificados como `candidate` (plausível) até serem confirmados.

## Salvaguardas

- Injeção/fuzzing ativos são Nível 2 — pare para pedir aprovação, prefira teste/homologação e prove em modo somente leitura (obtenha um registro, não altere nem despeje a tabela).
- Nunca envie payloads destrutivos (DROP, DELETE em massa, XSS armazenado contra usuários reais) e nunca exfiltre dados para demonstrar um achado (proibido).
- Fique atento à degradação; recue se uma aplicação tiver dificuldades. Registre cada sessão de teste em `activity-log.md`.
- Obtenha o escopo de `asset-discovery`, coordene os problemas de infraestrutura com `vulnerability-scanning`, pontue com `risk-scoring`, informe ao `engagement-orchestrator` e instale ferramentas com `tool-installer`.

## Execute com o Axoltek

**Nível:** a verificação web integrada é uma análise de exposição com o nuclei de cada host no escopo que responde em uma porta web ou TLS. Por padrão é Nível 1 e é executada automaticamente, com o guard sempre removendo as tags de template `dos`, `intrusive`, `fuzz` e `brute` e recusando templates que enviam payloads de exploração. Em vez disso, o runner pode colocá-la na fila como Nível 2 (`-NucleiTier 2` em `tools/runner/run-engagement.ps1`), uma tarefa `T2-NUCLEI-<host>` por host, que só é executada depois de uma pessoa aprová-la. `T2-APPSEC-SCAN-01` é uma tarefa de resumo de Nível 2: conta o que o nuclei encontrou. Não executa ZAP, Nikto nem testes autenticados. O DAST autenticado, os testes de lógica de negócio e as verificações BOLA/IDOR são **apenas metodologia**; o Axoltek não tem automação integrada para eles.

**Caminho na GUI:** preencha o cartão "01 · Escopo & Engajamento" (`gui.card_scope`, id de ajuda `scope`) e pressione "Executar Avaliação de Segurança" (`gui.btn_run`, id de ajuda `run.controls`). A análise web de Nível 1 é executada como parte da avaliação normal. Para a tarefa de resumo de Nível 2: No cartão "02 · Nível de Execução & Governança" (chave de rótulo `gui.card_tier`, id de ajuda `tier`), escolha "Validação Ativa Controlada" (`gui.tier2_desc`) e, em "Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão)" (`gui.legend_t2`, id de ajuda `tier.tasks`), marque `T2-APPSEC-SCAN-01`. Pressione "Executar Avaliação de Segurança" (`gui.btn_run`, id de ajuda `run.controls`).

**CLI:** `tools/easy-run.ps1` executa a mesma avaliação. Para o Nível 2, adicione `-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`.
A postura de TLS pode ser verificada através do guard (Nível 1):
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`.
Adicionar `--phone-out` eleva a verificação ao Nível 2 (ela contacta servidores CRL/OCSP de terceiros). `-ToolArgs --phone-out` exige `-Tier 2 -TaskId <task id>` e uma aprovação para essa tarefa em `<engagement>/approvals.json`. Sem isso, o guard recusa a execução. Os alvos públicos (expostos à internet) precisam antes de um registro de propriedade (`tools/Test-Ownership.ps1`).

**Onde ficam os resultados:** a saída do nuclei em `evidence/nuclei_<host>.jsonl`; o JSON do testssl.sh em `evidence/defensive/testssl.sh/`; os resultados de Nível 2 em `assets/tier23-validation-results.json`; os achados em `findings/`; o relatório em `report/posture-report.html`. Depois de adicionar evidências, gere novamente os achados e o relatório: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` e depois `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre os resultados das ferramentas executadas pelo guard (limitação conhecida).** O guard salva o JSON de cada ferramenta em `evidence/defensive/<tool>/`, mas `tools/ConvertTo-Findings.ps1` atualmente só lê o JSON de ferramentas na raiz de `evidence/`, e apenas quando o nome do arquivo contém o nome da ferramenta (por exemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Até que isso seja corrigido, copie o arquivo um nível acima, mantenha o nome da ferramenta no nome do arquivo e depois gere novamente os achados e o relatório. Informe o usuário de que fez isso; não o oculte. Copie, não mova. O original em `evidence/defensive/<tool>/` continua a ser a evidência registrada no manifesto. Anote a cópia, com o seu SHA-256 (`Get-FileHash`), em `activity-log.md`.

**Como verificar:** cada achado web no relatório indica o seu template do nuclei ou a verificação do testssl. Os resultados dos scanners começam como `candidate`; confirme cada um manualmente (uma requisição somente leitura) antes de chamá-lo de confirmado. Se nenhum host expôs uma porta web, o relatório diz que a análise web não foi executada. Isso significa "não avaliado", e não "seguro". Diga isso ao usuário.
Um resultado `CONTROL_VERIFIED` para `T2-APPSEC-SCAN-01` significa apenas que não foram encontradas linhas do nuclei em nenhum `evidence/nuclei_*.jsonl`. Ele mostra o mesmo resultado quando o nuclei nunca foi executado e conta o arquivo de todos os hosts, não apenas o do alvo. Antes de chamar um host de verificado, confirme que existe `evidence/nuclei_<host>.jsonl` para ele. Se não existir, informe o host como não avaliado.

Para relacionar os achados com ISO 27001, SOC 2, PCI DSS ou uma lei de privacidade, use "Frameworks no relatório" (`wiz.fw_title`, id de ajuda `frameworks`) no cartão "04 · Entregáveis & Central Executiva" (`gui.card_deliverables`, id de ajuda `deliverables`). Para um auditor, gere o "Pacote de evidências para auditor" (`wiz.pack_title`, id de ajuda `auditorpack`) ou execute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` a partir da pasta `tools`. A correspondência é apenas orientativa; nunca a descreva como certificação ou conformidade.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Escopo & Engajamento |
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nível de Execução & Governança |
| `help.tier.title` | 02 · Execution Tier | 02 · Nível de Execução |
| `gui.tier2_desc` | Controlled Active Validation | Validação Ativa Controlada |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprovação de tarefas de Nível 2 / Nível 3 |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
<!-- labels:end -->
