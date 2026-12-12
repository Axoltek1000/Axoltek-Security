<!-- translation: lang=pt source=plugins/application-security/skills/container-and-kubernetes-security/SKILL.md source-sha256=e747d3bd4405 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Segurança de contêineres e Kubernetes

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

A revisão da postura de nuvem termina no plano de controle; a camada de contêineres e Kubernetes é onde as cargas de trabalho da organização realmente são executadas, e ela falha à sua maneira — um pod privilegiado, uma função RBAC curinga, uma rede de pods plana, um segredo embutido em uma imagem. Esta skill revisa as imagens e os clusters próprios em relação a benchmarks reconhecidos, para que essas falhas de execução apareçam antes que um atacante as use como ponto de passagem. É uma revisão somente leitura, não um ataque ao cluster.

**Pré-requisitos:** escopo aprovado, registries/clusters/namespaces no escopo listados em `engagement/scope.md` e trabalho sob o `safety-ruleset`. A revisão somente leitura por meio de uma conta de auditoria com privilégio mínimo (análise de imagens, `get`/`list` de objetos do cluster, verificações de benchmark) é Nível 1 e autônoma. Implantar uma carga de trabalho de teste, alterar um recurso ou explorar uma configuração incorreta é Nível 2 (aprovação humana). DoS, ações destrutivas e exfiltração de dados são proibidos em todos os níveis.

## Revisar as imagens

1. **Vulnerabilidades e configurações incorretas.** Analise as imagens em busca de CVE do sistema operacional e de bibliotecas e de más práticas — execução como root, digests não fixados, imagens base grandes demais, segredos embutidos. Passe a análise detalhada das dependências para `software-supply-chain-review`.
2. **IaC.** Revise Dockerfiles, manifestos Kubernetes e charts Helm como código: `securityContext` com privilégio mínimo, capabilities removidas, sistema de arquivos raiz somente leitura, limites de recursos.

## Revisar o cluster

1. **Privilégio mínimo no RBAC.** Enumere funções e vínculos em busca de verbos ou recursos curinga, uso excessivo de `cluster-admin` e contas de serviço com mais permissões do que precisam.
2. **Postura perigosa de pods.** Sinalize contêineres `privileged`, `hostPath`, `hostNetwork`/`hostPID` e allow-privilege-escalation; imponha as regras com Pod Security Standards / controle de admissão.
3. **Network policy.** Confirme que há negação padrão entre namespaces, em vez de uma rede de pods plana e totalmente acessível.
4. **Segredos e controle de admissão.** Verifique como os segredos são armazenados e montados (gerenciador de segredos externo vs Kubernetes Secrets simples), a criptografia do etcd e se um controlador de admissão (por exemplo OPA/Gatekeeper, Kyverno) impõe as políticas.

## Ferramentas (executadas pela equipe, somente leitura, exemplos)

Trivy (análise de imagens, IaC, Kubernetes, KBOM e segredos — substitui o kube-hunter, que foi descontinuado), kube-bench (verificações do CIS Kubernetes Benchmark) e Falco (detecção em execução, apenas como monitoramento). Registre a ferramenta, a versão e a versão do benchmark. Avalie em relação aos CIS Kubernetes e CIS Docker Benchmarks e ao NSA/CISA Kubernetes Hardening Guide.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê, onde (cluster/namespace/imagem mascarados), evidência (caminho do manifesto ou leitura via `kubectl`/API + qual verificação do benchmark falhou), impacto no negócio, correção (alteração específica de manifesto, RBAC ou política) e referências de frameworks — IDs de controle do CIS Kubernetes/Docker Benchmark, NSA/CISA Kubernetes Hardening Guide, CIS Controls v8 (4 Secure Configuration, 6 Access Control), NZISM, NIST CSF 2.0. Elimine duplicados pela causa raiz (uma imagem base ruim em 30 pods é um achado com uma contagem de afetados); marque os resultados não verificados como `candidate` (plausível) até serem confirmados.

## Salvaguardas

- Somente leitura por padrão — nunca implante um pod de prova, altere o RBAC ou explore uma configuração incorreta para demonstrar impacto; pare para o Nível 2 e prefira provas somente leitura.
- Nunca copie dados reais de um contêiner ou volume para provar exposição (proibido); descreva-a a partir da configuração.
- Mascare qualquer segredo encontrado e passe-o para `secrets-and-exposure-scanning`. Trate as credenciais de auditoria conforme o `safety-ruleset` e nunca as cole.
- Registre cada cluster/registry acessado em `activity-log.md`. Faça referência cruzada a `cloud-posture-review` para o plano de controle de nuvem ao redor, pontue com `risk-scoring`, informe ao `engagement-orchestrator` e instale ferramentas com `tool-installer`.

## Execute com o Axoltek

**Nível:** analisar imagens e pastas de IaC no escopo com o Trivy é Nível 1, através do guard. `T2-K8S-BENCH-01` é uma tarefa de Nível 2, mas ainda não executa nenhum benchmark: apenas anota se o kubescape ou o Trivy está instalado e registra `TOOL_MISSING` ou `NOT_EXECUTED`, nunca aprovado ou reprovado. kube-bench, as análises de cluster do kubescape, a revisão de RBAC e o Falco são, por enquanto, **apenas metodologia**. `T3-K8S-CANARY-01` (Nível 3) não tem sonda automática: o operador executa o teste aprovado e registra o resultado do SOC.

**Caminho na GUI:** para o registro de Nível 2: No cartão "02 · Nível de Execução & Governança" (chave de rótulo `gui.card_tier`, id de ajuda `tier`), escolha "Validação Ativa Controlada" (`gui.tier2_desc`) e, em "Tarefas de Nível 2 que você aprova (nenhuma é aprovada por padrão)" (`gui.legend_t2`, id de ajuda `tier.tasks`), marque `T2-K8S-BENCH-01`. Pressione "Executar Avaliação de Segurança" (`gui.btn_run`, id de ajuda `run.controls`). As análises de imagens e de IaC ainda não têm cartão; use a CLI abaixo.

**CLI:**
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (primeiro liste a imagem em `inScopeImages` no `scope.json`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json` para Dockerfiles, YAML de Kubernetes e charts Helm (pasta listada em `inScopePaths`).
- Nível 2: `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`.

**Onde ficam os resultados:** o JSON do Trivy em `evidence/defensive/trivy/`; os registros de Nível 2/3 em `assets/tier23-validation-results.json`; os achados em `findings/`; o relatório em `report/posture-report.html`. Depois de adicionar evidências, gere novamente os achados e o relatório: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` e depois `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre os resultados das ferramentas executadas pelo guard (limitação conhecida).** O guard salva o JSON de cada ferramenta em `evidence/defensive/<tool>/`, mas `tools/ConvertTo-Findings.ps1` atualmente só lê o JSON de ferramentas na raiz de `evidence/`, e apenas quando o nome do arquivo contém o nome da ferramenta (por exemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Até que isso seja corrigido, copie o arquivo um nível acima, mantenha o nome da ferramenta no nome do arquivo e depois gere novamente os achados e o relatório. Informe o usuário de que fez isso; não o oculte. Copie, não mova. O original em `evidence/defensive/<tool>/` continua a ser a evidência registrada no manifesto. Anote a cópia, com o seu SHA-256 (`Get-FileHash`), em `activity-log.md`.

**Como verificar:** os achados do Trivy mostram a imagem ou o arquivo e o ID da verificação. Um resultado `NOT_EXECUTED` ou `TOOL_MISSING` para `T2-K8S-BENCH-01` significa que o cluster **não foi avaliado**. Diga isso claramente e não apresente o cluster como protegido.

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
