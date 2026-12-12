<!-- translation: lang=pt source=plugins/application-security/skills/cicd-and-iac-security-review/SKILL.md source-sha256=129b9f7eea06 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão de segurança de pipelines CI/CD, IaC e ambientes de desenvolvimento

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Os atacantes modernos miram os pipelines de engenharia e as estações de trabalho dos desenvolvedores, porque uma única GitHub Action comprometida, o envenenamento de um arquivo de estado do Terraform ou um token de `.kube/config` roubado dão controle administrativo total sobre a infraestrutura de nuvem de produção.

**Pré-requisitos:** `scope-and-authorization` aprovado e trabalho sob o `safety-ruleset`.

## Nível 1 — Auditoria autônoma somente leitura de pipelines, IaC e estações de trabalho
1. **Postura dos fluxos de trabalho e pipelines CI/CD (OWASP CI/CD Top 10):**
   - Revise as definições `.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml` e `Jenkinsfile`.
   - Sinalize fluxos `pull_request_target` que fazem checkout de código não confiável de forks (`actions/checkout` com a referência head do PR) ou que passam entradas não confiáveis diretamente para blocos de shell `run:` (injeção de comandos).
   - Sinalize GitHub Actions de terceiros fixadas em tags mutáveis (`@main`, `@v3`) em vez de SHAs de commit imutáveis completos de 40 caracteres.
   - Verifique se os blocos `permissions:` dos fluxos aplicam o privilégio mínimo (`contents: read` por padrão, em vez de um `GITHUB_TOKEN` com escrita total).
   - Audite os runners auto-hospedados: sinalize runners auto-hospedados persistentes compartilhados entre repositórios públicos e privados.
2. **Postura estática da infraestrutura como código (IaC) (`trivy config` / `checkov` / `semgrep`):**
   - Analise Terraform (`.tf`), Bicep, ARM, CloudFormation, Dockerfile e manifestos YAML de Kubernetes em busca de buckets de armazenamento públicos, políticas IAM curinga, discos sem criptografia, network policies ausentes e contêineres executados como `root` (`privileged: true`).
   - Verifique se os backends de estado do Terraform (`terraform.tfstate`) ficam em armazenamento remoto criptografado com bloqueio de estado, e se nunca são enviados ao Git nem podem ser lidos pelos desenvolvedores em geral.
3. **Higiene de credenciais nas estações dos desenvolvedores:**
   - Audite a postura do ambiente local de desenvolvimento (verificação de metadados somente leitura): detecte credenciais em texto simples salvas em `~/.aws/credentials`, `~/.azure/`, `~/.config/gcloud/`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, arquivos `.env` ou chaves privadas SSH sem criptografia (`id_rsa`, `id_ed25519` sem frase secreta).

## Nível 2 — Validação de pipelines aprovada pelo operador
Requer aprovação explícita do operador em `approvals.json`:
1. **Verificação da proteção de branches e do mascaramento de segredos:**
   - Consulte as configurações do repositório pela API (token somente leitura) para verificar se os branches de implantação em produção exigem revisões de pull request, commits assinados, verificações de status e portões de aprovação de ambiente.

## Nível 3 — Verificação, muito restrita, da telemetria de pipelines e de canários
Requer a dupla assinatura de Admin + CISO, aviso ao SOC e uma janela de mudanças:
1. **Verificação de segredos canário e honeytokens de CI/CD:**
   - Provoque uma leitura inofensiva de um token canário em um fluxo de teste isolado para verificar se os alertas de SIEM/GitGuardian/Defender disparam dentro do SLA.

## Referências de frameworks
- **OWASP Top 10 CI/CD Security Risks:** CICD-SEC-1 (controle de fluxo insuficiente), CICD-SEC-2 (gestão de identidades e acessos inadequada), CICD-SEC-4 (execução de pipeline envenenado, PPE), CICD-SEC-6 (higiene de credenciais insuficiente), CICD-SEC-8 (uso não governado de serviços de terceiros)
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 e NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## Execute com o Axoltek

**Nível:** Nível 1 para a leitura estática. Há duas partes automatizadas:
1. O analisador de configurações de agentes de IA lê os repositórios em busca de ajustes arriscados de agentes e editores (por exemplo `.claude/settings*.json`, configurações MCP, `.vscode/tasks.json`, `.github/copilot*`, arquivos devcontainer e compose). Ele apenas analisa arquivos e nunca executa nada do que lê.
2. O modo `config` do Trivy verifica Terraform, CloudFormation, Dockerfiles, YAML de Kubernetes e Helm através do guard.

A revisão de fluxos de trabalho (`pull_request_target`, actions não fixadas, `permissions:`), Checkov, Semgrep e as verificações de proteção de branches são **apenas metodologia**. `T2-APPSEC-SCAN-01` informa os resultados web do nuclei; não revisa pipelines. `T3-APPSEC-CANARY-01` apenas planeja um honeytoken em `deception/`. Ele fica em `NOT_EXECUTED` até que o operador o coloque e registre o resultado do SOC.

**Caminho na GUI:** ainda não há cartão para análises de repositórios. A análise de configurações de agentes é executada durante uma avaliação normal ("Executar Avaliação de Segurança", `gui.btn_run`, id de ajuda `run.controls`) quando o `scope.json` lista pastas em `aiConfigScan.paths` ou quando este computador está no escopo. A análise lê as pastas listadas em `aiConfigScan.paths`. Ela também lê as configurações de agentes por usuário deste computador quando `aiConfigScan.userProfile` é `true` ou, se esse ajuste não existir, sempre que este computador estiver no escopo. Defina `aiConfigScan.userProfile` como `false` para ignorá-las. Nos outros casos, use a CLI.

**CLI** (execute o Python a partir da pasta `tools`):
- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>` (repita `--path` para cada repositório; adicione `--user-profile` para ler também as configurações de agentes por usuário deste computador).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (pasta listada em `inScopePaths`).

**Onde ficam os resultados:** `findings/ai-config-scan.json` para a análise de configurações de agentes (as credenciais em texto simples aparecem apenas como nome da chave e uma impressão digital curta); o JSON do Trivy em `evidence/defensive/trivy/`; o relatório em `report/posture-report.html`. Depois de adicionar evidências, gere novamente os achados e o relatório: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` e depois `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre os resultados das ferramentas executadas pelo guard (limitação conhecida).** O guard salva o JSON de cada ferramenta em `evidence/defensive/<tool>/`, mas `tools/ConvertTo-Findings.ps1` atualmente só lê o JSON de ferramentas na raiz de `evidence/`, e apenas quando o nome do arquivo contém o nome da ferramenta (por exemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Até que isso seja corrigido, copie o arquivo um nível acima, mantenha o nome da ferramenta no nome do arquivo e depois gere novamente os achados e o relatório. Informe o usuário de que fez isso; não o oculte. Copie, não mova. O original em `evidence/defensive/<tool>/` continua a ser a evidência registrada no manifesto. Anote a cópia, com o seu SHA-256 (`Get-FileHash`), em `activity-log.md`.

**Como verificar:** abra `findings/ai-config-scan.json`. Cada item indica o caminho, o problema e uma linha curta de evidência mascarada. Uma pasta que não estava na lista não foi analisada, e o log da execução diz "not assessed" (não avaliado). Transmita isso em vez de sugerir uma cobertura completa.

Para relacionar os achados com ISO 27001, SOC 2, PCI DSS ou uma lei de privacidade, use "Frameworks no relatório" (`wiz.fw_title`, id de ajuda `frameworks`) no cartão "04 · Entregáveis & Central Executiva" (`gui.card_deliverables`, id de ajuda `deliverables`). Para um auditor, gere o "Pacote de evidências para auditor" (`wiz.pack_title`, id de ajuda `auditorpack`) ou execute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` a partir da pasta `tools`. A correspondência é apenas orientativa; nunca a descreva como certificação ou conformidade.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Executar Avaliação de Segurança |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Executar, Parada de Emergência e Começar do Zero |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
<!-- labels:end -->
