<!-- translation: lang=pt source=plugins/application-security/skills/secrets-and-exposure-scanning/SKILL.md source-sha256=fc4147f7ca04 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Busca de segredos e de exposições

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

Uma única chave da AWS ou senha de banco de dados enviada para o repositório pode anular todos os outros controles. Os segredos vazam para o histórico do git, para arquivos de configuração esquecidos, para logs de CI e para camadas de contêineres, e continuam lá muito depois de o arquivo visível ter sido "corrigido". Esta skill percorre os repositórios e armazenamentos da própria organização para encontrá-los, de modo que possam ser trocados antes que outra pessoa os use.

**Pré-requisitos:** escopo aprovado, repositórios/compartilhamentos/registries/sistemas de CI no escopo listados em `engagement/scope.md` e trabalho sob o `safety-ruleset`. Analisar código, compartilhamentos e imagens próprios é Nível 1 e autônomo. Validar que uma credencial encontrada está ativa (fazendo uma chamada autenticada com ela) é Nível 2 (aprovação humana). Usar uma credencial encontrada para acessar ou mover dados além de uma verificação mínima de atividade é proibido em todos os níveis.

## Analisar as fontes

1. **Analise o histórico, não apenas o HEAD.** Um segredo removido do arquivo atual continua no histórico do git e continua válido até ser trocado. Analise todo o histórico e todos os branches. Inclua compartilhamentos de arquivos, repositórios de configuração, IaC, variáveis e logs de CI/CD e imagens de contêineres.
2. **Dê prioridade aos segredos verificados em vez dos que apenas coincidem com um padrão.** Resultados por entropia e regex são ruidosos. Prefira ferramentas que verificam se um segredo está ativo, para classificar a exposição real à frente de valores expirados ou de exemplo.
3. **Classifique pelo alcance do dano.** Uma chave de nuvem de produção, uma conta de serviço do domínio ou uma chave de assinatura vale mais do que um token de desenvolvimento antigo. Anote a que o segredo dá acesso e se ainda é válido.

## Ferramentas (executadas pela equipe, exemplos)

TruffleHog (analisa o histórico e verifica credenciais ativas junto dos provedores), Gitleaks (detecção rápida por padrão + entropia em todo o histórico) e Trivy no modo de segredos (repositórios, sistemas de arquivos e imagens de contêineres). Registre a ferramenta, a versão e a data do conjunto de regras. Passe os achados de imagens para `container-and-kubernetes-security`.

## Tratamento dos segredos encontrados

Conforme o `safety-ruleset`: mascare todos os segredos em notas e relatórios (por exemplo `AKIA****`, apenas os quatro últimos caracteres), nunca cole um segredo completo em lugar nenhum e prove um achado pela localização e pelo tipo, e não pelo valor. Confirmar que está ativo é Nível 2 e deve ser mínimo — uma chamada autenticada de metadados/identidade, nada mais. Escale imediatamente qualquer chave de produção ativa e válida para o responsável pelo engajamento, para troca por um canal separado; não espere pelo relatório.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê (tipo de segredo, mascarado), onde (repositório + caminho + commit, ou compartilhamento/imagem), evidência (nome do detector, verificado/não verificado, correspondência mascarada), impacto no negócio (o que ele desbloqueia), correção (primeiro trocar a credencial, depois limpar o histórico e movê-la para um gerenciador de segredos) e referências de frameworks — CIS Controls v8 (3 Data Protection, 5 Account Management, 6 Access Control), gestão de chaves/credenciais do NZISM, NIST CSF 2.0 Protect. Elimine duplicados pela causa raiz; uma chave trocada só é encerrada depois de invalidada.

## Salvaguardas

- A correção é a troca, não a exclusão — remover o arquivo deixa intactos o histórico e o acesso ativo.
- Nunca guarde, cole ou transmita um segredo ativo em texto simples; mascare-o em todos os artefatos. A validação de atividade é Nível 2; qualquer coisa além disso é proibida.
- Registre cada fonte analisada em `activity-log.md`. Obtenha o escopo de `asset-discovery`, pontue com `risk-scoring`, informe ao `engagement-orchestrator` e instale ferramentas com `tool-installer`.

## Execute com o Axoltek

**Nível:** analisar pastas e repositórios no escopo com gitleaks, trufflehog ou Trivy (modo de segredos) é Nível 1, através do guard. O guard desativa a verificação de segredos ativos adicionando `--no-verification` ao trufflehog. Verificar se um segredo encontrado ainda está ativo exige as três coisas: Nível 2, `liveSecretVerification.enabled = true` no `scope.json` e uma aprovação vinculada ao comando exato. Nunca peça ao usuário para digitar ou compartilhar um segredo ou uma senha neste chat. Informe apenas o valor mascarado e onde ele foi encontrado.

**Caminho na GUI:** ainda não há cartão na GUI para a busca de segredos. A GUI executa apenas a avaliação normal ("Executar Avaliação de Segurança", `gui.btn_run`, id de ajuda `run.controls`). Use a CLI abaixo e diga claramente ao usuário que, por enquanto, esta parte só existe na linha de comando.

**CLI:** liste as pastas que pode analisar no `scope.json` em `inScopePaths` (apenas caminhos locais; URLs e compartilhamentos de rede são recusados). Depois execute através do guard:
- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (o guard adiciona `--redact` e a saída em JSON).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (o trufflehog escreve linhas JSON no console, por isso `-OutputFile` as coloca onde a etapa de achados as lê; o guard apaga os campos de segredo `Raw` e `RawV2`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json` para arquivos, ou `-ToolArgs image` com uma imagem listada em `inScopeImages`.

**Onde ficam os resultados:** o JSON do gitleaks e do Trivy em `evidence/defensive/<tool>/`; o arquivo do trufflehog onde `-OutputFile` indicar; cada execução fica registrada em `activity-log.md` e no `evidence/evidence-manifest.jsonl` encadeado por hash. Os achados registram apenas a regra ou o detector, o arquivo e a linha. O valor do segredo nunca é salvo. Depois de adicionar evidências, gere novamente os achados e o relatório: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` e depois `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre os resultados das ferramentas executadas pelo guard (limitação conhecida).** O guard salva o JSON de cada ferramenta em `evidence/defensive/<tool>/`, mas `tools/ConvertTo-Findings.ps1` atualmente só lê o JSON de ferramentas na raiz de `evidence/`, e apenas quando o nome do arquivo contém o nome da ferramenta (por exemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Até que isso seja corrigido, copie o arquivo um nível acima, mantenha o nome da ferramenta no nome do arquivo e depois gere novamente os achados e o relatório. Informe o usuário de que fez isso; não o oculte. Copie, não mova. O original em `evidence/defensive/<tool>/` continua a ser a evidência registrada no manifesto. Anote a cópia, com o seu SHA-256 (`Get-FileHash`), em `activity-log.md`.

**Como verificar:** cada achado de segredo indica a ferramenta, a regra e a localização, e diz se a ferramenta o informou como ativo. Um achado continua aberto até que a credencial tenha sido trocada e o valor antigo deixe de funcionar; apagar o arquivo não é uma correção. Escale imediatamente qualquer credencial de produção ativa para o responsável pelo engajamento, fora do relatório.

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
