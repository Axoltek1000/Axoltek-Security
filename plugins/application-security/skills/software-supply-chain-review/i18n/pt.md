<!-- translation: lang=pt source=plugins/application-security/skills/software-supply-chain-review/SKILL.md source-sha256=1386717a8f78 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisão da cadeia de suprimentos de software

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

A maior parte do código que a organização executa foi escrita por outras pessoas. O Log4Shell mostrou como uma única dependência transitiva escondida se torna um risco sistêmico em todos os serviços que a incluem. Esta skill inventaria aquilo de que as aplicações da organização realmente dependem, compara esses componentes com vulnerabilidades conhecidas e revisa como o software é construído — para que uma dependência comprometida ou sem correção seja encontrada antes de ser explorada. É uma análise somente leitura.

**Pré-requisitos:** escopo aprovado, repositórios/artefatos/sistemas de build no escopo listados em `engagement/scope.md` e trabalho sob o `safety-ruleset`. Gerar SBOMs, cruzar CVE e revisar a configuração dos pipelines são atividades somente leitura e de Nível 1. Não há nenhuma etapa intrusiva aqui; qualquer coisa que modifique um build ou explore um componente está fora do escopo desta skill (Nível 2/3 em outras skills).

## Montar o inventário

1. **Gere um SBOM.** Produza uma lista de materiais CycloneDX ou SPDX por aplicação/imagem, para ter uma lista completa de componentes — diretos e transitivos — com versões e licenças. Não é possível avaliar o que não foi inventariado.
2. **Cruze com vulnerabilidades conhecidas.** Compare o SBOM com bancos de dados de vulnerabilidade para destacar componentes com CVE publicados. Priorize pelo CISA KEV, pela acessibilidade do código e pela exposição — não pelo CVSS bruto.
3. **Rastreie a profundidade transitiva.** A dependência mais arriscada costuma ser uma que os desenvolvedores nunca escolheram diretamente. Mapeie a árvore de dependências para que um componente do tipo Log4j incluído três níveis abaixo fique visível e possa ser atribuído.
4. **Sinalize componentes pouco saudáveis.** Pacotes desatualizados, sem manutenção, abandonados ou com um único mantenedor, e nomes parecidos com typosquatting, são risco de cadeia de suprimentos mesmo sem um CVE atual.

## Revisar a integridade do build e do pipeline

Em nível de revisão, avalie a proveniência em relação ao SLSA: existe um processo de build verificável, os artefatos são produzidos por um pipeline confiável e resistente a adulteração, as dependências estão fixadas e com integridade verificada, e cada artefato pode ser rastreado até a sua origem? Anote o nível SLSA atual e o que falta para o seguinte.

## Ferramentas (executadas pela equipe, exemplos)

Syft (gera SBOMs CycloneDX/SPDX), Grype e OWASP Dependency-Check (cruzam componentes vulneráveis conhecidos), Trivy (SBOM + vulnerabilidades + configuração) e OWASP Dependency-Track (monitoramento contínuo de SBOM). Registre a ferramenta, a versão e a data do feed de avisos. Tudo somente leitura.

## Registrar os achados

Escreva cada um em `engagement/findings/` no esquema do `risk-scoring`: o quê (componente + versão), onde (qual aplicação/imagem/serviço, direto ou transitivo), evidência (ID do CVE e caminho do SBOM, ou estado de manutenção), impacto no negócio, correção (atualizar para a versão corrigida, substituir o pacote abandonado, fixar e verificar) e referências de frameworks — níveis de build do SLSA, orientações de elementos mínimos de SBOM da NTIA/EO 14028, CIS Controls v8 (16 Application Software Security, 2 Software Asset Inventory), NZISM, NIST CSF 2.0. Elimine duplicados pela causa raiz; um componente vulnerável em 12 serviços é um achado com uma contagem de afetados.

## Salvaguardas

- Apenas análise somente leitura — inventarie e avalie, nunca modifique um build nem atualize no próprio local para "provar" uma correção.
- Os SBOMs listam componentes; trate qualquer segredo embutido encontrado como assunto de `secrets-and-exposure-scanning` e mascare-o.
- Registre os artefatos analisados em `activity-log.md`. Obtenha o escopo de `asset-discovery`, coordene os problemas de imagens/execução com `container-and-kubernetes-security`, pontue com `risk-scoring`, informe ao `engagement-orchestrator` e instale ferramentas com `tool-installer`.

## Execute com o Axoltek

**Nível:** Nível 1. O OSV-Scanner e o Trivy são executados através do guard contra pastas e imagens locais no escopo; nada é enviado a um sistema de build. A geração de SBOM com o Syft, o cruzamento com o Grype e o Dependency-Track são **apenas metodologia**: o Axoltek os lista no cartão "Ferramentas de Segurança", mas não os executa nem lê os seus resultados. A revisão de proveniência SLSA é apenas metodologia.

**Caminho na GUI:** ainda não há cartão próprio. O cartão "Ferramentas de Segurança" (`gui.card_tools`, id de ajuda `tools`) mostra se o OSV-Scanner, o Trivy, o Syft e o Grype estão instalados. Execute as análises com a CLI abaixo e diga ao usuário que, por enquanto, esta parte só existe na linha de comando.

**CLI:** liste as pastas em `inScopePaths` no `scope.json` (e as imagens em `inScopeImages`) e depois:
- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (ou `-ToolArgs image`, ou `-ToolArgs sbom` para um arquivo SBOM existente).

**Onde ficam os resultados:** o JSON em `evidence/defensive/osv-scanner/` e `evidence/defensive/trivy/`; os achados em `findings/`; o relatório em `report/posture-report.html`. Depois de adicionar evidências, gere novamente os achados e o relatório: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` e depois `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre os resultados das ferramentas executadas pelo guard (limitação conhecida).** O guard salva o JSON de cada ferramenta em `evidence/defensive/<tool>/`, mas `tools/ConvertTo-Findings.ps1` atualmente só lê o JSON de ferramentas na raiz de `evidence/`, e apenas quando o nome do arquivo contém o nome da ferramenta (por exemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Até que isso seja corrigido, copie o arquivo um nível acima, mantenha o nome da ferramenta no nome do arquivo e depois gere novamente os achados e o relatório. Informe o usuário de que fez isso; não o oculte. Copie, não mova. O original em `evidence/defensive/<tool>/` continua a ser a evidência registrada no manifesto. Anote a cópia, com o seu SHA-256 (`Get-FileHash`), em `activity-log.md`.

**Como verificar:** o OSV-Scanner gera um achado por aviso (os 30 mais graves por arquivo); o Trivy transforma as vulnerabilidades Critical e High em achados e lista as restantes como uma nota de cobertura. Ambos começam como `candidate`, porque cruzam versões declaradas, e não código efetivamente acessível. Não os confunda com as verificações de hosts com login do Axoltek, que podem marcar uma atualização do sistema operacional faltante como confirmada (consulte `vulnerability-content-and-correlation` em network-assessment). Os achados de dependências desta skill nunca são "confirmados" por si só.

Para relacionar os achados com ISO 27001, SOC 2, PCI DSS ou uma lei de privacidade, use "Frameworks no relatório" (`wiz.fw_title`, id de ajuda `frameworks`) no cartão "04 · Entregáveis & Central Executiva" (`gui.card_deliverables`, id de ajuda `deliverables`). Para um auditor, gere o "Pacote de evidências para auditor" (`wiz.pack_title`, id de ajuda `auditorpack`) ou execute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` a partir da pasta `tools`. A correspondência é apenas orientativa; nunca a descreva como certificação ou conformidade.

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tools` | Security Tools | Ferramentas de Segurança |
| `wiz.fw_title` | Frameworks in the report | Frameworks no relatório |
| `help.frameworks.title` | Frameworks in the report | Frameworks no relatório |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregáveis & Central Executiva |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregáveis (relatórios) |
| `wiz.pack_title` | Findings pack for an auditor | Pacote de achados para auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacote de evidências para auditor |
<!-- labels:end -->
