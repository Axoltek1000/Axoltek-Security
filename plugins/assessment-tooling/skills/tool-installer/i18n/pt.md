<!-- translation: lang=pt source=plugins/assessment-tooling/skills/tool-installer/SKILL.md source-sha256=c18f91d172a1 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Instalador de ferramentas

> Tradução automática para português; revisão nativa pendente. A versão de referência é o `SKILL.md` em inglês. Comandos, opções, caminhos, nomes de arquivos e nomes de skills permanecem em inglês. O texto exato de cada rótulo da GUI citado aqui está na tabela "Rótulos da GUI" no final deste arquivo.

As skills do playbook indicam ferramentas específicas; esta skill as coloca na máquina do avaliador de forma reproduzível. É orientada por dados: `tools/tools.json` é o inventário único, e os scripts de instalação o leem, para que a lista de ferramentas e a lógica de instalação nunca se afastem uma da outra.

**Instale ferramentas apenas em uma máquina que o usuário controla e está autorizado a usar para avaliações.** Instalar ferramentas de segurança em um dispositivo corporativo pode, por si só, exigir aprovação e pode disparar o EDR — confirme antes de executar e prefira uma estação de trabalho dedicada às avaliações.

## O que é instalado automaticamente e o que não é

- **Instaláveis automaticamente:** todas as ferramentas marcadas com `cost: free` (código aberto ou gratuitas) que tenham um método de pacote disponível para o sistema operacional.
- **Nunca instaladas automaticamente:** ferramentas comerciais ou gratuitas com condições de uso (Nessus, Qualys, Rapid7, Burp Pro, PingCastle, Purple Knight). Em vez disso, o instalador mostra orientações e o URL — o próprio usuário as obtém com a licença adequada.

## Como executar

Sempre **listar primeiro, depois simular (dry-run) e só então instalar**, uma categoria de cada vez.

**Windows (PowerShell):**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # see everything
./install.ps1 -Category core -DryRun       # preview exact commands
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # preview the full set
```

**Linux / macOS (bash, precisa do jq):**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

O instalador detecta automaticamente os gerenciadores de pacotes (winget/scoop/choco/pipx/módulos do PowerShell/go no Windows; apt/brew/pipx/snap no Linux/macOS) e escolhe o primeiro disponível. Se nenhum existir, diz ao usuário para instalar um (scoop ou chocolatey no Windows) e executar de novo — nunca termina em silêncio sem fazer nada.

## Categorias (correspondem às frentes de trabalho da avaliação)

`core` (nmap + base) · `recon` · `vuln` · `web` · `cloud` · `container` · `identity` · `wireless` · `cred` · `phishing` · `emulation` · `detection` · `hardening` · `secrets` · `supplychain` · `dfir`. Use `all` para o conjunto gratuito completo.

Instale apenas as categorias de que o escopo do engajamento realmente precisa — não coloque ferramentas de quebra de credenciais ou de phishing em uma máquina que não as vai usar.

## Salvaguardas

- **Simulação (dry-run) por padrão** em caso de dúvida. Mostre os comandos ao usuário antes de executar qualquer instalação; as instalações alteram o sistema dele.
- Algumas ferramentas são, por natureza, de **Nível 2** (Hashcat, Gophish, CALDERA, aircrack-ng); instalá-las não é problema, mas *usá-las* contra o ambiente continua controlado pelo `safety-ruleset` e exige aprovação.
- Verifique os IDs de pacote e as assinaturas de tudo o que for sensível; o manifesto marca com uma nota as entradas que precisam de download manual (BloodHound, Gophish, Velociraptor) — obtenha-as da versão oficial e verifique as assinaturas.
- Mantenha o `tools.json` como fonte da verdade: para adicionar ou corrigir uma ferramenta, edite o manifesto, não os scripts.
- As entradas pip / pipx sem versão fixada (e as entradas de módulos do PowerShell no Windows) são recusadas, a menos que o operador passe `-AllowUnpinned` (`--allow-unpinned` no Linux/macOS), que aceita "a versão mais recente do registro público". Só sugira isso quando o usuário entender essa contrapartida.

## As verificações com credenciais não precisam de ferramentas extra

As verificações de hosts com credenciais (fazer login em computadores Windows ou Linux para ler o seu inventário e as suas configurações) não usam agentes e usam clientes que já estão no computador do avaliador, nada do `tools.json`:

- **Alvos Windows:** o cliente Windows PowerShell / WinRM integrado.
- **Alvos Linux:** o cliente OpenSSH do sistema, versão 8.0 ou mais recente. No Windows, fornecido pelo recurso opcional `OpenSSH` integrado. Se faltar, o assistente de credenciais diz isso em linguagem simples e mostra como adicioná-lo.

Nunca instale um auxiliar de senhas para "facilitar o SSH" e nunca peça ao usuário para digitar ou colar uma senha no chat. Os dados de login são introduzidos pelo usuário apenas no assistente da GUI. Essa coleta é de Nível 2 e pertence às skills `credentialed-host-collection` e `safety-ruleset`, não a esta.

## Execute com o Axoltek

**Caminho na GUI.** Abra a GUI (`easy-gui.bat` no Windows, `./easy-gui.sh` no Linux/macOS) e vá ao cartão **Ferramentas de Segurança** (chave de rótulo `gui.card_tools`, id de ajuda `tools`).

1. Pressione **Atualizar status** (`gui.tools_refresh`) para ver que ferramentas estão instaladas.
2. **Instalar** só aparece quando este computador consegue realmente instalar essa ferramenta. Mostra o comando exato e o gerenciador de pacotes e pede confirmação antes de executar qualquer coisa.
3. Cada ferramenta tem um botão **i** com os passos manuais para este sistema operacional. As ferramentas pagas apenas têm um link para o site oficial.
4. As ferramentas marcadas como "authorized use only" são ferramentas de ataque de Nível 2. Instale-as apenas para engajamentos que o usuário está autorizado a realizar.

O cartão **Verificação Prévia do Ambiente Auditado** (`gui.card_preflight`, id de ajuda `preflight`) mostra rapidamente se o conjunto básico de ferramentas está pronto.

**CLI.**

| Tarefa | Comando |
|---|---|
| Listar o inventário | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| Pré-visualizar uma categoria | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| Instalar uma ferramenta pelo ID | `./tools/install.ps1 -Tool nuclei -DryRun`, depois sem `-DryRun` / `./tools/install.sh --tool nuclei --dry-run` |
| Usar outra pasta de ferramentas | `-ToolsHome <folder>` / `--tools-home <folder>` (precisa ficar fora do repositório) |
| Instalações apt / snap no Linux | adicione `--allow-sudo`; sem isso, o comando é apenas mostrado como orientação |
| Verificação de prontidão somente leitura | `./tools/check-prereqs.ps1` (não altera nada) |
| Instalar as ferramentas gratuitas faltantes durante uma execução guiada | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| Procurar atualizações de ferramentas e templates | `./tools/Update-Utilities.ps1 -Check`, depois `-UpdateTemplates` ou `-UpgradeTool <name>` |

Os dados de vulnerabilidade (MSRC, OSV, endoflife.date) não são uma instalação de ferramenta. São atualizados a partir da etapa "Review & run" do assistente de credenciais ou com `./tools/Update-Utilities.ps1 -UpdateVulnContent`; consulte a skill `vulnerability-content-and-correlation`.

**Onde as coisas ficam.** As instalações alteram este computador, não a pasta do engajamento. As instalações por gerenciador de pacotes vão para onde esse gerenciador as coloca. Os clones git com versão fixada e os downloads de versões verificadas vão para `~/.axoltek-tools` (os binários em `~/.axoltek-tools/bin`, que os lançadores adicionam ao `PATH`). Nada é escrito dentro do repositório.

**Nível.** Instalar não é uma ação de avaliação e não toca em nenhum alvo, por isso não tem um controle de nível próprio, mas altera o sistema do usuário: mostre sempre a simulação e obtenha primeiro um sim. *Usar* uma ferramenta de Nível 2 (Hashcat, Gophish, CALDERA, aircrack-ng) contra o ambiente continua controlado pelo `safety-ruleset`.

**Como verificar.** Pressione **Atualizar status** no cartão Ferramentas de Segurança (a ferramenta aparece como "installed"), ou execute de novo `./tools/install.ps1 -List` ou `./tools/check-prereqs.ps1`. No Windows, abra um novo terminal para que o `PATH` atualizado seja lido. No modo de lista ou de categoria, ambos os instaladores terminam com 1 se alguma instalação falhou. Com `-Tool` / `--tool`, mostram uma linha `AXOLTEK_RESULT {json}` e terminam com 0 (instalado ou simulação), 1 (falhou), 2 (são necessários passos manuais, nada instalado) ou 3 (recusado, por exemplo sem versão fixada). Trate qualquer código diferente de zero como "não instalado" e diga claramente ao usuário qual ferramenta e porquê, em vez de dizer que a configuração está concluída. O código 0 de uma simulação também significa que ainda nada foi instalado; confira o campo `status` na linha de resultado.

---

**Idioma.** Se o usuário escrever em português, responda em português e use a redação deste arquivo e os rótulos exatos da GUI da tabela abaixo. Comandos, opções, nomes de arquivos e nomes de skills permanecem em inglês.

## Rótulos da GUI

A tabela a seguir mostra os rótulos exatos que a interface do Axoltek exibe em português.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels pt (do not edit by hand) -->
| Key | English | Português |
|---|---|---|
| `gui.card_tools` | Security Tools | Ferramentas de Segurança |
| `help.tools.title` | Security Tools | Ferramentas de Segurança |
| `gui.tools_refresh` | Refresh status | Atualizar status |
| `gui.card_preflight` | Audited Environment Pre-Flight | Verificação Prévia do Ambiente Auditado |
| `help.preflight.title` | Environment pre-flight | Verificação prévia do ambiente |
<!-- labels:end -->
