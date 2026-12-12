<!-- translation: lang=pt source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Instalação

São "instaladas" duas coisas: as **skills do playbook de segurança** (no Claude Code) e as
**ferramentas de avaliação** (na máquina do operador). Pode usar qualquer uma delas sem a
outra, mas juntas oferecem a experiência completa.

## Uso normal: o instalador e o aplicativo

Instale o Axoltek com o instalador, ou clique duas vezes em `easy-gui.bat` (Windows) ou inicie `./easy-gui.sh` (macOS, Linux) na pasta do Axoltek. No aplicativo, o cartão **Ferramentas de segurança** instala as ferramentas de varredura com **Instalar** e mostra os passos de cada ferramenta no botão **i**, e o passo 5 do assistente de verificações com credenciais baixa os dados de vulnerabilidades. As seções marcadas como "Avançado" abaixo servem para instalar e verificar pelo console.

A sala de crise, as nove verificações de alerta e a própria verificação de segurança do Axoltek não precisam
de nada extra: fazem parte do aplicativo (aba **Console de defesa**). O **Assistente de IA** opcional precisa de um
servidor de modelos local (Ollama) e de um modelo; o cartão **Assistente de IA** do aplicativo mostra o tamanho de
modelo adequado a este computador e à sua política de IA, e o instala com a sua confirmação. Sem modelo, tudo continua
funcionando com os textos integrados em linguagem simples. Um telefone ou tablet entra na sala de crise pela mesma
rede local, por meio do serviço de alertas (veja [Serviço de alertas e aprovações por telefone](../../GUIDE.md#alert-service-and-phone-approvals) no guia completo); nenhum
aplicativo é instalado no telefone.

## Avançado: Pré-requisitos <!-- advanced -->

- **Claude Code** (CLI, aplicativo de desktop ou IDE) para usar as skills.
- **Windows PowerShell 5.1+** (7+ recomendado): o shell principal dos scripts.
  No Linux/macOS, pode usar os equivalentes `.sh` (precisam de `jq`). Se o Windows disser
  "running scripts is disabled on this system", execute
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` uma vez (ou inicie um script com
  `powershell -ExecutionPolicy Bypass -File <script>`), e aplique `Unblock-File` aos
  scripts se o repositório veio de um ZIP baixado.
- **Python 3.11+** (testado nas versões 3.11, 3.12 e 3.13) para a GUI web (`easy-gui`) e o motor
  de relatórios. O lançador da GUI inicia com Python 3.8+, mas o motor de relatórios não é testado
  abaixo da 3.11. No Windows, instale-o a partir de
  python.org ou com `winget install Python.Python.3.12`; o atalho `python` da
  Microsoft Store não basta.
- Um **gerenciador de pacotes** para instalar ferramentas automaticamente: winget (Win11), scoop ou
  chocolatey; pip/git para algumas ferramentas.
- **Pacotes Python** para o motor de relatórios e os painéis de confiança/inteligência da GUI (jinja2,
  jsonschema, cryptography; com hashes fixados). Instale-os uma vez, de preferência em um ambiente virtual:

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  Os lançadores (`easy-gui`, `check-prereqs`) usam o Python do ambiente virtual ativado
  quando há um ativo, para que a GUI seja executada no interpretador onde você instalou os pacotes.
- Execute `tools\check-prereqs.ps1` para ver o que está presente e o que falta (também informa
  se os pacotes Python acima podem ser importados).

### Opcional: verificações com credenciais (ler dentro dos seus computadores)

Só é necessário se quiser que o Axoltek entre nos computadores e leia os programas instalados, as
atualizações e as configurações (Nível 2 ou superior, com um registro de autorização por escrito).
Nada de extra é instalado nos computadores verificados.

- **Computadores Windows (WinRM):** nos computadores verificados, o WinRM precisa estar ativado,
  de preferência com um **listener HTTPS** (porta 5986) ou acessível **pelo nome com Kerberos**
  dentro do domínio. Crie uma **conta de varredura dedicada** com direitos de administrador local
  apenas nos computadores dentro do escopo (por exemplo, uma política de Restricted Groups nessa OU),
  **não Domain Admin**; restrinja onde ela pode entrar e desative-a quando não estiver fazendo
  verificações. O Axoltek nunca altera o TrustedHosts, as configurações do WinRM, o firewall ou os
  serviços, e nunca usa CredSSP, Basic ou conexões sem criptografia. No computador que executa o
  Axoltek, a conexão é feita com o Windows PowerShell 5.1 ou o PowerShell 7.
- **Servidores Linux / Unix (SSH):** o **cliente OpenSSH, versão 8.0 ou posterior**, no computador
  que executa o Axoltek (Windows 10/11: *Configurações > Sistema > Recursos opcionais > Cliente
  OpenSSH*; Linux: o pacote `openssh-client`; o macOS já o inclui). O Axoltek usa apenas este
  cliente do sistema, sem nenhum pacote Python extra. O acesso é feito **só com chave** (o seu agente
  SSH, um arquivo de chave ou uma chave de varredura que a GUI pode criar em
  `~/.ssh/axoltek_scan_ed25519`); entregue a chave pública correspondente ao administrador do
  servidor. **O sudo é opcional e vem desativado por padrão**; se for usado, o administrador
  autoriza apenas os cinco comandos somente leitura que a GUI lista.

As orientações passo a passo estão na GUI e em [`docs/user/`](../README.md); o contrato
técnico é [`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md).

### Opcional: dados de vulnerabilidade

Os dados de vulnerabilidade dos fornecedores (Microsoft MSRC, OSV.dev para distribuições Linux,
endoflife.date) **não vêm incluídos** no Axoltek. Baixe-os quando precisar, pelo botão de dados de
vulnerabilidades da GUI ou com:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

Ficam salvos em `data/intel-cache/msrc/`, `data/intel-cache/osv/` e `data/intel-cache/eol/`
(ignorados pelo git, nunca incluídos em exportações nem em instaladores) e são
baixados por HTTPS apenas de `api.msrc.microsoft.com`, `osv-vulnerabilities.storage.googleapis.com`
e `endoflife.date`. Se a sua rede usa uma lista de permissões, libere esses hosts. Depois do
download, a comparação funciona sem internet.

### Plataformas suportadas

| Função | Windows | Linux | macOS |
|---|---|---|---|
| GUI e motor de relatórios | Sim | Sim | Sim |
| Executor de avaliações (`easy-run`) | Sim (PowerShell 7 recomendado) | Sim (precisa de `pwsh`) | Sim (precisa de `pwsh`) |
| Dispositivo por serial USB | Sim (integrado) | Precisa do pacote opcional `pyserial` (`pip install pyserial`); sem ele, a ponte recorre ao ponto de acesso Wi-Fi de emparelhamento do dispositivo e mostra um aviso | Igual ao Linux |
| Proteção dos segredos salvos em repouso | Windows DPAPI (por usuário) | Baseada em frase secreta | Baseada em frase secreta |
| Instalador nativo | `.exe` (Inno Setup) | `.deb` | `.pkg` |

As variáveis de ambiente que alteram o comportamento estão listadas em
[docs/CONFIGURATION.md](../../CONFIGURATION.md); nenhuma é necessária no uso normal.

## 1. Instalar o playbook (skills)

Adicione este repositório como marketplace de plugins do Claude Code e depois instale primeiro o
router e, a seguir, os plugins de que precisar:

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

Instale primeiro `security-router`: ele encaminha cada tarefa para a skill certa e
aplica a barreira de autorização. Acrescente os restantes conforme necessário (engajamento só de
identidade? apenas router + orchestrator + identity-assessment + reporting).

## Avançado: 2. Instalar as ferramentas de avaliação <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

Só as ferramentas livres/de código aberto são instaladas automaticamente. As ferramentas comerciais/freeware (Nessus, Burp
Pro, PingCastle, Purple Knight) aparecem listadas com orientações: obtenha-as você mesmo com
a licença adequada. *(Linux/macOS: `tools/install.sh`.)*

Como os instaladores escolhem (o botão **Instalar** da GUI usa as mesmas regras):

- Ordem no Windows: winget (`--version` fixada), uma versão oficial no GitHub (entradas `release`:
  baixada para uma pasta temporária privada, o SHA-256 fixado é verificado **antes** de o arquivo
  compactado ser aberto e através do mesmo identificador de arquivo bloqueado, só o binário nomeado
  é extraído para `~/.axoltek-tools/bin`, nada é executado), o instalador oficial de um editor
  (entradas `installer`), Scoop, Chocolatey (apenas a partir de uma sessão de Administrador), pipx, pip,
  PowerShell Gallery, Go (`@vX.Y.Z` fixado), git.
- **O Nmap no Windows** usa o `nmap-7.993-setup.exe` oficial do nmap.org (o winget só tem
  o Nmap 7.80, de 2019). O instalador verifica o SHA-256 publicado no arquivo de resumos do nmap.org
  **e** a assinatura Authenticode (*Nmap Software LLC*) e depois abre a janela do instalador do
  próprio Nmap. Essa janela precisa dos seus cliques e da **aprovação de administrador (UAC)**;
  mantenha o **Npcap** marcado. Cancelar o pedido de permissão ou o instalador é relatado como *cancelado*.
- **O ZAP no Windows** é instalado pelo winget (ZAP 2.17.0), que pede aprovação de administrador
  e também instala o ambiente Java 17 de que precisa; a GUI avisa disso antes de começar.
  Sem direitos de administrador, use o bucket Extras do Scoop
  (`scoop bucket add extras; scoop install extras/zaproxy`; precisa do Java 17 ou posterior). O Axoltek
  nunca adiciona um bucket do Scoop em seu lugar: enquanto você não tiver adicionado `extras`, o plano indica
  *Precisa do bucket extras do Scoop* e mostra esse comando.
- Algumas ferramentas Python ainda não suportam a versão mais recente do Python: `tools.json` indica a
  versão do Python que o pipx usa para elas (`pipx install --python 3.13 prowler==5.53.0`), por isso
  tenha essa versão do Python instalada (python.org) antes de instalá-las.
- `~/.axoltek-tools/bin` é acrescentado ao fim do PATH da GUI, de `easy-run.ps1`,
  `run-engagement.ps1` e `check-prereqs.ps1`. Para usar essas ferramentas no seu próprio terminal,
  acrescente-o você mesmo, por exemplo no PowerShell:
  `$env:PATH += ";$HOME\.axoltek-tools\bin"` (ou acrescente-o ao PATH do seu usuário nas
  Configurações do Windows).
- Linux/macOS: apt / snap só quando já está como root (nunca um pedido de sudo; caso contrário, é
  mostrado o comando `sudo apt install ...` exato), Homebrew, pipx, pip, Go, git.
- Uma ferramenta pode passar gerenciadores para o início dessa ordem em um sistema operacional com
  `"prefer"` em `tools.json` (só contam nomes da ordem desse sistema; qualquer outro é
  ignorado). **O Nikto e o testssl.sh no Linux** usam `"prefer": ["git"]`: o botão **Instalar**
  clona a tag upstream fixada (Nikto 2.6.1, testssl.sh 3.2.5) para
  `~/.axoltek-tools/<tool>`, verifica que o clone é exatamente o commit fixado (`git_commit`;
  caso contrário, o clone é apagado, para que uma tag movida ou um branch com o mesmo nome não possa instalar outro
  código) e grava um pequeno lançador em `~/.axoltek-tools/bin` (`nikto`, `testssl.sh`).
  Ambos têm a identidade verificada, por isso tanto a GUI como os executores de verificação procuram primeiro
  nessa pasta. O pacote da distribuição (por exemplo, o Nikto 2.1.5 do Debian) só é usado quando o git
  não está disponível. Nada do clone é executado durante a instalação. As versões do git precisam dos
  seus componentes de execução: Perl com `XML::Writer` para o Nikto (Debian / Ubuntu: `libxml-writer-perl`) e
  bash, OpenSSL e `hexdump` para o testssl.sh (`bsdextrautils`); o instalador avisa quando falta um
  deles, e o painel de ferramentas indica então que a ferramenta "ainda não inicia", em vez de relatar um
  programa diferente. Os lançadores recusam-se a ser executados como root enquanto o clone pertencer a um
  usuário normal. O lançador do Nikto fixa a pasta do programa do Nikto, para que o Nikto nunca carregue plugins da
  pasta a partir da qual é iniciado. O macOS mantém o Homebrew.
- **O Lynis no Linux é instalado apenas a partir do pacote da distribuição** (`apt`), nunca a partir do git:
  as auditorias do Lynis são executadas como root, e um clone ou lançador pertencente ao seu usuário poderia ser trocado por qualquer
  processo executado com a sua conta. A GUI nunca é executada como root, por isso mostra *Precisa do apt* e o
  comando exato, `sudo apt-get install -y lynis` (`install.sh --tool lynis --allow-sudo` executa-o por
  você). Para a versão upstream mais recente (Lynis 3.1.7), o guia **i** dá passos manuais
  opcionais: como root, `git clone --depth 1 --branch 3.1.7` para uma nova pasta `/opt/lynis` (uma pasta que só
  o root pode alterar; pare se o clone falhar ou se a pasta já existir), verifique que só o root
  é dono dela e pode alterá-la (`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print`
  não deve mostrar nada), verifique que `git -C /opt/lynis rev-parse HEAD` mostra
  `2e99f92265760b73fd6b139868eb8d4116624030` e depois execute `./lynis audit system` como root a partir dessa
  pasta. Não é gravado nenhum lançador para o Lynis. A GUI detecta o pacote da distribuição (também em
  `/usr/sbin`, que o Debian deixa fora do `PATH` de um usuário normal).
- **Os downloads com um clique de arquivos de versões oficiais do GitHub funcionam só no Windows** (Nuclei, Subfinder,
  httpx, naabu, TruffleHog, Amass, e Gitleaks no Linux). No macOS e no Linux, **Instalar** usa Homebrew, apt, snap,
  pipx ou Go quando estão no computador, e o cartão Ferramentas de Segurança informa isso no topo.
  Para essas ferramentas, o botão **i** também mostra os arquivos oficiais exatos para o seu processador
  (amd64 ou arm64) e um breve passo a passo: baixe o arquivo compactado e o arquivo de checksums do editor
  com `curl`, verifique-o com `sha256sum -c` (Linux) ou `shasum -a 256 -c`
  (macOS) em relação ao SHA-256 fixado e ao arquivo de checksums do editor (ambos precisam mostrar
  `OK`), extraia apenas o binário e
  copie-o para `~/.local/bin`. Certifique-se de que `~/.local/bin` está no seu `PATH`.
- Um gerenciador de pacotes faltante **nunca é instalado em seu lugar**: a ferramenta é indicada como
  *Precisa do Go / Scoop* e o botão **i** da GUI mostra os passos manuais.
- Uma ferramenta de cada vez: `tools\install.ps1 -Tool nuclei` (ou `tools/install.sh --tool nuclei`)
  mostra `AXOLTEK_RESULT {...}` e termina com 0 instalado, 1 falhou, 2 nada instalado,
  3 recusado por uma regra da cadeia de fornecimento.

Os passos manuais para cada ferramenta e sistema operacional estão em `tools/tool-install-guides.json`,
além dos métodos de instalação em `tools/tools.json`. Instale apenas a partir do editor
oficial ou do id de pacote exato mostrado, verifique checksums ou assinaturas, leia os scripts
antes de executá-los, nunca envie um download diretamente para um shell e evite o Administrador, a menos que
o fornecedor o exija.

Os pacotes de registros abertos (pip, pipx, PowerShell Gallery) só são instalados quando `tools.json`
fixa a sua versão. Todas as entradas winget, pip/pipx, PowerShell Gallery, Go, git, release e
installer incluídas estão fixadas (todas as versões foram comparadas com as versões oficiais em
2026-11-27), por isso nenhuma instalação pede uma confirmação extra. apt, snap, brew, Chocolatey e
Scoop instalam a versão que o seu canal oferece. No Linux, o Nikto e o testssl.sh
são instalados primeiro a partir da sua tag git fixada, porque os pacotes apt são mais antigos; o apt é apenas a
alternativa quando o git não está disponível, como indicam as notas (i). O Lynis no Linux usa apenas o
pacote da distribuição (as suas auditorias são executadas como root); a sua tag git fixada é uma opção manual (i).
O Gophish não tem um arquivo de checksums oficial, por isso nunca é instalado com um clique. Uma entrada que você
acrescentar sem versão fixada é recusada, a menos que passe `-AllowUnpinned` (`install.ps1`) ou
`--allow-unpinned` (`install.sh`, também no modo `--category`); a GUI pede-lhe que confirme
em vez disso. Essa opção aceita a versão mais recente do registro.

As versões fixadas são uma base revisada. Para passar a uma versão mais recente, leia as notas de versão
do editor, obtenha o novo SHA-256 do arquivo de checksums do editor (ou do digest do asset na API do GitHub)
e atualize `tools/tools.json` de forma deliberada; os testes em
`tools/axoltek/tests/test_tool_pins_and_platforms.py` verificam que todas as entradas continuam fixadas.

As ferramentas são software de terceiros com as suas próprias licenças (o campo `license` em
`tools/tools.json`; veja `THIRD-PARTY-NOTICES.md`, seção 4). O Axoltek não as distribui;
você as instala a partir dos editores e precisa cumprir as licenças delas.

Prefira uma **estação de trabalho dedicada às avaliações**: instalar ferramentas de segurança em um
dispositivo corporativo gerenciado pode exigir aprovação e pode acionar o EDR.

**Mantenha os dados do engajamento fora de pastas sincronizadas.** Prefira um clone local, não sincronizado e
criptografado (por exemplo, `C:\work\security-playbook`). Se o clone estiver dentro do OneDrive
(incluindo o "Known Folder Move" do Windows para Documentos/Área de Trabalho), Dropbox, iCloud Drive ou
Google Drive, a GUI salva os engajamentos em uma pasta privada por usuário
(`%LOCALAPPDATA%\Axoltek\engagements` no Windows) e bloqueia qualquer execução cuja pasta de engajamento
esteja sincronizada, com uma correção de um clique: **Usar uma pasta local**.
Veja [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).

## Avançado: 3. Verificar <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

Depois siga [QUICKSTART.md](quickstart.md) para executar a sua primeira avaliação. Os guias do usuário
em linguagem simples estão em [`docs/user/`](../README.md).

### Verificar um instalador baixado

> **Aplica-se a futuras versões binárias.** A primeira versão comunitária inclui apenas o código-fonte: ainda não há
> instaladores pré-compilados nem arquivos `SHA256SUMS-*` para baixar. Se precisar de um instalador, gere-o você mesmo com
> `tools/packaging/`.

Cada versão binária vem com um arquivo de checksums (`SHA256SUMS-windows.txt`, `SHA256SUMS-deb.txt`,
`SHA256SUMS-pkg.txt`). Verifique o arquivo que baixou antes de executá-lo:

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

Não execute um instalador se o checksum ou a assinatura dele não forem confirmados.

## Notas

- Este repositório é público. Mantenha privado qualquer clone ou fork que contenha dados reais de engajamentos
  (veja [SECURITY.md](../../../SECURITY.md)).
- Os dados de engajamentos em curso dentro de `engagement/` são ignorados pelo git e nunca podem ser enviados ao repositório.
  As regras de retenção, encerramento e destruição estão em
  [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).
- Para validar o próprio repositório (JSON + estrutura das skills) como mantenedor, as verificações são
  simples `python -c "import json"` / greps do frontmatter: veja a organização dos plugins no
  [guia completo](../../GUIDE.md#-repository-structure).
