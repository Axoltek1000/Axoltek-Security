<!-- translation: lang=pt source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Início rápido: a sua primeira avaliação

Do zero a um primeiro relatório. Este é o caminho guiado; o [guia completo](../../GUIDE.md) é a
referência completa, e os guias do usuário em linguagem simples estão em [`docs/user/`](../README.md). **Não execute nenhum passo ativo sem autorização**: o passo 3 é a
barreira que garante isso.

O uso normal não precisa de console, arquivos nem comandos. Clique duas vezes em `easy-gui.bat` (Windows) ou inicie `./easy-gui.sh` (macOS, Linux): aprovações, alvos, a janela de testes e as confirmações de Nível 3 são todos informados no aplicativo. O aplicativo abre por um link de acesso privado (`http://127.0.0.1:PORT/?auth=...`) que funciona uma única vez e expira após 5 minutos; para entrar de novo (o navegador foi fechado, ou o link já foi usado ou expirou), clique duas vezes de novo em `easy-gui.bat` (ou inicie `./easy-gui.sh`): o aplicativo abre no seu navegador, já conectado. As seções numeradas marcadas como "Avançado" abaixo são o roteiro pelo console para quem automatiza o Axoltek com scripts.

**Antes de começar: onde os dados vão ficar.** Os dados do engajamento (verificações, evidências,
relatórios) são gravados na pasta do engajamento. Se este repositório estiver dentro do OneDrive
(incluindo o "Known Folder Move" do Windows para Documentos/Área de Trabalho), Dropbox, iCloud Drive ou
Google Drive, a GUI usa em vez disso uma pasta local privada
(`%LOCALAPPDATA%\Axoltek\engagements\...` no Windows,
`~/Library/Application Support/Axoltek/engagements/...` no macOS,
`~/.local/share/axoltek/engagements/...` no Linux) e mostra-a como *Local: ...* em
**Pasta de Engajamento Alvo**. Se uma execução for bloqueada com *A pasta do trabalho está
sincronizada com a nuvem*, pressione **Usar uma pasta local** (um só clique) ou, apenas se o contrato
permitir essa nuvem, ignore o bloqueio com um motivo, que fica registrado. Veja
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md).

**Instalar ferramentas de verificação a partir da GUI.** O cartão **Ferramentas de Segurança** mostra
**Instalar** apenas quando este computador consegue realmente instalar a ferramenta (por exemplo pelo
winget ou, quando a ferramenta tem uma fixada em `tools/tools.json`, uma versão oficial
verificada por checksum, preferida em relação ao Scoop); o progresso, o resultado e um registro aparecem
por baixo da ferramenta, e a ferramenta é detectada de novo quando termina. Cada ferramenta tem um
botão **i** com passos para copiar e colar no seu sistema operacional, a fonte oficial, a
licença da ferramenta e uma lista de verificação de segurança da cadeia de fornecimento. O Axoltek nunca instala um
gerenciador de pacotes em seu lugar. Os binários das versões vão para `~/.axoltek-tools/bin`, que os scripts do próprio Axoltek
acrescentam ao PATH deles; acrescente-o ao seu próprio PATH se quiser executar essas ferramentas em um terminal.
Cada entrada winget, pipx/pip, PowerShell Gallery, Go, git e de download oficial está fixada
em uma versão revisada, por isso nenhuma instalação pede uma confirmação extra de "não fixada" (apt, snap,
brew, Chocolatey e Scoop instalam a versão que o seu canal oferece). No Windows, o **Nmap** é instalado a partir do seu instalador oficial com assinatura verificada:
a janela dele precisa dos seus cliques e da aprovação de administrador (mantenha o Npcap marcado), e o **ZAP**
(winget) também pede aprovação de administrador; a GUI avisa você antes de ambos. Os downloads de versões
com um clique funcionam **só no Windows**: no macOS e no Linux o cartão informa isso, **Instalar**
usa Homebrew, apt, snap, pipx ou Go, e o botão **i** dá os passos de download verificados por checksum
(veja `INSTALL.md`). No Linux, o Nikto e o testssl.sh são instalados primeiro a partir da sua tag
git fixada (com um lançador em `~/.axoltek-tools/bin`); o apt é apenas a alternativa quando o git
não está disponível. O Lynis no Linux é instalado apenas a partir do pacote da distribuição, porque as suas
auditorias são executadas como root: sem root, execute você mesmo `sudo apt-get install -y lynis` (o botão **i**
também mostra uma instalação manual opcional da versão mais recente, como root, em `/opt/lynis`).

---

## Uso normal: no aplicativo

1. **01 Escopo & Engajamento**: aceite a política de uso aceitável, adicione as redes ou computadores a testar em "O que testar" (ou aceite-os em "Propostas de escopo pendentes"), adicione o que nunca deve ser tocado, escolha e confirme a "Janela de testes" e depois digite o nome do aprovador, marque a caixa e pressione **Aplicar autorização**.
2. **Pronto para executar?** mostra o que ainda falta. Cada item tem um botão que leva ao lugar certo, e o botão de início fica desativado até a lista estar completa.
3. **02 Nível de execução**: mantenha o Nível 1 numa primeira execução. No Nível 2, marque cada tarefa que você aprova; o Nível 3 exige três confirmações nominais no aplicativo.
4. Pressione **Executar avaliação de segurança**. Se a avaliação perguntar antes de um passo de maior risco, decida em **Aprovações pendentes** com seu nome.
5. **04 Entregáveis**: abra os relatórios. **Comparar duas execuções** mostra o que mudou desde uma execução anterior.

Os comandos para outros computadores, por exemplo para preparar um computador Windows para verificações com credenciais, são criados pelo aplicativo com seus valores já preenchidos, prontos para copiar.

## Avançado: 0. Verificar a sua máquina <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
Mostra a versão do PowerShell, os gerenciadores de pacotes, quais ferramentas estão instaladas e se
os pacotes Python de que o motor de relatórios precisa (jinja2, jsonschema, cryptography) podem ser importados.
Instale um gerenciador de pacotes (scoop ou chocolatey) se não tiver nenhum, e instale os pacotes
Python uma vez (um ambiente virtual é opcional, mas recomendado):

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **"running scripts is disabled on this system"?** O Windows bloqueia scripts locais não assinados
> por padrão. Ou os permite apenas para o seu usuário:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, ou executa um único script
> sem alterar a política: `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`.
> Se os arquivos vieram de um ZIP baixado, execute também
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` uma vez nesta pasta.

## Avançado: 1. Instalar as ferramentas de que precisa <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
Acrescente categorias conforme o seu escopo precisar delas (`recon`, `cloud`, `identity`, …). Só
as ferramentas livres/de código aberto são instaladas automaticamente. *(Linux/macOS: `tools/install.sh --list`.)*

## Avançado: 2. Obter a autorização e preparar o engajamento <!-- advanced -->

Confirme que tem uma autorização assinada (veja a skill `scope-and-authorization`) e depois:

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
Isto cria `engagement/` com `scope.json`, `scope.md`, `state.md`, pastas e um
modelo de achado em branco. **Agora edite `engagement\scope.json`**: substitua cada valor
de exemplo pelos seus intervalos reais e autorizados dentro e fora do escopo, a janela, o limite de taxa e a
política de divulgação.

> `engagement/` é ignorado pelo git de propósito: os seus dados nunca podem ser enviados ao repositório.
> Preencha também o bloco "Data handling, retention & AI processing" de `scope.md`.

## Avançado: 3. Validar o escopo (a barreira de segurança) <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
Corrija cada **FAIL** antes de continuar (CIDRs inválidos, uma janela no passado ou um
modo de divulgação `values`/`full` sem um aprovador nomeado). Os avisos são apenas indicativos.

**Os alvos públicos precisam de prova de propriedade** (os intervalos privados / domésticos nunca precisam):

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
A prova fica em cache durante 30 dias. Para as verificações fora de banda do nuclei, execute o seu próprio servidor
interactsh (`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` mostra
o plano) e acrescente `"oast": {"server": "https://oast.example.org"}` a `scope.json`;
sem isso, a proteção acrescenta `-ni` para que nunca seja usado um servidor de retorno de terceiros.

## Avançado: 4. Planejar e depois executar o reconhecimento somente leitura <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
Cada comando passa pela proteção de escopo, que recusa alvos fora do escopo,
opções destrutivas, uma janela expirada ou um arquivo `STOP`. Os resultados ficam em
`engagement\assets\`; cada ação é registrada em `engagement\activity-log.md`.

> **Freio de emergência:** coloque um arquivo chamado `STOP` em `engagement\` (ou pressione
> **Parada de Emergência** na GUI) para parar tudo. O sinalizador fica até que uma pessoa
> o remova; enquanto existir, as novas execuções são recusadas. Confirme que nada continua em execução
> e depois apague-o (ou use **Limpar sinalizador STOP** na GUI).

### Atalho: o lançador guiado (`tools\easy-run.ps1`)

`easy-run.ps1` engloba os passos 2–7. Ele só cria um `scope.json` *proposto* quando não
existe nenhum (nunca substitui o seu). Sempre que cria ou substitui `scope.json` (por proposta
automática ou com `-ScopeTemplate`), ele para antes de executar qualquer coisa, para que você possa revisá-lo e preencher
`authorizedBy`; depois execute-o de novo sem `-ScopeTemplate`. Se já existir um `scope.json`,
a proposta automática grava a sua sugestão em `scope.proposed.json`; compare e
copie à mão o que quiser. A síntese por IA vem **desativada por padrão**
(`-AiProvider none`; `auto` = apenas Ollama local; um provedor de nuvem também precisa do
consentimento `scope.reporting.aiProcessing` e de `-IAcknowledgeThirdPartyTransfer`).

Clicar duas vezes em `easy-run.bat` (ou executar `./easy-run.sh`) sem argumentos abre o aplicativo Axoltek, e não este iniciador de console: aprovações, alvos, a lista de exclusão, a janela de testes e as confirmações de nível 3 são informados lá, e a lista **Pronto para executar?** mostra o que ainda falta com um botão **Corrigir**. Para usar o iniciador de console descrito aqui, passe `--console` (por exemplo `easy-run.bat --console -Tier 1`) ou qualquer parâmetro do iniciador, como `-Tier 2` (`tools\easy-run.bat` se comporta da mesma forma e é mantido para atalhos antigos). Se uma execução no console parar por causa de um problema, a janela continua aberta para que você possa ler a mensagem; cada recusa também imprime uma linha `AXOLTEK-BLOCK: <rule-id>`, o mesmo identificador usado pela lista do aplicativo.

O que significa o código de saída do lançador (e o status na GUI):

| Código de saída | Status na GUI | Significado / próximo passo |
|---|---|---|
| `0` | `COMPLETED` | A execução terminou. Leia o resumo: as tarefas negadas e as áreas não testadas aparecem listadas, não escondidas. |
| `2` | `FAILED` | Recusado pela política antes de qualquer execução, por exemplo porque o engajamento passou da data de destruição de `retention.json`. Encerre-o com `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>`; só uma pessoa pode alterar `destroyBy`, e apenas se o contrato o permitir. |
| `3` | `STOPPED` | Um sinalizador `STOP` parou a execução; a síntese por IA e os relatórios foram ignorados. Limpe o sinalizador apenas depois de confirmar que nada continua em execução. |
| `4` | `NEEDS_REVIEW` (*REVISÃO DE ESCOPO NECESSÁRIA*) | `scope.json` foi criado ou substituído (proposta automática ou predefinição). Revise os alvos, as exclusões e a janela, defina `authorizedBy` e execute de novo. |
| `5` | `FAILED` | A pasta do engajamento está dentro de uma pasta sincronizada com a nuvem (DOM-15). Use uma pasta de engajamento local (GUI: **Usar uma pasta local**; linha de comando: `-EngagementDir` dentro da pasta por usuário indicada em `docs/DATA-HANDLING.md`) ou passe `-AllowCloudSync "<reason, 10+ characters>"` se o contrato permitir essa nuvem. Um repositório sincronizado, por si só, não bloqueia. |
| outro diferente de zero | `FAILED` | Uma barreira ou um passo falhou; a mensagem diz qual (por exemplo, um aprovador fictício ou opções do Nível 3 faltantes). |

Dentro de uma execução, uma tarefa que a proteção de escopo recusa aparece como `DENIED` (saída da proteção `2`); uma
ferramenta que ela própria terminou com 2 aparece como `FAILED (tool exit 2)` (saída da proteção `10`), para que um
erro de uso nunca seja relatado como uma recusa da política.

Os Níveis 2 e 3 aprovam **apenas tarefas nomeadas**. Planeje primeiro e depois passe os IDs das tarefas que o
aprovador confirmou, em uma única string separada por vírgulas (`ALL` é recusado; um ID desconhecido
para a execução; o modo interativo lista os IDs conhecidos e pergunta):

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

Sem IDs de tarefas, nada de novo é aprovado e só são executadas as tarefas já aprovadas e ainda
não expiradas em `approvals.json` (Nível 2: 24 h, Nível 3: 4 h).

O Nível 3 não tem valores padrão. Passe cada aprovação de forma explícita (o administrador e o CISO precisam
ser pessoas diferentes) e nomeie as tarefas do Nível 3:

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
Antes disso, uma pessoa precisa editar `engagement\scope.json` e definir
`tier3Governance.enabled`, `socNotified` e `isolatedOrHardenedTargetConfirmed` como
`true`; o lançador apenas os verifica e, caso contrário, falha de forma segura. O registro
imprimível que ele grava é um registro de aprovação *declarado pelo operador*, não uma assinatura verificada nem
um certificado de conformidade, e só é gravado depois de o executor ter aceitado a
aprovação do Nível 3 (uma aprovação recusada não deixa registro).

### Opcional: baixar os dados de vulnerabilidade (melhor antes de uma execução; depois funciona sem internet)

Para dizer com certeza se falta uma correção em um computador, o Axoltek usa dados dos fornecedores da
Microsoft (MSRC), do OSV.dev (distribuições Linux) e do endoflife.date. Esses dados não vêm incluídos no
Axoltek; você os baixa quando quiser. Na GUI, pressione o botão de download dos dados de vulnerabilidade
(a linha de status mostra a idade de cada fonte). Na linha de comando:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
Os arquivos ficam em `data\intel-cache\msrc\`, `osv\` e `eol\` neste computador e nunca são enviados ao repositório nem exportados. Só
são baixados arquivos completos, por isso nenhuma lista dos seus computadores ou programas é enviada. Depois disso,
a comparação funciona **sem internet**. Para verificar de novo uma verificação anterior com dados mais novos sem contatar
nenhum computador, use a nova verificação da GUI ou `tools\runner\run-engagement.ps1 ... -RematchOnly`.

### Opcional: olhar dentro dos seus computadores (verificações com credenciais, Nível 2+)

Uma verificação externa só consegue adivinhar a partir dos banners de versão. Com uma conta fornecida por você, o Axoltek pode
entrar e **ler** os programas instalados, as atualizações e as configurações de segurança. Ele não altera nada, e
cada comando fica listado no log de evidências. Na GUI, siga os passos das verificações com credenciais
(permissão, conta, identidade do servidor, sudo opcional, revisão). Você precisa de:

1. **Permissão por escrito** registrada como o registro de autorização do engajamento (quem autorizou,
   a referência e o SHA-256 do documento assinado, as datas de validade, quais computadores). Modelo:
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md).
   Sem um registro válido, nada é contatado.
2. **Computadores Windows:** WinRM ativado, de preferência por **HTTPS** ou pelo nome com
   **Kerberos**, e uma **conta de varredura dedicada** com direitos de administrador local apenas
   nesses computadores (não Domain Admin). O Axoltek nunca altera o TrustedHosts nem as configurações do WinRM.
3. **Servidores Linux:** o **cliente OpenSSH** neste computador (Windows: *Configurações > Sistema >
   Recursos opcionais > Cliente OpenSSH*) e uma **chave** (o seu agente SSH, um arquivo de chave ou uma chave de varredura
   que a GUI cria para você). Não se usam senhas. Aprove a impressão digital da identidade de cada servidor
   uma vez; se ela mudar depois, esse servidor fica bloqueado até que você a substitua de propósito.
   **O sudo vem desativado por padrão**; se o ativar, só são usados cinco comandos fixos somente leitura.

As senhas e as chaves nunca são salvas. Detalhes: seção do guia completo
[Credentialed checks, vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence).

## 5. Ir mais a fundo (skills)

Peça ao Claude para carregar as skills relevantes para o trabalho mais aprofundado, que exige avaliação, por exemplo
*"use o playbook de segurança para revisar o nosso Active Directory"*, abrangendo identidade,
nuvem, segurança de aplicações, Wi-Fi, detecção, etc. Tudo o que for intrusivo (exploração, testes de
credenciais, RF de Wi-Fi) aguarda a sua aprovação (Nível 2).

## 6. Registrar os achados

Copie `engagement\findings\_TEMPLATE.md` para um arquivo novo por achado (por exemplo,
`F-0001-...md`) e preencha-o. Pontue cada um com a skill `risk-scoring`.

## Avançado: 7. Gerar o relatório <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
Gera `engagement\report\posture-report.md` com as contagens por gravidade e o
registro de riscos ordenado já preenchidos. Acrescente `-Variant board,itadmin` (ou `regulator`, `insurer`,
`all`) para obter versões por público geradas a partir dos mesmos dados (`report\variant-*.html`). Complete as seções narrativas (resumo executivo,
caminhos de ataque, benchmark de maturidade, plano de ação) com as skills `posture-report-generator` e
`maturity-benchmark`.

**Confirmado ou potencial?** Cada achado de vulnerabilidade tem um selo. *Confirmado
(com credenciais)* significa que o Axoltek leu os programas instalados e os dados do fornecedor mostram que falta
uma correção. *Potencial (banner de versão)* é apenas uma suposição feita de fora. Quando uma verificação com credenciais
prova que a correção está instalada, o achado potencial passa para o anexo **"Descartados pela verificação
com credenciais"** em vez de desaparecer.

**Frameworks e o pacote de evidências para auditoria.** Escolha os frameworks (por exemplo ISO 27001, SOC 2,
PCI DSS, NZ Privacy Act) na GUI ou em `scope.json` `reporting.frameworks`. O relatório passa então a
mostrar uma visão de lacunas por framework, e você pode gerar um zip para o seu auditor:

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
Isto é evidência de alinhamento, **não** uma certificação, um parecer de auditoria nem uma Declaração de
Aplicabilidade.

Os perfis de organização (`data/org-profiles.json`: home, small-office, smb, msp, enterprise,
regulated) sugerem a profundidade da verificação e as versões do relatório; escolha um na GUI ou execute
`python -m axoltek.profiles recommend --help`. (Execute os módulos Python a partir da raiz do repositório depois de definir `$env:PYTHONPATH='tools'` (PowerShell) ou `PYTHONPATH=tools` (bash).) O plugin **ai-adversary-defense** acrescenta uma
verificação de preparação contra adversários com IA, um pacote para administradores (`docs\templates\ADMIN-PACK.md`) e o reforço
das suas próprias ferramentas de IA.

## Avançado: 8. Benchmark e conclusão <!-- advanced -->

Use `maturity-benchmark` para pontuar os domínios em relação a NZISM / NZ PSR / CIS v8 / Essential
Eight / NIST CSF, e indique com honestidade o que foi e o que não foi testado. Mantenha o relatório na
sua classificação; se a divulgação estiver acima de `masked`, ele é sensível: restrinja o acesso
e nunca o envie ao repositório.

### Opcional: alertas no seu telefone

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
O serviço de alertas fica neste computador, a menos que você escolha um endereço da rede local. A contenção sempre
precisa de **duas pessoas diferentes** que aprovem pelos links nos seus próprios telefones, e é uma simulação até que
`alerting.json` defina `execution.live: true`. A única ação automática é a resposta de iscas
**opcional**: quando uma isca registrada é usada, essa isca é desativada e o IP de origem externo fica
bloqueado durante 1 hora. Contas reais, hosts e endereços internos nunca são tocados automaticamente.
Os detalhes estão no guia completo: [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals).

### Opcional: a sala de crise (decidir juntos quando algo parece errado)

No aplicativo, abra a aba **Console de defesa**:

1. **Verificações de aviso**: deixe as nove verificações ligadas e clique em **Verificar agora** depois de importar
   registros. Um achado abre um incidente no cartão **Sala de crise**.
2. **Sala de crise**: escolha o incidente, leia o cartão (o que está acontecendo, a comparação do dia a dia, o que a
   aprovação faria, os riscos) e digite seu nome completo. Para chamar a segunda pessoa aprovadora, escolha-a em
   **Enviar o link da sala de crise para um celular**; o link vai somente para o próprio canal de alertas dela e só funciona no telefone
   registrado dela.
3. Cada pessoa clica em **Aprovar** ou **Recusar** no próprio dispositivo. Nada é executado até que duas
   pessoas diferentes, em dois dispositivos diferentes, tenham aprovado.
4. **Verificação de segurança do próprio Axoltek**: clique em **Verificar de novo** e corrija tudo o que estiver marcado como problema ou
   como algo a verificar.
5. **Assistente de IA** (opcional): marque **Usar o assistente de IA na sala de crise** se houver um modelo local instalado. Ele explica e
   responde perguntas; nunca aprova nem executa nada.

O guia em linguagem simples está em [`docs/user/en/user-guide.md`](user-guide.md) ("Sala de crise").

### Opcional: dispositivo portátil Axoltek

LAN Tripwire, New-Device Watch, diagnóstico de rede, WireGuard, roteador de viagem, voz sem internet, espectro
Sub-GHz, controles remotos infravermelhos e modos USB são explicados passo a passo, em 10 idiomas, no tutorial
do dispositivo: [`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md). Tudo o que altera o estado do
dispositivo só funciona pelo cabo USB. O dispositivo e o seu firmware são proprietários e
não fazem parte deste repositório; o firmware não é publicado e não é coberto pela Apache License 2.0.

Cada cartão da GUI tem um botão **?** com ajuda em linguagem simples, e os rótulos, a ajuda
e as mensagens da GUI estão traduzidos para os 10 idiomas suportados. Algum texto continua a aparecer em inglês:
os nomes das ferramentas e a respectiva saída, os prompts do chat de IA, as capturas de tela do guia e o texto do corpo dos relatórios nos idiomas
que o modelo local não traduz.

---

### Todo o fluxo de relance

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

Veja [`examples/sample-engagement/`](../../../examples/sample-engagement/) para um exemplo
completo (fictício) de como fica o resultado final. É somente leitura: a GUI apenas abre
o seu relatório, e os seus registros ilustrativos só são aceitos pelas ferramentas com um
`-DemoMode` explícito. Nunca aponte uma execução real para `examples/`.

## 9. Encerramento

Quando o relatório for entregue, siga o procedimento de encerramento em
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md): empacote e calcule o hash da pasta do
engajamento, entregue-a, destrua a cópia de trabalho (primeiro o material de credenciais) e guarde um
breve registro da destruição.
