<!-- translation: lang=pt source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Olhar dentro dos seus computadores (verificações com credenciais)

[Voltar ao índice do guia](index.md)

*As capturas de tela estão sendo adicionadas. Até lá, as imagens desta página podem não aparecer.*

<!-- section: what-it-is -->
## O que isto faz

Uma verificação normal olha os seus computadores de fora. Ela só consegue adivinhar quais
atualizações faltam a partir dos números de versão que os programas mostram aos visitantes. Essas
suposições aparecem como **Potencial** no relatório.

Com uma verificação com credenciais, o Axoltek faz login em um computador com uma conta fornecida
por você e lê:

- quais atualizações e programas estão instalados;
- configurações de segurança como antivírus, criptografia de disco, firewall e área de trabalho
  remota.

O relatório pode então dizer com certeza quais correções faltam (**Confirmado**) e quais suposições
anteriores estavam erradas (**Descartado**). O Axoltek nunca altera nada nos computadores em que
faz login. Cada comando que ele executa fica listado no log de evidências.

<!-- section: before-you-start -->
## Antes de começar

Você precisa de:

- **Permissão por escrito** do proprietário dos computadores. O Axoltek se recusa a fazer login em
  qualquer computador que o seu registro de permissão não cubra.
- **Nível 2.** Escolha o Nível 2 no cartão **02 · Nível de Execução & Governança**. No Nível 1, o
  cartão mostra "Disponível no Nível 2".
- **Para computadores Windows:** o Gerenciamento Remoto do Windows (WinRM) precisa estar ativado,
  de preferência com uma conexão HTTPS criptografada. O seu administrador de TI pode fazer isso com
  uma Política de Grupo. Também é preciso uma conta de varredura dedicada, com direitos de
  administrador local apenas nesses computadores, e não uma conta de administrador do domínio.
- **Para servidores Linux ou Unix:** o cliente OpenSSH no computador que executa o Axoltek e, em
  cada servidor, uma conta de varredura que aceite login com chave. No Linux não se usam
  senhas.

O [guia de instalação](install.md) lista os detalhes técnicos para o seu administrador de TI.

Abra o cartão **Olhar dentro dos seus computadores (verificações com credenciais)**. Cinco abas
guiam você pelas etapas: **Permissão**, **Dados de login**, **Identidade do servidor**,
**Verificações de administrador** e **Revisar e executar**.

![O cartão de verificações com credenciais com as suas cinco abas](../../../tools/axoltek/tutorial/img/pt/cred-overview.png)

**Computadores Windows que não estão em um domínio** (em casa ou em um pequeno escritório) também podem ser verificados, por uma conexão HTTPS criptografada e com uma conta local em cada computador. A etapa 2 explica como.

<!-- section: step1-permission -->
## Etapa 1: Escolher em quais computadores pode ser feito login

1. Marque **Computadores Windows**, **Servidores Linux / Unix** ou ambos. Marque apenas o
   que o proprietário autorizou por escrito.
2. As suas marcações são salvas assim que você as altera. O rótulo no topo do cartão fica verde quando o registro de permissão salvo cobre todos os tipos de computador marcados; uma nota amarela avisa quando as marcações e o registro não coincidem.

![Etapa 1: escolher computadores Windows e servidores Linux](../../../tools/axoltek/tutorial/img/pt/cred-step1-permission.png)

<!-- section: step1-record -->
## Etapa 1 (continuação): Registrar a permissão por escrito

Abaixo das caixas de seleção fica **Permissão por escrito (registro de autorização)**. O Axoltek
usa esse registro para decidir em quais computadores pode fazer login e por quanto tempo.

1. Clique em **Abrir o modelo de permissão (peça ao seu advogado para revisá-lo)**. Preencha o
   modelo, mande assiná-lo e guarde a cópia assinada.
2. Digite o nome, o cargo e a organização da pessoa que deu a permissão.
3. Em **A pessoa deu a permissão como**, escolha **Proprietário destes computadores** ou
   **Alguém a quem o proprietário deu essa responsabilidade (delegado)**. No caso de uma
   delegação, digite também a referência dela, por exemplo um número de contrato.
4. Digite a **Referência do documento assinado** e a **Data da assinatura**.
5. Escolha o documento assinado com **Escolha o documento assinado para calcular a impressão
   digital dele**. O arquivo fica no seu computador: a página apenas calcula a impressão digital
   SHA-256 dele, para que qualquer alteração posterior no documento possa ser detectada.
6. Defina quando a permissão começa e termina. O Axoltek não faz login nos computadores fora
   dessas datas.
7. Liste os computadores Windows e os servidores Linux abrangidos, um endereço ou faixa por
   linha, por exemplo `192.0.2.10` ou `192.0.2.0/24`. Digite o nome da conta de varredura, nunca
   uma senha. Para computadores Windows, escolha também o **Método de login**: **HTTPS
   criptografado (recomendado)**, ou **Kerberos (domínio do Windows)** ou **Negotiate (domínio
   do Windows)** se os computadores fizerem parte de um domínio Windows.
8. Se alguns computadores forem cuidados por outra pessoa, como um fornecedor de TI ou uma empresa
   de nuvem, clique em **Adicionar um sistema administrado por outra pessoa** e registre também o
   consentimento dela.
9. Digite o seu nome em **Registrado por (seu nome)** e clique em **Salvar o registro de
   permissão**.

Se faltar alguma coisa, a página lista o que corrigir primeiro.

![O formulário de permissão por escrito](../../../tools/axoltek/tutorial/img/pt/cred-step1-record.png)

<!-- section: step2-windows -->
## Etapa 2: Dados de login para computadores Windows

Primeiro escolha **Estes computadores estão em um domínio Windows** ou **Estes computadores não estão em um domínio (casa / pequeno escritório)**. Sua escolha é salva na hora. As etapas abaixo são para um domínio; para computadores fora de um domínio, veja a próxima seção.

1. Digite o **Nome do domínio Windows** (o nome completo com os pontos, por exemplo corp.example.com), a **Conta de serviço** e a **Senha da conta de serviço**.
2. Abra **O que será lido** para ver exatamente o que o Axoltek lê: a versão e as atualizações do
   Windows, a lista de programas instalados e as configurações de segurança.
3. Opcional, mas recomendado: digite o endereço de um computador e clique em **Testar em um
   computador**. Isso executa uma única verificação somente leitura apenas nesse computador.

A senha é usada somente nesta execução. Ela nunca é salva, nunca é gravada em um log e nunca é
enviada a um serviço de IA. Por segurança, a caixa da senha é esvaziada depois de um teste, então
digite-a novamente antes de executar a avaliação.

![Etapa 2: dados de login do Windows](../../../tools/axoltek/tutorial/img/pt/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## Computadores Windows fora de um domínio <!-- gui-generated -->

Escolha **Estes computadores não estão em um domínio (casa / pequeno escritório)** para computadores Windows que estão em um grupo de trabalho em vez de um domínio. Para conferir, abra **Configurações > Sistema > Sobre** no computador e selecione **Domínio ou grupo de trabalho**. A janela que se abre mostra **Grupo de trabalho:** (geralmente `WORKGROUP`), o que significa que o computador não está em um domínio, ou então **Domínio:**. O Axoltek então faz login:

- com uma conta padrão separada que existe em cada computador (uma conta local do grupo Usuários de Gerenciamento Remoto), nunca com a sua própria conta;
- somente por HTTPS criptografado (porta `5986`). No registro de permissão (etapa 1), escolha **HTTPS criptografado (recomendado)** como **Método de login**;
- verificando cada certificado. O Axoltek nunca desativa a verificação de certificados, nunca altera a lista de hosts confiáveis (`TrustedHosts`) e nunca altera configurações em nenhum computador.

A janela do Axoltek também mostra esta parte do guia: na etapa 2, abra **Como fazer este computador confiar no certificado de um computador** e pressione **Mostrar os comandos de configuração e limpeza**. Abaixo desse botão, **Criar os comandos** preenche para você o endereço e o nome de um computador, para que você copie cada bloco sem alterá-lo.

**1. Em cada computador a ser verificado**, execute estes comandos uma vez, no PowerShell aberto com **Executar como administrador**. Substitua `192.0.2.14` pelo endereço desse computador, `192.0.2.50` pelo endereço do computador que executa o Axoltek e `PC-NAME` pelo nome desse computador; depois cole o bloco inteiro de uma vez (Ctrl+V) e pressione Enter. O certificado precisa indicar o endereço que você vai digitar no Axoltek. Os comandos primeiro salvam como o gerenciamento remoto está configurado agora (no arquivo `axoltek-winrm-before.xml` da pasta ProgramData), para que a limpeza possa deixá-lo como estava. Eles também deixam a configuração de UAC remoto do Windows como estava, porque ativar o gerenciamento remoto pode alterá-la. Se o gerenciamento remoto já é usado neste computador, por exemplo por outra ferramenta de gerenciamento, pergunte antes a quem o configurou: a configuração substitui qualquer ouvinte HTTPS e remove o não criptografado.

```powershell
# Write down how remote management is set up now, so the clean-up can put it back
$svc = Get-Service WinRM
$state = [ordered]@{
  StartType = [string]$svc.StartType
  Running   = ($svc.Status -eq "Running")
  Listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { $_.Keys -join ";" })
  HttpRules = @(Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
                Where-Object Enabled -eq "True" | ForEach-Object Name)
}

# Standard scanning account (not an administrator), member of Remote Management Users (S-1-5-32-580)
$pw = Read-Host -AsSecureString "Password for the scanning account"
New-LocalUser -Name "axoltek-scan" -Password $pw -Description "Axoltek read-only scan account"
Add-LocalGroupMember -SID "S-1-5-32-580" -Member "axoltek-scan"
Remove-Variable pw

# Turn on Windows Remote Management, then put remote UAC back exactly as it was
$uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacBefore = (Get-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
Enable-PSRemoting -SkipNetworkProfileCheck -Force
if ($null -eq $uacBefore) { Remove-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue }
else { Set-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -Value $uacBefore }

# Certificate that names this computer's address and name; it can only identify this server
# (not a certificate authority, server authentication only), its private key cannot be exported
$cert = New-SelfSignedCertificate -CertStoreLocation Cert:\LocalMachine\My -Subject "CN=PC-NAME" `
  -TextExtension @("2.5.29.17={text}IPAddress=192.0.2.14&DNS=PC-NAME",
                   "2.5.29.19={critical}{text}ca=false",
                   "2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
  -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# No unencrypted listener (skip this if something else on this computer uses it), and switch off
# the built-in unencrypted remote management firewall rules that were not on before
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains "Transport=HTTP" } |
  Remove-Item -Recurse -Force
Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
  Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule

# Port 5986 from the computer that runs Axoltek only
New-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 `
  -RemoteAddress 192.0.2.50 -Action Allow

# Save the earlier state and this certificate's thumbprint for the clean-up
$state.Thumbprint = $cert.Thumbprint
[pscustomobject]$state | Export-Clixml "$env:ProgramData\axoltek-winrm-before.xml"

# Public certificate only (no private key) for the computer that runs Axoltek; write down the thumbprint
Export-Certificate -Cert $cert -FilePath "$env:PUBLIC\PC-NAME-winrm.cer"
$cert.Thumbprint
```

`-SkipNetworkProfileCheck` permite ativar o gerenciamento remoto mesmo quando o Windows trata a rede como pública. Em uma rede pública, o Windows então abre a sua regra de firewall interna de gerenciamento remoto (não criptografada, porta `5985`) para os outros computadores da mesma rede local. Os comandos removem o ouvinte não criptografado e desativam de novo essas regras internas na mesma hora (a menos que já estivessem ativas), de modo que só a porta `5986` fica aberta, para o computador que executa o Axoltek.

O certificado é limitado de propósito: ele é marcado como "não é uma autoridade de certificação", só pode servir para identificar um servidor, a chave privada dele não pode ser exportada e ele expira após 30 dias. Para criar um certificado novo mais tarde, por exemplo para um endereço novo, execute primeiro a limpeza abaixo e depois a configuração de novo.

**2. No computador que executa o Axoltek**, copie o arquivo `.cer` da pasta Pública do computador verificado (por exemplo, com um pendrive USB) para a sua pasta **Downloads**; o comando abaixo procura o arquivo ali, então mude o caminho se colocá-lo em outro lugar. Clique duas vezes nele, confira na guia **Detalhes** que a impressão digital é a que o último comando mostrou e anote a impressão digital para a limpeza. Depois importe-o só para a sua própria conta de usuário, em uma janela normal do PowerShell. O Windows pede que você confirme:

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

Assim a sua conta de usuário confia nesse único certificado (`Cert:\CurrentUser\Root`, o repositório Autoridades de Certificação Raiz Confiáveis). O Windows verifica conexões HTTPS com esse repositório; um certificado que está só em Pessoas Confiáveis não basta. O risco: um certificado nesse repositório normalmente pode garantir outros certificados. Se não estiver limitado, quem tiver a chave privada dele poderia criar certificados em que a sua conta confia para qualquer computador ou site, e não só para aquele computador. Os comandos de configuração limitam este certificado para que ele não possa garantir outros certificados e a chave privada dele não possa sair daquele computador. Não importe um certificado criado de outra forma, e remova-o quando a avaliação terminar.

**3. No Axoltek, etapa 2:** digite o nome da conta `axoltek-scan` (quando vários computadores têm o mesmo nome de conta e a mesma senha) ou `PC-NAME\axoltek-scan` (um só computador), depois a senha, e clique em **Testar em um computador**.

**Contas de administrador.** Por padrão, o Windows bloqueia os direitos de administrador remotos de contas locais (UAC remoto), então uma conta de administrador local é recusada com "acesso negado". Também não use a conta Administrador interna: o Windows não aplica esse bloqueio a ela, então ela faria login com todos os direitos de administrador. Use a conta padrão de verificação: ela consegue ler quase tudo, e algumas configurações, por exemplo a criptografia de disco, podem aparecer como "não avaliadas". Desativar o UAC remoto (`LocalAccountTokenFilterPolicy`) é decisão do proprietário: enfraquece a proteção do computador, e o Axoltek nunca o altera.

**Quando a avaliação terminar**, desfaça a configuração. No computador verificado, os comandos removem só o que a configuração criou: eles encontram o ouvinte HTTPS e o certificado pela impressão digital salva durante a configuração, então os outros certificados e ouvintes não são tocados. Depois deixam o gerenciamento remoto como estava antes. Se ele estava desativado, desativam de novo: a comunicação remota do PowerShell é desativada, as regras de firewall internas de gerenciamento remoto são desativadas e o serviço Gerenciamento Remoto do Windows é parado e volta ao tipo de inicialização anterior. Se ele já era usado, continua ativo e o ouvinte não criptografado é recriado, se existia um. No computador que executa o Axoltek, substitua `THUMBPRINT` pela impressão digital que você anotou.

```powershell
# On the checked computer (PowerShell as administrator)
$saved = "$env:ProgramData\axoltek-winrm-before.xml"
$state = Import-Clixml $saved
# Only the HTTPS listener and the certificate that the setup made (found by the saved thumbprint)
Get-WSManInstance -ResourceURI winrm/config/listener -Enumerate |
  Where-Object { $_.CertificateThumbprint -eq $state.Thumbprint } |
  ForEach-Object { Remove-WSManInstance -ResourceURI winrm/config/listener -SelectorSet @{ Address = $_.Address; Transport = $_.Transport } }
Remove-Item "Cert:\LocalMachine\My\$($state.Thumbprint)"
Remove-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS"
Remove-Item "$env:PUBLIC\PC-NAME-winrm.cer"
Remove-LocalUser -Name "axoltek-scan"

# Put remote management back as it was before the setup
if ($state.Listeners -match "Transport=HTTP(;|$)") {
  # It was in use with an unencrypted listener: put that listener back
  New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force
}
if (-not ($state.Running -and $state.Listeners)) {
  # It was off: switch it off again
  Disable-PSRemoting -Force
  Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
    Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule
  Stop-Service WinRM
  Set-Service WinRM -StartupType $state.StartType
}
Remove-Item $saved

# On the computer that runs Axoltek (normal PowerShell): replace THUMBPRINT with the thumbprint you wrote down
Remove-Item Cert:\CurrentUser\Root\THUMBPRINT
Remove-Item "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer"
```

<!-- section: step2-linux -->
## Etapa 2: Dados de login para servidores Linux

1. Digite o **Nome de usuário nos servidores**.
2. Em **Como o Axoltek deve fazer login?**, escolha uma opção:
   - **Usar o meu agente SSH (recomendado).** A sua chave fica no agente SSH. Escolha qual chave o
     agente deve usar.
   - **Usar um arquivo de chave.** Escolha uma chave da sua pasta .ssh. Só o nome e a impressão
     digital da chave são mostrados; a chave privada nunca é lida pela página nem enviada para
     lugar algum.
   - **Criar uma chave de varredura para mim.** Veja a próxima seção.
3. Clique em **Atualizar as chaves e o estado do agente** se acabou de adicionar uma chave.
4. Teste um servidor com **Testar em um computador**. Para isso, a identidade do servidor precisa
   ter sido marcada como confiável antes (etapa 3).

![Etapa 2: opções de login no Linux](../../../tools/axoltek/tutorial/img/pt/cred-step2-linux.png)

<!-- section: step2-create-key -->
## Criar uma chave de varredura

Se não tiver uma chave, escolha **Criar uma chave de varredura para mim** e clique em **Criar a
chave de varredura**. O Axoltek cria uma chave nova na sua pasta .ssh. Ele nunca substitui uma
chave existente.

A página mostra então:

- a **Chave pública (pode ser compartilhada com segurança)**;
- uma **Linha para o arquivo authorized_keys do servidor (restrita a este computador)** já pronta.
  Essa linha só permite que a chave faça login a partir do seu computador e bloqueia o
  encaminhamento e as funções de terminal de que uma verificação não precisa.

Clique em **Copiar** e envie a linha ao administrador do servidor. Ele a acrescenta como uma linha
ao arquivo `.ssh/authorized_keys` na pasta pessoal da conta de varredura em cada servidor. Quando
ele confirmar, volte e clique em **Testar em um computador**.

Esta chave de varredura não tem frase secreta, então qualquer pessoa que consiga ler a sua pasta
de usuário poderia usá-la. Mantenha o seu computador bloqueado e apague a chave quando a avaliação
terminar.

![Criar uma chave de varredura, com a linha para o administrador do servidor](../../../tools/axoltek/tutorial/img/pt/cred-step2-create-key.png)

<!-- section: step3-identity -->
## Etapa 3: Confirmar a identidade dos seus servidores

Esta etapa garante que o Axoltek está falando com o seu servidor verdadeiro e não com um impostor.

1. Clique em **Verificar servidores**. Deixe a caixa de endereço vazia para usar os servidores
   encontrados pela descoberta.
2. A tabela mostra cada servidor, a sua **Impressão digital da identidade** e uma **Situação**:
   - **Nova**: vista pela primeira vez;
   - **Já confiável**: você a aprovou antes;
   - **MUDOU**: a identidade é diferente da que você aprovou (veja abaixo).
3. Se puder, peça ao seu administrador que execute este comando no servidor e compare a impressão
   digital:

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. Marque **Confiar** em cada servidor que reconhecer, ou clique em **Confiar nos novos
   servidores** e confirme.
5. Clique em **Salvar os servidores confiáveis**.

Os servidores em que você não confia são ignorados, e o relatório informa isso.

![Etapa 3: a tabela de identidade dos servidores](../../../tools/axoltek/tutorial/img/pt/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## Se a identidade de um servidor MUDOU

Um servidor cuja identidade **MUDOU** fica bloqueado. O Axoltek não faz login nele. Uma identidade
alterada pode significar que o servidor foi reinstalado ou que alguém está se passando pelo seu
servidor.

Pergunte primeiro ao seu administrador. Somente se ele confirmar que o servidor foi reinstalado ou
recebeu chaves novas, clique em **Substituir identidade confiável** e confirme. A substituição fica
registrada no log de evidências.

![Um servidor cuja identidade MUDOU, com o botão Substituir identidade confiável](../../../tools/axoltek/tutorial/img/pt/cred-step3-changed.png)

<!-- section: step4-admin -->
## Etapa 4: Verificações de administrador (opcional)

Algumas configurações, como as regras de firewall e as configurações efetivas do SSH, só podem ser
lidas com direitos de administrador. Esta etapa vem **desativada por padrão**, e deixá-la
desativada é seguro: essas configurações aparecem como "não avaliadas" no relatório.

Se você ativar **Permitir estes comandos de administrador somente leitura (sudo)**, o Axoltek pede
ao sudo que execute apenas os cinco comandos somente leitura listados na página, e nada mais. O seu
administrador precisa autorizá-los primeiro: clique em **Copiar** ao lado da linha destinada ao
administrador e envie-a a ele. Ela autoriza exatamente esses comandos e nada mais.

![Etapa 4: as verificações de administrador opcionais e a sua lista de comandos](../../../tools/axoltek/tutorial/img/pt/cred-step4-sudo.png)

<!-- section: step5-review -->
## Etapa 5: Revisar e executar

A revisão mostra em quais computadores o Axoltek vai fazer login, de que forma e por quanto tempo a
permissão é válida. Também mostra **Dados de vulnerabilidade neste computador**: quão recentes
estão as listas públicas de correções de segurança. Se estiverem ausentes ou antigas, clique em
**Baixar os dados de vulnerabilidade mais recentes**. Veja
[Dados de vulnerabilidade](vulnerability-content.md).

Quando tudo estiver certo, clique em **Executar a avaliação** e confirme. Os dados de login são
usados somente nesta execução e nunca são salvos.

![Etapa 5: a revisão, com o estado dos dados de vulnerabilidade](../../../tools/axoltek/tutorial/img/pt/cred-step5-review.png)

<!-- section: results -->
## Depois da execução: Resultados com credenciais

O painel **Resultados com credenciais** lista cada computador, como o Axoltek fez login, o
resultado e **O que fazer** quando o login não funcionou. Por exemplo:

- "Não foi possível alcançar o servidor...": verifique se o computador está ligado e se a conexão
  (WinRM no Windows, SSH no Linux) é permitida pelo firewall dele.
- "...não aceitou o nome ou a senha da conta de varredura" (Windows) ou "O servidor não aceitou
  a chave" (Linux): verifique o nome da conta e a senha, ou peça ao seu administrador que
  acrescente a chave pública.
- "A identidade deste servidor ainda não foi aprovada...": marque o servidor como confiável na
  etapa 3 e execute de novo.

**Verificar novamente com os dados de vulnerabilidade mais recentes** compara os resultados
salvos com dados de vulnerabilidade mais novos sem contatar nenhum computador. A página
[Solução de problemas](troubleshooting.md) lista todas as mensagens.

![O painel Resultados com credenciais](../../../tools/axoltek/tutorial/img/pt/cred-results.png)

Para computadores Windows fora de um domínio você também pode ver:

- "...não confia no certificado...": confie no certificado daquele computador como descrito na etapa 2 e teste de novo.
- "...não indica o endereço usado...": digite o endereço que o certificado indica, ou peça ao proprietário um certificado novo que o inclua.
- "O computador recusou o login (acesso negado)...": confira o nome da conta e a senha e se a conta está no grupo Usuários de Gerenciamento Remoto; não use uma conta de administrador local.

<!-- section: privacy -->
## O que é salvo e o que não é

- **Salvo** na pasta do engajamento: a lista de programas e atualizações instalados, as
  configurações lidas, as identidades de servidores confiáveis e um registro de cada comando que o
  Axoltek executou.
- **Nunca salvo:** senhas e chaves privadas. Elas nunca são gravadas em disco, em logs ou
  em relatórios e nunca são enviadas a um serviço de IA.

Em alguns países, a lista de programas pode ser um dado pessoal (por exemplo, no computador de um
funcionário). Trate a pasta do engajamento como confidencial.

<!-- section: turn-off -->
## Desativar

Desmarque os tipos de computador na etapa 1 (a alteração é salva na hora). A próxima execução verifica todos os computadores apenas de fora. Quando a avaliação
terminar, peça ao seu administrador que remova a conta ou a chave de varredura dos servidores.
