<!-- translation: lang=pt source=docs/user/en/troubleshooting.md source-sha256=d727dd9d2bce status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Solução de problemas

[Voltar ao índice do guia](index.md)

Encontre o problema que está vendo e siga os passos. Se um cartão mostrar uma mensagem que você não
entende, pressione primeiro o botão **(i)** dele.

<!-- section: gui-wont-open -->
## A janela não abre

1. Verifique se o Python está instalado: veja o [guia de instalação](install.md).
2. Inicie novamente `easy-gui.bat` (Windows) ou `./easy-gui.sh` (macOS e Linux) e leia a mensagem
   na janela de console que se abre com ele.
3. Se o navegador mostrar uma página bloqueada, o link de acesso já foi usado ou tem mais de
   5 minutos. Pressione Enter na janela de console e abra o novo link que ela mostra.
4. Se o Windows disser que a execução de scripts está desativada, siga a nota sobre permissões de
   scripts no guia de instalação.
5. Se o console disser que o Axoltek já está em execução para esta pasta, use a janela que já está
   aberta em vez de iniciar uma segunda cópia.

### Avançado: pela linha de comando <!-- advanced -->

Para ver quais programas auxiliares faltam, execute isto a partir da pasta do Axoltek:

```powershell
tools\check-prereqs.ps1
```

<!-- section: cloud-synced -->
## "A pasta do trabalho está sincronizada com a nuvem"

A sua pasta de resultados está dentro de uma pasta que um serviço de nuvem, como o OneDrive, copia
para a internet. Os resultados descrevem a sua rede, por isso o Axoltek para antes da execução.
Pressione **Usar uma pasta local (recomendado)**. Use **Avançado: ignorar com um motivo** apenas se
a sua organização tiver aprovado salvar resultados nesse serviço de nuvem.

<!-- section: stop-flag -->
## Uma execução não começa: sinalizador STOP presente

Depois de uma **Parada de Emergência**, um sinalizador STOP bloqueia novas execuções. Certifique-se
de que a execução anterior terminou mesmo e depois pressione **Limpar sinalizador STOP** no cartão
**01 · Escopo & Engajamento**.

<!-- section: not-authorized -->
## Uma execução não começa: o escopo não está autorizado

Preencha os nomes da organização e do aprovador em **01 · Escopo & Engajamento**, marque a caixa de
confirmação e pressione **Aplicar Autorização**. Se em vez disso abrir o **Assistente de
Configuração**, aceite primeiro as regras de uso aceitável.

<!-- section: tools-missing -->
## Falta uma ferramenta

O registro da execução ou o cartão **Verificação Prévia do Ambiente Auditado** diz que falta um
programa, como o nmap ou o nuclei. Abra o cartão **Ferramentas de Segurança** e pressione
**Instalar** ao lado dele, se esse botão aparecer. Cada ferramenta tem um botão (i) com passos
manuais para o seu sistema operacional.

<!-- section: cred-tier -->
## As verificações com credenciais dizem "Disponível no Nível 2"

Escolha **Nível 2** em **02 · Nível de Execução & Governança**. As verificações com credenciais não
estão disponíveis no Nível 1.

<!-- section: cred-permission -->
## "Corrija isto primeiro" ao salvar o registro de permissão

A página lista cada item faltante, por exemplo o nome da pessoa que deu a permissão, as datas, a
referência do documento assinado ou pelo menos um endereço abrangido. Preencha-os e pressione
**Salvar o registro de permissão** de novo. A data de fim precisa ser posterior à data de início.

<!-- section: windows-signin -->
## Não foi possível verificar um computador Windows

O painel **Resultados com credenciais** mostra uma mensagem para cada computador e o que fazer.
Observe o início da mensagem:

- "Não foi possível alcançar o computador pelo Gerenciamento Remoto do Windows (WinRM)...":
  verifique se o computador está ligado, se o Gerenciamento Remoto do Windows está ativado (o seu
  administrador pode ativá-lo com uma política de grupo) e se o firewall dele o permite.
- "O computador não aceitou o nome ou a senha da conta de varredura": verifique o nome e a senha
  da conta de serviço. A conta precisa de direitos de administrador local nesse computador.
- "O método de login não é permitido...": escolha HTTPS, Kerberos ou Negotiate como **Método de
  login** do Windows no registro de permissão (veja a etapa 1 do guia de verificações
  com credenciais). O Axoltek nunca usa conexões sem criptografia.
- "O Windows recusou a conexão porque este computador precisaria primeiro ser adicionado à sua lista
  de hosts confiáveis...": escolha o **Método de login** HTTPS ou Kerberos no registro de
  permissão. O Axoltek nunca altera a lista de hosts confiáveis do Windows.
- "O PowerShell não foi encontrado neste computador de varredura...": instale o PowerShell 7 no
  computador que executa o Axoltek e tente de novo. O Windows normalmente já inclui o Windows
  PowerShell, então no Windows isso costuma significar que ele foi removido ou bloqueado.
- "O computador demorou demais para responder...": o computador pode estar ocupado. Tente de novo
  mais tarde ou use **Testar em um computador**.

<!-- section: linux-signin -->
## Não foi possível verificar um servidor Linux

O painel **Resultados com credenciais** mostra uma mensagem para cada servidor. Observe o início da
mensagem:

- "Não foi possível alcançar o servidor na porta SSH": verifique se o servidor está ligado e se o
  SSH (porta 22) está aberto para o seu computador.
- "O servidor não aceitou a chave...": peça ao seu administrador que acrescente a chave pública da
  etapa 2 ao arquivo `authorized_keys` da conta de varredura, e verifique o nome de usuário.
- Se escolheu o agente SSH, verifique se a chave foi adicionada a ele:

  ```
  ssh-add -l
  ```

- "O cliente OpenSSH não está presente neste computador": instale o cliente OpenSSH no seu
  computador (Windows: Configurações, Sistema, Recursos opcionais).
- "A identidade deste servidor ainda não foi aprovada...": marque o servidor como confiável no
  etapa 3 das verificações com credenciais e execute de novo.
- "O servidor demorou demais para responder": o servidor pode estar ocupado ou lento. Tente de novo
  mais tarde.

<!-- section: identity-changed -->
## A identidade de um servidor MUDOU

Não substitua a identidade a menos que o seu administrador confirme que o servidor foi reinstalado
ou recebeu chaves novas. Uma identidade alterada também pode significar que alguém está se passando
pelo seu servidor. Quando o seu administrador confirmar, use **Substituir identidade confiável** na
etapa 3.

<!-- section: sudo -->
## As verificações de administrador mostram "não avaliadas"

Isto é esperado quando as verificações de administrador da etapa 4 estão desativadas. Se estiverem
ativadas e mesmo assim falharem, peça ao seu administrador que acrescente exatamente a linha
mostrada na etapa 4, ou desative as verificações de administrador.

<!-- section: vulndata -->
## Os dados de vulnerabilidade estão ausentes ou desatualizados

Pressione **Baixar os dados de vulnerabilidade mais recentes** na etapa 5 das verificações
com credenciais. Se o download falhar, verifique a sua conexão com a internet ou peça ao seu
administrador de TI que libere as fontes de download listadas no
[guia de instalação](install.md). Enquanto os dados não forem baixados, as atualizações faltantes
não podem ser confirmadas, e o relatório informa isso.

<!-- section: frameworks-empty -->
## A lista de frameworks está vazia

Pressione **Recarregar lista** em **Frameworks no relatório**. Se continuar vazia, reinicie a
janela do Axoltek.

<!-- section: pack -->
## Não é possível gerar o pacote de evidências

- Execute primeiro uma avaliação. O pacote é gerado a partir de um relatório existente.
- Se marcou **Assinar o pacote com minha chave de operador**, verifique a frase secreta.
- O pacote é gravado na pasta `report` do engajamento. Verifique se há espaço livre suficiente no
  disco.

<!-- section: language -->
## Algum texto ainda está em inglês

As traduções são traduções automáticas que aguardam revisão por falantes nativos, e funções novas
podem mostrar texto em inglês até que a tradução delas seja acrescentada. Os detalhes dos achados
nos relatórios (títulos, descrições e passos de correção) são mostrados em inglês de propósito, para
que cada relatório e cada versão por público usem o mesmo texto. O texto em inglês é a referência.

<!-- section: getting-help -->
## Obter mais ajuda

- Leia o botão (i) do cartão que está usando.
- O [início rápido](quickstart.md) explica os mesmos passos para a linha de comando.
- Para relatar um problema de segurança no próprio Axoltek, siga a
  [política de segurança](../../../SECURITY.md).
