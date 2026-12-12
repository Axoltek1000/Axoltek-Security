<!-- translation: lang=pt source=docs/user/en/user-guide.md source-sha256=018a9d5d7031 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Usar a janela do Axoltek

[Voltar ao índice do guia](index.md)

*As capturas de tela estão sendo adicionadas. Até lá, as imagens desta página podem não aparecer.*

Esta página leva você do primeiro início ao seu primeiro relatório. Os nomes dos cartões aparecem
em **negrito**, exatamente como aparecem na janela.

<!-- section: before-you-start -->
## Antes de começar

- Instale o Axoltek conforme descrito no [guia de instalação](install.md). O
  [início rápido](quickstart.md) tem os mesmos passos para quem prefere a linha de comando.
- Certifique-se de que tem permissão para verificar a rede. Na sua própria rede doméstica, você
  tem. Em uma empresa, obtenha primeiro a permissão por escrito do proprietário.
- Feche outros programas que usam muito tráfego de rede. Uma verificação pode levar de alguns
  minutos a uma hora, conforme o tamanho da rede e o perfil de velocidade.

<!-- section: open-gui -->
## Abrir a janela

No Windows, clique duas vezes em `easy-gui.bat` na pasta do Axoltek. No macOS ou no Linux, execute
`./easy-gui.sh` a partir da pasta do Axoltek. Abre-se uma pequena janela de console e, em seguida,
o seu navegador mostra a janela do Axoltek. Ela funciona apenas no seu próprio computador; não é
um site na internet.

`easy-run.bat` (ou `./easy-run.sh` no macOS ou Linux) abre a mesma janela. Tudo é informado na
janela: o nome de quem aprova, o que testar, a lista de exclusão, a janela de testes e as confirmações
de nível 3. Você nunca precisa abrir nem editar um arquivo. Antes de uma execução, a lista **Pronto
para executar?** mostra o que ainda falta, e o botão **Corrigir** leva você ao lugar certo. O
executor de console somente texto é apenas para uso avançado (`easy-run.bat --console`).

O navegador abre o Axoltek por meio de um link privado de acesso. Cada link funciona uma única vez
e expira após 5 minutos, e qualquer outro navegador vê uma página bloqueada. Se precisar de um
link novo, pressione Enter na janela de console e abra o link que ela mostra. Mantenha a janela de
console aberta enquanto usa o Axoltek.

Se o Axoltek já estiver em execução para esta pasta, um segundo início é interrompido e informa
onde está a cópia em execução.

<!-- section: setup-wizard -->
## O assistente de configuração (primeiro início)

Na primeira vez que você abre o Axoltek, aparece o **Assistente de Configuração**. Você pode
abri-lo de novo a qualquer momento com o botão **Assistente de Configuração** no topo da janela.

1. **0. Uso aceitável (obrigatório).** Leia as regras curtas. Marque **Li a política de uso
   aceitável e concordo em segui-la** e pressione **Aceitar e continuar**. Nada mais funciona até
   você aceitar.
2. **1. Hardware do Sistema & Nível Local.** O Axoltek analisa a memória e a placa de vídeo do seu
   computador para sugerir quais modelos de IA locais ele consegue executar. Não é preciso alterar
   nada.
3. **2. Status do Provedor Verificado.** Mostra quais assistentes de IA estão disponíveis. A IA é
   opcional. Se quiser uma IA privada no seu próprio computador, o assistente mostra como instalar
   o Ollama.
4. **3. Jurisdição & Perfil de Política de Modelos de IA.** Escolha as regras que se aplicam ao
   lugar onde você está, para que só sejam sugeridos modelos de IA adequados.
5. **4. Modelos Recomendados (Por Função).** Opcional. Baixa um modelo de IA local sugerido somente
   depois que você concordar.
6. Pressione **Aplicar Configuração**, ou **Fechar** para pular as partes opcionais.

![O primeiro passo do assistente de configuração: as regras de uso aceitável](../../../tools/axoltek/tutorial/img/pt/setup-wizard-aup.png)

<!-- section: language -->
## Escolher o idioma

Use a lista de idiomas no topo da janela. A janela muda de idioma imediatamente. Os relatórios que
você criar depois usam o mesmo idioma nos títulos e rótulos.

![A lista de idiomas no topo da janela](../../../tools/axoltek/tutorial/img/pt/language-select.png)

<!-- section: start-guide -->
## "Por onde começo?"

O painel **Por onde começo?** no topo lista objetivos comuns, por exemplo **Verificar minha rede
doméstica ou de pequeno escritório** ou **Compartilhar resultados com a diretoria, um auditor ou
uma seguradora**. Cada objetivo indica quais cartões usar, em que ordem, e quais cartões pode
ignorar. Você só precisa de alguns cartões.

O botão **Visita guiada** no topo da janela mostra o mesmo percurso como uma breve apresentação de
slides.

![O painel "Por onde começo?" com a sua lista de objetivos](../../../tools/axoltek/tutorial/img/pt/start-guide.png)

<!-- section: scope -->
## Passo 1: Escopo & Engajamento

O cartão **01 · Escopo & Engajamento** registra o que você está verificando e quem autorizou.

1. Digite o **Nome da Organização / Patrimônio Avaliado**, por exemplo o nome da sua empresa ou
   "Rede doméstica".
2. Digite o **Nome & Cargo do Aprovador Autorizado**: a pessoa que autorizou a verificação. Na sua
   própria casa, essa pessoa é você.
3. O e-mail e o endereço de contato são opcionais.
4. Marque **Confirmo que estou autorizado a avaliar a organização / patrimônio nomeado acima e
   aceito as regras de engajamento desta avaliação.**
5. Pressione **Aplicar Autorização**. O cartão passa a mostrar que o escopo está autorizado.

O Axoltek encontra a sua rede sozinho. Se a rede for grande, você pode digitar um intervalo de
endereços em **Limitar a varredura a uma sub-rede (opcional)**. Um intervalo digitado nunca é
verificado de imediato: ele aparece em **Propostas de Escopo Pendentes**, e você o aceita primeiro.
Nada amplia o escopo automaticamente.

![O cartão Escopo & Engajamento com a caixa de autorização marcada](../../../tools/axoltek/tutorial/img/pt/scope-card.png)

<!-- section: tier -->
## Passo 2: Nível de Execução

O cartão **02 · Nível de Execução & Governança** define até onde a verificação pode ir.

- **Nível 1 (Varredura de Postura Autônoma Somente Leitura)** apenas observa. Encontra
  dispositivos e fraquezas conhecidas sem tentar invadir. Escolha o Nível 1 na sua primeira
  execução.
- **Nível 2 (Validação Ativa Controlada)** acrescenta testes práticos, mas apenas as tarefas que
  você marcar. Também é necessário para as verificações com acesso descritas em
  [Olhar dentro dos seus computadores](credentialed-collection.md).
- **Nível 3 (Enrijecimento Final & Revisão Purple-Team)** precisa da aprovação de duas pessoas
  diferentes e destina-se a revisões formais.

**Apenas plano (simulação)** mostra o que seria executado sem tocar em nada. Não gera um
relatório.

![O cartão Nível de Execução com o Nível 1 selecionado](../../../tools/axoltek/tutorial/img/pt/tier-card.png)

<!-- section: credentialed -->
## Opcional: olhar dentro dos seus computadores

Uma verificação normal olha os seus computadores de fora, como faria um visitante. Se quiser que
o Axoltek entre nos computadores e leia as atualizações instaladas, os programas e as
configurações de segurança, use o cartão **Olhar dentro dos seus computadores (verificações
com credenciais)**. Ele tem o seu próprio guia em cinco passos:
[Olhar dentro dos seus computadores](credentialed-collection.md). Em uma rede doméstica, você pode
pular esta parte.

<!-- section: ai -->
## Opcional: explicações por IA

O cartão **03 · Síntese de IA & Sessões CLI** pode acrescentar ao relatório explicações em
linguagem simples.

- **Nenhum** não usa IA. O relatório continua completo.
- **Ollama Local** usa um modelo de IA privado no seu próprio computador. Nada sai do seu
  computador.
- As opções de nuvem (Anthropic Claude, Google Gemini, OpenAI ChatGPT) enviam os achados, como
  nomes de computadores e nomes de contas, para essa empresa. Só funcionam depois que você marca a
  caixa de consentimento e pressiona **Aprovar este provedor para o engajamento**. A sua chave de
  API nunca é salva.

O mesmo cartão tem o **Perfil de Velocidade da Verificação**. O perfil **Padrão** é o recomendado.
O **Rápido** é mais veloz, mas pula algumas verificações. O **Profundo** é o mais completo e o mais
lento.

<!-- section: run -->
## Passo 3: Executar a avaliação

Pressione **Executar Avaliação de Segurança**. Fique por perto durante a execução: o Axoltek pode
pedir que você aprove um passo mais arriscado, e um pedido que ninguém responda em 5 minutos é
ignorado com segurança.

- **Parada de Emergência** encerra a execução imediatamente e fecha os programas de verificação.
  Também deixa um sinalizador STOP que bloqueia novas execuções até você limpá-lo no cartão Escopo
  & Engajamento.
- **Começar do Zero** apaga todas as execuções anteriores, os achados, as evidências e as
  configurações. Use-o apenas quando quiser mesmo recomeçar.

![Os botões de execução e o perfil de velocidade](../../../tools/axoltek/tutorial/img/pt/run-controls.png)

<!-- section: watch -->
## Passo 4: Acompanhar o progresso

O cartão **Etapas de Execução & Status ao Vivo** mostra a etapa atual, um cronômetro e um registro
ao vivo. Quando a execução termina, um resumo mostra quantos achados existem, quais ações a
proteção de segurança bloqueou e eventuais avisos.

![O cartão de status ao vivo durante uma execução](../../../tools/axoltek/tutorial/img/pt/stepper-live.png)

<!-- section: adaptive-defence -->
## Opcional: defesa adaptativa

Marque **Defesa adaptativa (nível 1, verificações seguras automáticas)** logo acima do botão de execução
para que os ajudantes do Axoltek acompanhem o que a verificação encontrou. Eles seguem regras fixas
e não usam IA, a menos que você escolha um modelo de IA verificado deste computador no console de defesa
(veja abaixo). Sozinhos, só fazem verificações seguras de somente leitura e escrevem
arquivos de plano; tudo o que tiver mais risco aparece como uma recomendação para uma pessoa decidir.
A opção vem desligada e não é lembrada para a próxima execução.

Abra a aba **03 · Console de defesa (defesa adaptativa)** para acompanhá-los:

- **O que está fazendo agora** é uma lista ao vivo. Pressione **Por quê?** em uma linha para ver o
  motivo e as evidências.
- **Feito e comprovado** lista as verificações feitas e o que uma segunda verificação mostrou.
- **Auditoria** mostra se o registro de atividade continua íntegro.
- **Pausar** deixa a etapa atual terminar e não inicia nada novo; **Retomar** continua. O botão
  vermelho **STOP** encerra a execução inteira na hora, como a parada de emergência.

O relatório ganha uma seção **Defesa adaptativa** com as mesmas etapas, rodada por rodada. As versões
para a diretoria, a seguradora e o regulador deixam esse detalhe de fora.

**Opcional: um modelo de IA local.** O cartão **Configurações de IA da defesa** na mesma aba vem
desligado. Primeiro abra **Verificar um modelo de IA**, escolha um modelo que já esteja instalado neste
computador e pressione **Verificar este modelo** (usa apenas dados de exemplo inventados e não baixa
nada). Só um modelo aprovado para uma tarefa pode ser escolhido para essa tarefa. A IA então apenas põe
em ordem as etapas seguras do próprio Axoltek e escreve notas curtas em inglês; cada linha da lista ao
vivo diz se foi a IA ou uma regra fixa que a escolheu. **A IA escreve os próprios scripts de
verificação** fica acinzentado na velocidade Suave e, em Padrão ou Rápida, só funciona enquanto você
está no aplicativo: se você o fechar, ocultar ou deixar parado por 10 minutos, nenhum script escrito
pela IA é executado.

![O console de defesa com a lista ao vivo](../../../tools/axoltek/tutorial/img/pt/defence-console.png)

Para que um modelo aprovado em todas as tarefas ligue a defesa adaptativa por padrão neste computador, marque **Usar também esta verificação como a verificação de liberação de IA neste computador** antes de clicar em **Verificar este modelo**. Até o proprietário configurar as chaves, este resultado é protegido apenas por uma soma de verificação, não por uma assinatura.

![Configurações de IA da defesa / Verificar um modelo de IA](../../../tools/axoltek/tutorial/img/pt/defence-ai-settings.png)

**Precisa do seu OK.** As etapas com mais risco (nível 2 e nível 3) nunca são executadas sozinhas: cada uma vira um
cartão na lista **Precisa do seu OK** da mesma aba. Um cartão diz o que vai acontecer, por quê, o que acontece se
você disser não, como desfazer e quem precisa aprovar. Digite seu nome completo e pressione **Aprovar**, **Pular**
ou **Rejeitar**. Um cartão que ninguém decide a tempo é pulado e nada é executado. Alguns cartões são apenas
recomendações nesta versão e não têm o botão **Aprovar**. Uma etapa de nível 3 precisa de duas pessoas diferentes:
depois de aprová-la, pressione **Enviar link para o telefone**. Um link de uso único vai para o telefone da segunda
pessoa, que confirma lá com o próprio nome; ele nunca é mostrado no aplicativo. Sem uma segunda pessoa, a etapa
continua sendo uma recomendação. As etapas aprovadas são executadas durante uma execução acompanhada ou quando você
pressiona **Fazer agora as etapas aprovadas**. Desta forma só são executados passos de nível 2. Os passos de nível 3 são registrados como aprovados; só são executados os planos de contenção, como descrito abaixo em **Contenção real**.

![Cartões de Precisa do seu OK](../../../tools/axoltek/tutorial/img/pt/defence-approvals.png)

**Política de nível 2 assinada.** Se você aprova sempre a mesma verificação de nível 2 de baixo risco, o cartão
**Política de nível 2 assinada** permite autorizá-la com antecedência. Escolha o que pode acontecer, em quais
dispositivos, quantas vezes e por quantos dias (no máximo 30), pressione **Mostrar em palavras simples** e leia o
resultado. Depois digite seu nome completo e a frase secreta da sua chave de operador e pressione **Assinar e
salvar a política**. Mesmo assim, nada de nível 2 é executado enquanto você está longe do aplicativo, e **Retirar
a política** a desativa de novo a qualquer momento.

![Política de nível 2 assinada](../../../tools/axoltek/tutorial/img/pt/defence-policy-wizard.png)

**Próximos passos prováveis de um atacante.** Depois de uma execução com defesa adaptativa, o cartão **Próximos
passos prováveis de um atacante** mostra até três caminhos que um atacante poderia seguir com mais probabilidade a
partir do que a avaliação encontrou. Cada caminho tem a marca **Previsão**: é deduzido das constatações, não é algo
que tenha acontecido. Cada um mostra as suas fases de ataque, se está aberto, a ser fechado ou fechado, e o que o
Axoltek faz a esse respeito. **Pontos fracos partilhados por vários caminhos** indica os locais onde uma única
correção fecha mais de um caminho. **Cobertura de cada fase do ataque** mostra, para cada fase de um ataque, quantas
deteções, medidas de reforço e iscos a cobrem; uma lacuna significa que nada cobre ainda essa fase.

![Próximos passos prováveis de um atacante e a cobertura das fases do ataque](../../../tools/axoltek/tutorial/img/pt/defence-routes.png)

**Modo de vigilância.** O modo de vigilância está desligado por predefinição. Para o usar, defina **Defesa
adaptativa** como **Por execução e vigiar entre execuções** no cartão **Modo de vigilância**, prima **Começar a
vigiar** e confirme. Enquanto a aplicação está aberta, dá uma olhadela ligeira a cada 15 minutos, verifica uma vez
por dia os dispositivos no âmbito com verificações seguras só de leitura e transforma tudo o resto num cartão em
**Precisa do seu OK**. Nunca altera nada por si. A etiqueta **A vigiar** mostra o seu último sinal de vida; se deixar
de responder, a etiqueta indica-o e a aplicação termina-o. **Parar de vigiar** termina-o a qualquer momento, tal
como **STOP** e a paragem de emergência. Em **Continuar a vigiar com a aplicação fechada**, escreva o seu nome
completo, prima **Criar a tarefa do Windows** e confirme: a tarefa só faz verificações ligeiras, com a sua conta e
sem palavra-passe guardada, e **Remover a tarefa do Windows** retira-a de novo. **O que a vigilância notou** lista
sinais de ataques automatizados. Pode transferir para rever um ficheiro de abrandamento sugerido para um servidor
web; a aplicação nunca o aplica.

![O cartão Modo de vigilância](../../../tools/axoltek/tutorial/img/pt/defence-watch.png)

**Alertas e segunda pessoa.** Um passo de Tier 3 precisa de uma segunda pessoa que confirme no seu próprio
telefone. Em **Alertas e segunda pessoa**, escreva o seu nome completo e o nome completo da segunda pessoa, prima
**Guardar** para cada uma e prima **Mostrar configuração do telefone** para cada pessoa e introduza o servidor e o tópico privado mostrados na aplicação gratuita ntfy no telefone próprio dessa pessoa. Por segurança, o código da segunda pessoa só é mostrado uma vez, logo depois de ser guardado: se for preciso configurar de novo o telefone, prima **Criar um novo código** enquanto ela estiver consigo. Têm de ser
duas pessoas diferentes. Preencha o **Endereço que os telefones usam para chegar ao serviço de alertas** e prima
**Iniciar o serviço de alertas**. Para quando a aplicação fecha ou quando prime **Parar o serviço de alertas**; a
aplicação nunca o inicia por si.

![Alertas e segunda pessoa](../../../tools/axoltek/tutorial/img/pt/defence-alert-setup.png)

**Contenção real.** O Axoltek pode executar um pequeno conjunto fixo de passos de contenção nos seus próprios sistemas, por
exemplo desativar uma conta ou bloquear um endereço por um tempo definido. Prepare isso na mesma aba:

1. Em **Conectores de defesa e cofre**, pressione **Adicionar conector**, preencha o formulário e pressione **Salvar conector**. Os segredos ficam guardados
   criptografados neste computador e nunca mais são mostrados. **Testar conexão** faz uma única verificação somente de leitura.
2. Em **O que a defesa ativa pode fazer (escopo)**, escolha os tipos de ação e os endereços permitidos e pressione **Salvar permissões do escopo**.
3. Em **Pessoas aprovadoras e seus dispositivos**, pressione **Registrar um dispositivo** para cada pessoa aprovadora. O link de registro vai somente para o aplicativo do telefone dessa pessoa; este computador mostra apenas um código de pareamento de 6 dígitos. No próprio telefone, a pessoa abre o link, digita o código de pareamento e o seu nome completo e depois adiciona a chave a um aplicativo autenticador. Ninguém pode fazer isso por outra pessoa a partir deste computador. Mantenha em sigilo o código de configuração do canal de alertas de cada pessoa aprovadora: quem o tiver também poderia registrar o primeiro telefone dessa pessoa.
4. Em **Modo real**, digite o seu nome completo e LIVE e pressione **Ligar o modo real**. A mudança fica registrada. **Desligar o modo real** vale
   na hora. Até lá, cada plano só gera um relatório de simulação e não muda nada.

![Conectores de defesa e cofre](../../../tools/axoltek/tutorial/img/pt/defence-connectors.png)

![Pessoas aprovadoras e seus dispositivos](../../../tools/axoltek/tutorial/img/pt/defence-approver-devices.png)

![Modo real](../../../tools/axoltek/tutorial/img/pt/defence-live-mode.png)

Quando um alerta corresponde a um procedimento fixo, aparece um **Plano de contenção** com o nome do tipo de alerta. As duas pessoas aprovadoras entram na **Sala de crise** com o código do próprio telefone. A primeira pressiona **Aprovar com o código do meu dispositivo** neste computador; depois **Enviar link para o telefone do segundo aprovador** envia um link de uso único para o telefone da segunda pessoa, que lê ali o plano e confirma com o próprio código. Depois que duas pessoas diferentes aprovarem em dois telefones diferentes, pressione **Executar o plano aprovado**. **O que aconteceu** mostra cada passo e a sua verificação, e **Preparar desfazer** cria um plano novo que precisa de novo de duas aprovações. A IA nunca aprova nem executa um passo.

![Sala de crise](../../../tools/axoltek/tutorial/img/pt/defence-war-room.png)

![O que aconteceu](../../../tools/axoltek/tutorial/img/pt/defence-timeline.png)

**Duas coisas se chamam "sala de crise".** O cartão **Sala de crise** sob **Plano de contenção**
(acima) é a reunião em si: as duas pessoas aprovadoras entram com o código do próprio telefone e, enquanto ela estiver
aberta, um plano pode ser executado. O cartão **Sala de crise** mais abaixo no **Console de defesa** é a **sala de crise
ao vivo**: a tela compartilhada de um incidente, onde vocês leem os cartões, conversam e decidem. Você usa as duas:
entra na reunião e depois decide na sala de crise ao vivo.

**Três botões enviam algo para um telefone, e cada um tem uma única função.**

* **Registrar um dispositivo** (Pessoas aprovadoras e seus dispositivos) envia uma vez o link de registro de uma pessoa, para parear o
  telefone dela.
* **Convidar a segunda pessoa aprovadora pelo telefone** / **Enviar link para o telefone do segundo aprovador** (a reunião e o plano) convidam a segunda pessoa a entrar
  e a confirmar esse plano.
* **Enviar o link da sala de crise para um celular** (sala de crise ao vivo) permite que a segunda pessoa veja e use a sala de crise ao vivo
  no telefone ou tablet. Funciona somente no telefone registrado dela, somente na mesma rede, e para de funcionar
  quando a sala é fechada.

**Como usar a sala de crise ao vivo.**

1. Abra a aba **Console de defesa**. Em **Sala de crise**, mantenha **Abertos** selecionado e digite
   seu nome completo.
2. Clique no incidente. O painel se abre com todos os cartões desse incidente.
3. Leia o cartão de cima para baixo. A linha do relógio conta os minutos **desde** o primeiro alerta e lembra que os
   atacantes costumam avançar em cerca de 29 minutos. É um lembrete, não um cronômetro: quando esse tempo passa, nada
   acontece sozinho. Uma segunda linha diz por quanto tempo a reunião fica aberta sem atividade.
4. Leia **O que está acontecendo**, **Em palavras do dia a dia**, **O que Aprovar faz**,
   **Risco se agirmos agora**, **Risco se esperarmos** e **Dá para desfazer?**.
5. Para chamar a segunda pessoa aprovadora, escolha-a em **Enviar o link da sala de crise para um celular** e clique no botão.
6. Cada pessoa clica em **Aprovar** ou **Recusar** no próprio dispositivo, com o código do próprio
   aplicativo autenticador. Depois do primeiro **Aprovar**, o cartão indica que falta uma segunda pessoa e as
   outras pessoas aprovadoras recebem um aviso curto (sem link e sem detalhes). Nada é executado até que uma segunda
   pessoa diferente, em um segundo dispositivo diferente, tenha aprovado. **Recusar** interrompe o plano e
   não muda nada.
7. Ao terminar, digite seu nome completo, marque a caixa e clique em **Fechar a sala de crise**. Os links de telefone param
   de funcionar; o registro é mantido.

![Sala de crise: um cartão em linguagem simples](../../../tools/axoltek/tutorial/img/pt/warroom-card.png)

![A linha do relógio no topo do cartão](../../../tools/axoltek/tutorial/img/pt/warroom-countdown.png)

![Em palavras do dia a dia](../../../tools/axoltek/tutorial/img/pt/warroom-analogy.png)

![Sala de crise na largura de um telefone](../../../tools/axoltek/tutorial/img/pt/warroom-phone.png)

**Os tipos de cartão.**

* **Sugere-se uma etapa de proteção**: um cartão com **Aprovar** e **Recusar**. Precisa de duas pessoas.
* **Para uma pessoa verificar** (conselho): uma verificação encontrou algo em que nenhuma etapa automática deve mexer, por
  exemplo um portão de rede que ficou em silêncio. O cartão mostra **O que acontece agora** e o que
  verificar; não há nada a aprovar.
* **Aguardando um segundo sinal**: até agora, só uma fonte viu isso. O Axoltek continua observando e só propõe uma etapa
  quando uma segunda fonte independente concorda.
* **Reescrito pela IA local**: o assistente de IA reescreveu o cartão com palavras mais simples. Os fatos, as etapas e os
  alvos são os mesmos do cartão original; **O que a IA viu?** mostra exatamente o que a IA recebeu.
* "O histórico da sala de crise foi alterado fora do Axoltek. As atualizações pararam. As aprovações continuam sendo verificadas separadamente." O registro deste incidente não corresponde mais ao seu selo (como um lacre rasgado em
  um envelope). Feche a sala de crise e peça a quem cuida deste computador que verifique o que mudou.

**Verificações de aviso.** O cartão **Verificações de aviso** mostra nove verificações com nomes simples, por exemplo
"Sessão copiada usada duas vezes" ou "Ferramentas de controle remoto não aprovadas", e quantos achados cada uma teve nas últimas 24 horas. Clique em
**Verificar agora** depois de importar registros. Em **Sensibilidade** você pode mudar limites, marcar as
ferramentas de controle remoto que sua equipe realmente usa (essas não são relatadas), escolher quando segredos de
conexão antigos são relatados e importar sua própria lista de drivers de risco. Digite seu nome completo, confirme e
clique em **Salvar as configurações das verificações**. As verificações procuram padrões conhecidos nos registros que você forneceu: podem
deixar passar ataques e dar alarmes falsos, como um detector de fumaça que não sente todo incêndio e às vezes dispara
por causa de uma torrada.

**Verificação de segurança do próprio Axoltek.** O próprio Axoltek pode ser um alvo, como a fechadura de um cofre. O cartão
**Verificação de segurança do próprio Axoltek** verifica como o Axoltek está configurado neste computador: a quem o painel de controle e o
servidor de modelos respondem, o armazenamento de segredos de conexão, a idade dos segredos salvos e se duas pessoas
aprovadoras e uma reserva estão prontas. Cada linha mostra **Bom** (OK),
**Verificar**, **Problema** ou **Não verificado**, com o que fazer.
Clique em **Verificar de novo** depois de uma mudança.

**Assistente de IA.** O cartão **Assistente de IA** mostra qual modelo local combina com este computador (por exemplo
"um computador comum (modelos de IA pequenos)") e com a sua política de IA, e por quê. Marque **Usar o assistente de IA na sala de crise**, escolha
**Reescrever os cartões com palavras mais simples** e **Responder perguntas**, digite seu nome completo e clique em **Salvar as configurações do assistente de IA**. O assistente de
IA roda neste computador, explica e responde, e nunca aprova nem executa nada. Uma resposta pode estar errada: ela é
identificada como tal e você decide. Se uma resposta tiver um link, um endereço de e-mail, um pedido de código ou senha
ou um texto que parece uma instrução, o Axoltek mostra apenas os fatos no lugar dela. Sem modelo instalado, os cartões
mantêm o texto integrado.

![Assistente de IA](../../../tools/axoltek/tutorial/img/pt/warroom-ai-helper.png)

**Se algo não funcionar.**

* *O link do telefone não abre*: o telefone precisa estar na mesma rede e ser o telefone registrado daquela pessoa.
  Os links também param de funcionar quando a sala é fechada, quando a pessoa é removida ou quando expiram. Envie um
  novo link.
* *Aprovar é recusado*: o código do aplicativo autenticador pode estar velho (espere o próximo), ou você é a mesma
  pessoa ou está usando o mesmo dispositivo da primeira aprovação. Uma segunda pessoa diferente, em outro
  dispositivo, precisa aprovar.
* *O cartão mostra "Aguardando um segundo sinal" por muito tempo*: só uma fonte viu isso. Importe mais registros ou espere
  um segundo alerta; se tiver certeza, você também pode agir por conta própria fora do Axoltek.
* *O assistente de IA diz que não há modelo disponível*: instale o modelo sugerido pelo cartão **Assistente de IA** ou
  continue sem ele; tudo funciona com o texto integrado.
* *A verificação de segurança mostra um problema*: siga a linha abaixo dela e depois clique em
  **Verificar de novo**.

**Importar registos.** Em **Importar registos**, escolha um ficheiro de registo exportado de uma firewall, de um
servidor web, do Windows ou de um serviço na nuvem, mantenha **Detetar automaticamente** ou escolha o tipo, e prima
**Importar**. Os ficheiros até 64 MB são lidos apenas pelos leitores fixos do Axoltek: nada do seu conteúdo é
executado nem entregue a uma IA como instrução, e um ficheiro que não é um registo reconhecido é recusado. O modo de
vigilância e a próxima execução analisam o que foi importado.

![Importar registos](../../../tools/axoltek/tutorial/img/pt/defence-log-import.png)

**Chave do catálogo de correções.** Antes de o Axoltek executar qualquer correção neste computador, você, como
proprietário, cria sua própria chave e assina a lista de correções que ele pode usar. Até lá, o cartão **Chave do
catálogo de correções** informa que aguarda sua cerimônia de chave, e as correções continuam sendo planos, exportações
e tickets. Clique em **Etapa 1: ler a lista de correções** e leia cada correção com seu comando, sua verificação antes
e depois e sua etapa para desfazer. Depois digite seu nome completo, digite duas vezes uma frase secreta de pelo menos
12 caracteres, marque que leu a lista e clique em **Criar a chave e assinar a lista**. O cartão mostra então a
impressão digital da sua chave. Guarde a frase secreta em um lugar seguro, por exemplo um gerenciador de senhas: o
Axoltek não a salva. Se a lista mudar mais tarde, leia-a de novo e assine-a de novo. **Retirar a chave** interrompe
toda correção na hora.

![O cartão Chave do catálogo de correções](../../../tools/axoltek/tutorial/img/pt/defence-ceremony.png)

**Correções executadas.** Uma correção da sua lista assinada só é executada neste computador, só depois de aprovada
em **Precisa do seu OK** e só quando você clica em **Fazer agora as etapas aprovadas**. **Correções executadas** mostra
então a verificação antes, a correção, a verificação depois e, se algo deu errado, a etapa para desfazer, cada uma com
seu resultado, quem aprovou e se a nova verificação encontrou o problema resolvido. **Desfazer esta correção** não
desfaz nada por si só: cria um novo cartão que precisa ser aprovado como a própria correção.

![Correções executadas](../../../tools/axoltek/tutorial/img/pt/defence-exec.png)

**Rascunhos de resposta.** Quando dois avisos separados apontam para o mesmo dispositivo, o Axoltek prepara um
pacote de resposta para as pessoas que cuidam dele: um guia de contenção, um pacote para investigadores e os prazos
para comunicar uma violação. Ele só é liberado quando duas pessoas diferentes o aprovam em **Precisa do seu OK**. O
Axoltek nunca desconecta um dispositivo sozinho.

![Rascunhos de resposta](../../../tools/axoltek/tutorial/img/pt/defence-response.png)

**Engodos.** O Axoltek pode sugerir engodos, como um arquivo falso ou uma conta falsa, perto dos caminhos que um
atacante mais provavelmente seguiria. Um engodo só é liberado depois que duas pessoas o aprovam, e quem o coloca é uma
pessoa: clique em **Eu o coloquei** depois de colocá-lo. Cada engodo tem uma data de fim, e **Remover** o tira da
lista.

![Engodos](../../../tools/axoltek/tutorial/img/pt/defence-decoys.png)

**Provar que as detecções disparam.** **Executar os ataques de exemplo** passa alguns ataques inventados pelas
regras de detecção do Axoltek dentro do aplicativo e mostra, para cada etapa do ataque, quais foram detectados,
detectados em parte ou perdidos. Nada é enviado pela rede.

![Provar que as detecções disparam](../../../tools/axoltek/tutorial/img/pt/defence-replay.png)

**Caixa de segurança para scripts.** A ajuda da IA vem desligada por padrão. Se você a ligar, os scripts que a IA
escreve para verificar algo só são executados enquanto você usa o aplicativo. Nesta versão o Axoltek não consegue
prender os scripts escritos pela IA em uma caixa imposta pelo sistema operacional, então eles sempre são executados só
enquanto você usa o aplicativo. **Verificar a caixa de segurança** mostra quais desses limites este computador
consegue impor; hoje a resposta é "Não disponível aqui", e nada neste computador é alterado. **Permitir scripts de
verificação da IA quando eu não estiver** só pode ser marcado depois de uma verificação aprovada, então nesta versão
continua desligado.

![Caixa de segurança para scripts](../../../tools/axoltek/tutorial/img/pt/defence-sandbox.png)

O relatório também mostra o ciclo fechado: o que foi encontrado, aprovado, feito, verificado de novo e o que
continua aberto, os pacotes de resposta, os engodos, os ataques de exemplo detectados e o estado dessas proteções.
Todas as versões do relatório mostram apenas números, sem nomes ou endereços de dispositivos.

O relatório também mostra os próximos passos prováveis de um atacante (como previsões), a cobertura de cada fase
do ataque, a rapidez com que a defesa respondeu e o que a vigilância notou. As versões para a administração, a
seguradora e o regulador só indicam as fases de ataque de cada caminho, sem nomes nem endereços de dispositivos.

**Contenção em direto: o que esperar e os seus limites.** Um plano de contenção só aparece quando dois detetores diferentes da lista de detetores do âmbito enviam, em 24 horas, alertas assinados do mesmo tipo conhecido sobre a mesma conta, endereço ou dispositivo, ou quando uma passagem de vigilância da defesa adaptativa encontra dois sinais independentes. Uma pessoa aprova neste computador com o código do seu próprio telefone registado. Depois, o plano mostra "À espera da segunda pessoa que aprova" até que uma segunda pessoa, diferente, aprove no seu próprio telefone na mesma rede. Após cinco códigos errados, os códigos dessa pessoa ficam em pausa durante 15 minutos; após dez, só um código correto no próprio telefone dessa pessoa os desbloqueia. Remover um nome de início de sessão de uma pessoa que aprova pede confirmação primeiro, e o nome removido continua a contar durante 30 dias. A expiração e a remoção de bloqueios e a vigilância de contra-ataques só funcionam enquanto o serviço de alertas está em execução neste computador. O cofre que guarda os segredos dos conectores só funciona no Windows. Se o isolamento de um dispositivo não for confirmado a tempo, nada é desfeito sozinho e pode ser aprovado um novo plano com a alternativa de rede.

Limites que deve conhecer: duas pessoas que aprovam e combinam entre si podem aprovar qualquer coisa no âmbito; quem tiver o telefone desbloqueado de uma pessoa que aprova pode aprovar como ela; um passo já enviado a um serviço remoto termina lá mesmo depois de STOP; as alterações à pasta do trabalho feitas pelo mesmo utilizador do Windows são detetadas, não impedidas; e a vigilância só vê o que cada conector pode ler.

<!-- section: reports -->
## Passo 5: Abrir os seus relatórios

Quando a execução terminar, abra o cartão **04 · Entregáveis & Central Executiva**. Comece pelo
**Painel HTML Interativo** e pelo **Plano de Correção (Níveis 1 e 2)**. A página
[Ler os seus relatórios](reports.md) explica cada relatório.

![O cartão Entregáveis depois de uma execução](../../../tools/axoltek/tutorial/img/pt/deliverables-card.png)

<!-- section: patch -->
## Verificar as atualizações deste computador

O cartão **Status de Correções e Atualizações** verifica se o computador que você está usando está
atualizado. Pressione **Verificar meu status de atualizações agora**. Ele apenas lê; nada é
instalado nem alterado. Tudo o que estiver desatualizado é acrescentado ao seu relatório.

<!-- section: run-again -->
## Corrigir e verificar novamente

1. Abra o **Plano de Correção**. Ele lista as correções por ordem de prioridade, com passos em
   linguagem simples.
2. Faça as correções ou peça ao seu fornecedor de TI que as faça.
3. Pressione **Executar Avaliação de Segurança** novamente.
4. Abra **Diferença de Linha de Base & Validação**. Mostra como comparar a nova execução com a
   anterior.

<!-- section: stop -->
## Quando terminar

Feche a aba do navegador. Os seus resultados ficam na pasta do engajamento no seu computador até
você apagá-los. Mantenha essa pasta privada: ela descreve a sua rede.
