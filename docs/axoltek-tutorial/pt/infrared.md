<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Infravermelho

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

O menu 5 trabalha com controles de TVs, projetores, ventiladores, luzes e bombas de calor (ar-condicionado). O infravermelho não tem nenhuma segurança: qualquer código copiado funciona. O LED IR e o receptor IR ficam ambos no lado esquerdo da caixa, então sempre aponte o lado esquerdo ("LEFT side IR window") para o controle ou o aparelho. Desde o firmware v2.9.8, 2. Universal Remote abre o seletor de categorias UNIVERSAL REMOTE: varreduras de ligar e Find my brand por categoria (TV, projetor, soundbar, set-top box, bomba de calor só DESLIGAR, ventilador, luz LED, purificador), Learn or capture e My remotes. Desde a v2.9.7, 5. Home Remotes é o controle do dia a dia para os seus próprios aparelhos e 6. Rooms lista-os por cômodo.

<!-- feature: ir-capture -->
## Capturar um controle infravermelho

**Onde encontrar:** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### O que faz

Escuta por até 20 segundos um toque de um controle infravermelho (para assim que captura um código; girar a roda adiciona +20 s) e o grava com temporização por hardware de 1 µs. Decodifica NEC, Samsung, Sony (12, 15 ou 20 bits), Panasonic, Philips RC5/RC6, LG, Sharp e JVC e, desde a v2.9.6, também RCA, Midea24, RC6-6-32 (Windows Media Center) e Symphony; qualquer outro é salvo como temporização bruta. Códigos longos de bomba de calor / ar-condicionado que chegam em várias partes são unidos em um único quadro completo (até 4 partes). Também anota se o controle repete o código enquanto o botão fica pressionado e então o salva.

<!-- section: when -->
### Quando usar

Para copiar o controle da sua TV, projetor ou ar-condicionado, ou para ver quais equipamentos são controlados por infravermelho.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só recebe. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 5. Infrared, destaque 1. Capture IR Remote e aperte a roda.
2. A tela diz "Aim at LEFT side IR window": aponte o controle para o lado esquerdo do dispositivo, bem de perto, e aperte um botão uma vez.
3. Leia o cartão.

![Capturar um controle infravermelho: o item de menu, destacado](../images/ir-capture-menu.png)

![Capturar um controle infravermelho: a tela de execução enquanto trabalha](../images/ir-capture-run.png)

<!-- section: result -->
### O que o resultado significa

"IR SAVED TO REMOTE LIST!" com o protocolo, o endereço e o comando (ou o número de bordas brutas), quantas repetições ouviu e quantos quadros uma reprodução envia. Todo código IR pode ser copiado (Info), o que só importa para equipamentos de segurança. "Frame incomplete: retry" significa que o dispositivo pegou um código longo pela metade: aperte o botão de novo. "IR receiver stuck LOW" é uma falha, muitas vezes causada pela luz do sol ou por uma lâmpada. "RMT ... busy" significa que o hardware do receptor não conseguiu iniciar; execute o autoteste.

O cartão também oferece **Aprender e testar**: pressione a roda e depois pressione mais 2 vezes o mesmo botão do controle. O dispositivo compara as capturas (mesmo código decodificado, ou tempos brutos dentro da tolerância) e mostra TEACH: CONSISTENT ou TEACH: INCONSISTENT. Capturar não transmite.

<!-- section: next -->
### O que fazer a seguir

Reproduza-o em 3. Saved Remotes (Play) para confirmar que funciona. Para salvar um controle inteiro (todos os botões, com um nome), use Learn a remote em Home Remotes.

Para encontrar uma repetição que funcione mesmo na sua TV ou equipamento, use Aprender e testar (ver Controles IR salvos).

<!-- feature: ir-universal -->
## Universal Remote (varreduras de ligar por categoria, encontrar a marca, aprender, seus controles)

**Onde encontrar:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### O que faz

Desde o firmware v2.9.8, 2. Universal Remote abre a tela UNIVERSAL REMOTE: um controle pré-programado organizado por categoria, com cerca de 1.070 conjuntos de códigos da tabela própria da Axoltek e de coleções com licença aberta (os arquivos NOTICE e PROVENANCE acompanham o código-fonte). As categorias são TV, Projector, Soundbar / AV, Set-top box, Heat pump / AC (OFF), Fan, LED light e Air purifier, depois Learn or capture e My remotes. Cada categoria tem:

- **Power sweep**: um toque envia o código de ligar de cada marca por ordem de popularidade na Nova Zelândia (TV: cerca de 300 códigos), com a marca na tela. Para bombas de calor e ares condicionados é um **OFF sweep**: só o código de DESLIGAR de cada marca é enviado.
- **TV power sweep (quick)** (só TV): a antiga varredura de 9 marcas, seguida de uma rajada em 433,92 MHz.
- **Find my brand**: escolha a marca (ou "I don't know the brand") e teste seus conjuntos de códigos, um toque de cada vez.
- **Brand list A-Z**: o mesmo, com as marcas em ordem alfabética.

Learn or capture copia seu próprio controle botão por botão; My remotes lista todos os controles que você encontrou, aprendeu ou instalou. Uma bomba de calor / ar condicionado encontrada pela varredura de DESLIGAR salva só o código de DESLIGAR; para o controle completo (modo, temperatura, ventilador), use Heat pump / AC > Full remote set-up (veja a seção do controle de bomba de calor / AC abaixo).

<!-- section: when -->
### Quando usar

Para ligar ou desligar uma TV, um projetor, uma soundbar, um decodificador, um ventilador, uma luz LED ou um purificador quando você não sabe qual código ele usa (por exemplo em uma casa que você está visitando), para desligar uma bomba de calor, ou para mostrar que equipamentos infravermelhos obedecem a qualquer controle em linha de visão.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** As varreduras, Find my brand, os envios de teste e seus controles transmitem infravermelho (a varredura rápida de TV também envia uma rajada em 433,92 MHz). Uma varredura só começa com um toque na roda do dispositivo e depois envia um código por marca com uma pequena pausa; OK para na hora. Qualquer outro envio precisa do seu próprio toque na roda. A GUI só pode abrir o cartão de início de uma varredura (com a confirmação TRANSMIT digitada); pode percorrer as listas mas nunca iniciar uma varredura ou um envio, e o dispositivo mostra então "Press the wheel on device". Cada código é verificado pelo tipo de aparelho: bombas de calor e ares condicionados só recebem o código de DESLIGAR, aquecedores nunca entram em varreduras e portões, portas de garagem, alarmes, fechaduras e veículos são recusados. O botão Universal Remote da GUI (com a confirmação digitada) também só abre o cartão de início da varredura rápida de TV; a varredura começa ao pressionar a roda no dispositivo. Use apenas nos seus próprios equipamentos ou com permissão do dono. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função de transmissão.

<!-- section: steps -->
### Passo a passo

1. Abra 5. Infrared, destaque 2. Universal Remote e pressione a roda. A lista UNIVERSAL REMOTE abre (gire para mover, pressione a roda para abrir, OK para voltar).
2. Escolha a categoria, por exemplo TV, e depois Power sweep (Heat pump / AC: OFF sweep).
3. Aponte o lado esquerdo do dispositivo para o aparelho, a 1-3 m, e pressione a roda no cartão de início. O código de cada marca é enviado por vez, com o nome na tela.
4. Assim que o aparelho reagir, pressione a roda ("it reacted"). OK para a varredura.
5. Se você parou com OK ou a varredura terminou, responda "DID IT REACT?": gire para YES e pressione a roda só se reagiu. NO vem selecionado.
6. Em "WHICH ONE?" o dispositivo mostra o código logo antes da parada. Pressione a roda para enviá-lo de novo; gire para ir a um código anterior ou posterior. Cada envio é um toque.
7. Quando o aparelho reagir, responda YES: o controle completo da marca é salvo ("REMOTE BOUND") e aparece em My remotes. NO mostra o código anterior.
8. Find my brand ou Brand list A-Z: escolha a marca; cada conjunto de códigos tem seu próprio cartão SEND (pressione a roda) e depois responda DID IT REACT?.
9. Learn or capture: escolha o tipo e capture cada botão do seu próprio controle, apontado para a janela IR do lado ESQUERDO. My remotes: abra um controle e pressione a roda num botão para enviá-lo.

![Universal Remote: o item do menu, destacado](../images/ir-universal-menu.png)

<!-- section: result -->
### O que o resultado significa

"REMOTE BOUND ... Saved as <id>": o conjunto de códigos dessa marca funcionou e o controle completo foi salvo. "NO REACTION ... Nothing was saved.": nenhum código fez o aparelho reagir; tente Find my brand, outra mira ou Learn or capture. "Not sent: <motivo>" significa que a verificação de transmissão recusou esse código e nada foi enviado. Um controle encontrado é salvo para o relatório como achado Info com a marca: infravermelho não tem senha, então qualquer pessoa em linha de visão (até através de uma janela) pode controlar esse aparelho.

<!-- section: next -->
### O que fazer a seguir

Use o controle salvo em My remotes ou Home Remotes. No painel Home remotes da GUI, Universal sweep prepara a varredura de uma categoria no dispositivo (TRANSMIT digitado, pelo cabo USB); a roda continua sendo pressionada no dispositivo. Mantenha equipamentos infravermelhos fora da vista das janelas. Se nada reagir, verifique o LED IR do lado esquerdo do gabinete com a câmera de um celular.

<!-- feature: ir-home-files -->
## Importar e exportar arquivos de controles (GUI)

**Onde encontrar:** a GUI da plataforma, painel Home remotes (Find my code, importação, controles instalados), com o dispositivo no cabo USB.

<!-- section: what -->
### O que faz

Lê arquivos de códigos de controles do seu próprio computador, verifica-os e instala-os no dispositivo como controles da casa. Formatos: Flipper .ir, Pronto Hex, LIRC (raw), IRDB CSV e Climate JSON. Dos arquivos Flipper lê NEC, NECext, Samsung32, SIRC, RC5, RC6, RCA, Pioneer e códigos raw; outros protocolos são ignorados com um aviso, nunca adivinhados. O dispositivo também envia os protocolos novos NECext, RC6-6-32 (Windows Media Center), RCA, Pioneer, Denon, Symphony, Midea24 e LEGO Power Functions. O mesmo painel lista os controles do dispositivo, exporta um como arquivo Flipper .ir e apaga um.

Pacotes de biblioteca assinados (arquivos .axopack) são outra forma de adicionar códigos de controle: o mantenedor os cria e assina com a ferramenta de pacotes da plataforma (veja as notas para desenvolvedores em [docs/CHANGELOG.md](../../CHANGELOG.md)). Enquanto o mantenedor não criar uma chave de versão, o dispositivo recusa todos os pacotes. Um pacote nunca contém classes de aparelhos de aquecimento ou de segurança (aquecedores, alarmes, portões, fechaduras e similares).

<!-- section: when -->
### Quando usar

Para reaproveitar um arquivo de controle que você já tem, fazer cópia de um controle aprendido no dispositivo ou organizar os controles do dispositivo.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Verificar e instalar um arquivo só envia códigos pelo cabo USB para o dispositivo; nada é enviado a nenhum aparelho. O envio fica no dispositivo, um toque na roda por envio. Arquivos IRDB CSV têm licença própria e restritiva: importe só um arquivo que você mesmo obteve, para os seus aparelhos, depois de ler o aviso. Controles de arquivos IRDB ou de origem desconhecida ficam no seu computador e no dispositivo e ficam fora de qualquer pacote compartilhado. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Ligue o dispositivo com o cabo USB e abra o painel Home remotes na GUI.
2. Na importação de arquivo, escolha o formato, o tipo de aparelho, a origem do arquivo e um nome, depois escolha o arquivo de códigos (no máximo 512 KB).
3. Para um arquivo IRDB CSV, leia o aviso de licença e marque a caixa que confirma que você mesmo obteve o arquivo e só o usará nos seus aparelhos.
4. Pressione o botão de verificar o arquivo. Para cada controle pronto, pressione o botão de instalar no dispositivo.
5. Na lista de controles do dispositivo, pressione o botão de carregar a lista. Export .ir salva um controle como arquivo; o botão de apagar o remove depois de confirmar.

<!-- section: result -->
### O que o resultado significa

Depois da verificação você vê quantos controles estão prontos e quantos códigos foram ignorados. Depois de instalado, o controle aparece em HOME REMOTES no dispositivo. Um arquivo com mais de 512 KB não é lido. Na v2.9.9, arquivos de bomba de calor / AC (Climate JSON) ainda ficam salvos só para aprendizado e não podem ser enviados; para o controle completo da bomba de calor, use Heat pump / AC > Full remote set-up no dispositivo.

<!-- section: next -->
### O que fazer a seguir

No dispositivo, abra 5. Infrared > 5. Home Remotes e escolha o controle pelo nome para enviar os botões (um toque na roda por envio).

<!-- feature: ir-home-remotes -->
## Home Remotes (controles do dia a dia, botões grandes, testador, apontar e alcance)

**Onde encontrar:** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### O que faz

Desde o firmware v2.9.7, 5. Home Remotes transforma o dispositivo no controle do dia a dia para os aparelhos que você configurou (com Find my code, Learn a remote ou uma importação pela GUI). A lista HOME REMOTES tem:

- **Os seus controles por nome.** Cada um abre uma página de controle em tela cheia: 12 botões por página (ligar, volume, mudo, canais, entrada, setas e OK, números, guia, reproduzir / pausa / parar, recuar / avançar); o último quadrado é Options.
- **By type**: TV, Sound / AV / players (barra de som, receptor AV, DVD / Blu-ray, consolas, PCs multimédia), Projector / screen, Set-top box / media (box Freeview, leitor Roku, Windows MCE / Kodi), Lights, Fans, Heaters, Heat pumps / AC, Other.
- **Big buttons: ON / OFF**: um controle de letra grande e alto contraste com 4 a 7 botões grandes por aparelho (por exemplo Power, Vol +, Vol -, Ch +, Ch -, Mute numa televisão) e MORE para todos os botões.
- **Remote tester**: verifica se um controle funciona. Só recebe e nunca guarda.
- **Aim helper**: experimenta uma tecla inofensiva (Mute, Info, ...) de até 6 maneiras (como aprendida, enviada 2 ou 3 vezes, portadora de 38, 36 ou 40 kHz) e fica com aquela a que o aparelho reage.
- **Range test (1/3/5 m)**: 10 envios de uma tecla inofensiva a 1, 3 ou 5 m; a taxa de sucesso é salva para o relatório.
- **Set up remotes**: a tela de 2. Universal Remote (o seletor de categorias UNIVERSAL REMOTE: varreduras, Find my brand, Learn or capture, My remotes).

Por tipo: num projetor, desligar é o botão «Off x2» (enviado duas vezes, com 1,5 s de intervalo) e ligar é recusado durante 90 segundos depois (resfriamento da lâmpada); as telas motorizadas têm Scr down, Scr up e Scr stop; as luzes LED têm ligar, desligar, brilho e cores, e os modos intermitentes ou estroboscópicos nunca são enviados. Um controle de bomba de calor / ar condicionado aprendido só envia o seu DESLIGAR; um pré-programado (Heat pump / AC > Full remote set-up, ver abaixo) abre o seu própria tela de controle de bomba de calor.

<!-- section: when -->
### Quando usar

Todos os dias, como controle da sua própria televisão, barra de som, projetor, box ou luzes LED; Big buttons para familiares que preferem botões grandes e claros; o testador quando um controle parece morto; a ajuda para apontar e o teste de alcance antes de confiar no dispositivo do outro lado da sala.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Cada botão envia infravermelho e cada envio é um toque na roda do próprio dispositivo. Manter a roda pressionada repete apenas Vol, Ch, as setas e o brilho (cerca de 3 por segundo, no máximo 10 envios) e para quando você a solta. A GUI, os comandos de voz e o controle remoto não podem pressionar por você: as páginas de controle recusam selecionar, girar e voltar à distância, e abrir 5. Home Remotes ou 6. Rooms a partir da GUI não abre nada nem envia nada. Nada é enviado por temporizador ou agendamento. Cada envio passa a verificação por tipo de aparelho: um botão de aquecedor que o possa LIGAR mostra antes um aviso vermelho HEATER WARNING e nunca se repete; portões, portas de garagem, alarmes, fechaduras e veículos são recusados. O testador só recebe. Use apenas nos seus próprios equipamentos. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 5. Infrared, destaque 5. Home Remotes e pressione a roda. A lista HOME REMOTES se abre (gire a roda para se mover, pressione a roda para abrir, OK para voltar).
2. Escolha um controle pelo nome, ou By type, depois o tipo e depois o controle. A página dele se abre: gire a roda para passar entre botões, pressione a roda para enviar uma vez o botão destacado, pressione OK para voltar.
3. Para mudar rapidamente o volume, o canal, as setas ou o brilho, mantenha a roda pressionada nesse botão: após meio segundo volta a enviar cerca de 3 vezes por segundo, no máximo 10 envios, até soltá-la.
4. Big buttons: escolha «Big buttons: OFF» na lista para o ligar (fica memorizado). Os controles abrem então com 4 a 7 botões grandes; MORE mostra todos os botões.
5. Options (o último quadrado de uma página completa): All buttons / Big buttons, Room, Aim helper, Range test (1/3/5 m) ou Button list / delete para este controle.
6. Remote tester: escolha-o, aponte o seu próprio controle para o lado ESQUERDO do dispositivo e pressione qualquer botão. O cartão mostra o código recebido e se pertence a um dos seus controles. Pressione OK para parar.
7. Aim helper: escolha o controle, aponte o lado ESQUERDO do dispositivo para o aparelho, pressione a roda em cada cartão AIM para enviar uma vez a tecla de teste e responda a DID IT REACT? (YES só se reagiu).
8. Range test: coloque-se a 1, 3 ou 5 m do aparelho, escolha o controle e a distância, depois pressione a roda em cada um dos 10 cartões RANGE e responda a DID IT REACT? após cada envio. Repita para as outras distâncias. Numa bomba de calor, desligue-a primeiro: o teste envia o seu botão DESLIGAR.
9. Set up remotes abre a mesma tela que 2. Universal Remote (o seletor de categorias UNIVERSAL REMOTE: varreduras, Find my brand, Learn or capture, My remotes).

![Home Remotes: o item de menu, destacado](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### O que o resultado significa

O rodapé mostra «Sent: <botão>» (com «x N» após um botão mantido). «NOT SENT» com um motivo significa que a verificação de transmissão recusou esse envio. «OFF sent twice. Cooling down» segue-se a desligar um projetor; «Cooling down: wait N s» significa que ligar ainda é recusado. Uma bomba de calor / ar condicionado mostra «Learned remote: OFF only».

Aim helper: «AIM SAVED» significa que cada envio seguinte desse controle usa a variante; «NO VARIANT WORKED» significa que nada foi alterado. Range test: «RANGE 3 m: 9/10» com RELIABLE (9 ou 10 reagiram), PARTIAL (5 a 8) ou UNRELIABLE (menos de 5). Um teste parado antes de 10 envios fica NOT EVALUATED. Cada resultado é salvo para o relatório como Info (uma medição do dispositivo, não uma fraqueza da sua casa) e aparece no painel Home remotes da GUI, no teste de alcance infravermelho. Remote tester: «REMOTE WORKS: N HEARD» com o protocolo e o código; «Nothing heard yet» significa verificar as pilhas e a pontaria do controle.

<!-- section: next -->
### O que fazer a seguir

Coloque cada controle num cômodo (Options > Room, ou na GUI) e use 6. Rooms. Faça o teste de alcance a 1, 3 e 5 m para a sua televisão e para a unidade interior da sua bomba de calor. Um controle de bomba de calor aprendido é testado com o seu botão DESLIGAR; um pré-programado é verificado com «Send OFF now» no seu própria tela de controle a 1, 3 e 5 m. Mantenha os equipamentos controlados por infravermelho fora da vista das janelas.

<!-- feature: ir-heat-pump -->
## Controle de bomba de calor / ar condicionado (pré-programado, todas as marcas principais)

**Onde encontrar:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### O que faz

Desde o firmware v2.9.9 o dispositivo é um controle completo para bombas de calor e aparelhos de ar condicionado de todas as marcas principais, sem ensinar nenhum botão. Conhece os protocolos de controle remoto de 22 marcas pela ordem de NZ (Panasonic, Mitsubishi Electric, Daikin, Fujitsu, Samsung, LG, Toshiba, Hitachi, Mitsubishi Heavy, Midea, Haier, Gree, Carrier, Kelvinator, Hisense, TCL, Electrolux, Sharp, Hyundai, Teco e mais), com várias famílias de modelos por marca. A configuração é um teste de DESLIGAR por família: o dispositivo envia o DESLIGAR dessa família e você responde se a unidade desligou. O controle salvo mostra depois o estado completo: ligar, modo (automático, resfriar, aquecer, desumidificar, só ventilador), temperatura 16-31 C dentro dos limites da unidade, velocidade do ventilador, oscilação, silencioso / potente / econômico quando a unidade os tem, e o temporizador de desligar da própria unidade. Dentro do dispositivo, o firmware proprietário gera os sinais com a biblioteca IRremoteESP8266 (v2.9.0, LGPL-2.1), usa a numeração de protocolos dela e os envia pelo emissor infravermelho normal do dispositivo. O catálogo de bombas de calor que o gerador de pacotes da plataforma envia ao dispositivo contém só dados de protocolo (números de protocolo e de modelo, limites de temperatura) e nenhum código da biblioteca.

<!-- section: when -->
### Quando usar

Quando você quer ajustar a bomba de calor do outro lado da sala, ou o controle original se perdeu ou quebrou. O infravermelho é de sentido único: a unidade nunca responde, por isso a tela mostra o último estado enviado (marcado com "~" em unidades cujo controle envia códigos de alternância).

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Cada envio é um toque na roda do dispositivo, num cartão OFF TEST ou na linha SEND. Mudar um ajuste nunca envia nada. A GUI só pode preparar um estado ou abrir a configuração; não pode pressionar por você, e uma seleção remota em SEND é recusada. Não há temporizador de ligar nem agenda: só o temporizador de desligar da unidade. Varreduras e cenas continuam só DESLIGAR, e os aquecedores continuam só DESLIGAR (uma bomba de calor não é um aquecedor). Use apenas no seu próprio equipamento. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função de transmissão.

<!-- section: steps -->
### Passo a passo

1. Abra 5. Infrared, selecione 2. Universal Remote e pressione a roda. Escolha Heat pump / AC e depois Full remote set-up.
2. Escolha a marca (ordem de NZ). Uma marca marcada "(learn only)" não tem códigos incluídos: use Learn a remote ou o varrimento de DESLIGAR.
3. Escolha "Try each in order" (recomendado) ou o modelo impresso no seu próprio controle. Ligue a bomba de calor com o seu próprio controle e aponte o lado ESQUERDO do dispositivo para a unidade interior.
4. Em cada cartão OFF TEST pressione a roda uma vez: o dispositivo envia o DESLIGAR dessa família. Responda a DID IT TURN OFF? no dispositivo (NO é o padrão). NO mostra a família seguinte; YES salva o controle e o abre.
5. Na tela do controle da bomba de calor gire a roda até um ajuste (Power, Mode, Temp, Fan, Swing, Quiet, Powerful, Econo, Off timer) e pressione a roda para o mudar. Nada é enviado enquanto você muda os ajustes; a primeira linha mostra SEND* quando há alterações não enviadas.
6. Selecione SEND e pressione a roda: todo o estado é enviado uma vez. "Send OFF now" envia DESLIGAR de imediato. Pressione OK para voltar.
7. Mais tarde abra-o em 5. Home Remotes (pelo nome, ou By type > Heat pumps / AC). No painel Home remotes da GUI pode preparar um estado: aparece no dispositivo e só é enviado quando você pressiona a roda em SEND.

<!-- section: result -->
### O que o resultado significa

"SENT" com o estado (por exemplo "ON Heat 21C") significa que o sinal saiu do dispositivo; "Unit state saved" significa que o dispositivo o lembra como estado assumido, "State assumed (toggle)" marca unidades com códigos de alternância. "NOT SENT" com um motivo significa que a verificação de transmissão o recusou. "NONE TURNED IT OFF" significa que nenhuma família dessa marca funcionou: nada foi salvo. A linha do temporizador mostra uma nota quando a unidade precisa da hora (sincronize antes o relógio do dispositivo a partir do PC).

<!-- section: next -->
### O que fazer a seguir

Coloque a bomba de calor num cômodo (Opções em Home Remotes ou na GUI) e verifique o alcance de onde você está sentado com "Send OFF now". Se nenhuma família funcionar, use Learn a remote: os botões aprendidos de uma bomba de calor continuam só DESLIGAR.

<!-- feature: ir-rooms -->
## Divisões

**Onde encontrar:** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### O que faz

6. Rooms lista os seus controles por cômodo: Lounge, Bedroom, Kids room, Garage, Kitchen, Dining room, Office e Outdoor (e qualquer cômodo de uma importação da GUI), cada um com o número de controles, depois «No room» e «How to put one in a room». Escolha um cômodo para ver os seus controles e depois um controle para abrir a sua página, a mesma de 5. Home Remotes. O cômodo é salva com cada controle no armazenamento doméstico do dispositivo.

<!-- section: when -->
### Quando usar

Quando tem vários controles e pensa neles por cômodo, por exemplo a televisão, a barra de som e o projetor da sala juntos.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** As páginas de controle abertas a partir de um cômodo enviam infravermelho tal como em 5. Home Remotes: um toque na roda por envio, nada é enviado sozinho, as mesmas verificações por tipo de aparelho. Escolher ou mudar um cômodo não envia nada. Use apenas nos seus próprios equipamentos. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Pôr um controle num cômodo: abra-o em 5. Home Remotes, escolha o quadrado Options, depois Room, e escolha o cômodo (ou No room). «ROOM SAVED» confirma.
2. Abra 5. Infrared, destaque 6. Rooms e pressione a roda.
3. Escolha um cômodo e depois um controle. Envie os seus botões como em Home Remotes (um toque na roda por envio); OK volta.
4. Na GUI (dispositivo no cabo USB): painel Home remotes > Remotes on the device > Load list. Cada controle tem uma lista de cômodos; alterá-la salva o cômodo no dispositivo.

![Divisões: o item de menu, destacado](../images/ir-rooms-menu.png)

<!-- section: result -->
### O que o resultado significa

Cada cômodo mostra quantos controles tem, por exemplo «Lounge (3)». «No remotes here yet.» significa que o cômodo está vazio. «Home storage not ready.» significa que o armazenamento doméstico não está montado (veja 9. Settings e as informações Home na GUI); os seus controles não se perderam.

<!-- section: next -->
### O que fazer a seguir

Os nomes dos cômodos ficam no seu dispositivo e nas suas próprias backups; nos relatórios públicos são ocultados. Abra todos os dias, a partir do seu cômodo, os controles que mais usa.

<!-- feature: ir-saved -->
## Controles infravermelhos salvos (reproduzir)

**Onde encontrar:** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### O que faz

Envia um código infravermelho capturado do jeito que o controle original faz: mesmo protocolo, mesma frequência portadora e temporização, repetido como um toque real. A lista é compartilhada com os controles Sub-GHz salvos.

<!-- section: when -->
### Quando usar

Para mostrar que um código infravermelho copiado funciona no seu próprio equipamento.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Transmite infravermelho. Use nos seus próprios equipamentos. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 5. Infrared, destaque 3. Saved Remotes (Play) e pressione a roda.
2. Gire até uma entrada IR e pressione a roda: um cartão se abre com Play, Delete e Back. Escolha Play para enviá-la.
3. Se o equipamento não reagiu, gire a roda para escolher outra portadora (36, 38, 40 ou 56 kHz) e pressione a roda para enviar de novo.
4. Pressione OK para voltar à lista. Para apagar uma entrada, abra-a e escolha Delete: "DELETE REMOTE N?" (Click = Sim, OK = Não). [Clear All Remotes] apaga todas as entradas IR e sub-GHz (a lista é compartilhada) só depois de "Delete all N remotes?" (Click = Sim, OK = Não).

**Aprender e testar** (a partir do cartão de captura de 1. Capture IR Remote):

5. Pressione a roda no cartão de resultado e depois pressione mais 2 vezes o mesmo botão do controle.
6. Aperte a roda para iniciar o teste, aponte o lado esquerdo do dispositivo para o equipamento a 1-2 m (a distância testada) e aperte a roda no cartão SEND para enviar uma variante.
7. Responda a DID THE DEVICE RESPOND? no dispositivo: YES salva a variante que funciona com o controle, NO oferece a seguinte. OK para.

![Controles infravermelhos salvos (reproduzir): o item de menu, destacado](../images/ir-saved-menu.png)

<!-- section: result -->
### O que o resultado significa

"IR SENT" mostra o protocolo, a portadora usada e quantos quadros foram enviados. "IR PLAY FAILED" mostra por que nada foi enviado. Se um código bruto só funciona com uma portadora, essa é a portadora do seu controle. Um código bruto que só pôde ser salvo em parte mostra "RAW frame truncated" (marcado [!] na lista, "Play (locked)" no seu cartão) e não é enviado: capture-o de novo. O painel da GUI "Controles salvos no dispositivo" lista as mesmas entradas, com um botão Eliminar para cada uma.

Aprender e testar tenta as variantes por esta ordem: o protocolo decodificado, os tempos brutos, portadoras de 38, 36, 40 e 56 kHz, 1, 2 ou 3 repetições e (só códigos brutos) compensação do receptor de 0, 60 ou 120 µs. Cada envio precisa de pressionar a roda no dispositivo; a GUI só mostra as indicações e pode cancelar. YES salva a variante (marcada [T] na lista) e registra "repetível (sem código variável nem autenticação)": Info para uma TV, High quando o IR controla uma porta, portão ou alarme. Se nenhuma variante funcionar, nada é salvo e o resultado indica-o.

<!-- section: next -->
### O que fazer a seguir

O infravermelho não pode ser protegido; proteja os equipamentos de segurança de outra forma (cubra o receptor, desative o controle infravermelho).

<!-- feature: ir-projector -->
## Testar o infravermelho de um projetor

**Onde encontrar:** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### O que faz

Envia um código de ligar Epson/BenQ e um código Sony para um projetor ou tela.

<!-- section: when -->
### Quando usar

Para verificar se os projetores das salas de reunião podem ser desligados de dentro da sala.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Transmite assim que você aperta a roda. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Aponte o lado esquerdo do dispositivo (onde fica o LED IR) para o projetor, a 1-2 m de distância.
2. Abra 5. Infrared, destaque 4. Test Projector IR e aperte a roda.
3. Leia o cartão.

![Testar o infravermelho de um projetor: o item de menu, destacado](../images/ir-projector-menu.png)

<!-- section: result -->
### O que o resultado significa

Se o projetor reagiu, qualquer pessoa na sala pode controlá-lo.

Depois de enviar, o dispositivo pergunta "DID THE TARGET REACT?". Escolha YES só se viu o projetor reagir; só então o teste é salvo como resultado.

<!-- section: next -->
### O que fazer a seguir

Desative o controle infravermelho nas configurações do projetor, se isso importar.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
