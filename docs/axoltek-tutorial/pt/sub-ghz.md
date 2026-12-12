<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Rádio Sub-GHz (controles remotos)

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

O menu 2 trabalha com os controles de rádio de portões, garagens, alarmes e tomadas (315, 433,92, 868 e 915 MHz). Ele pode dizer se um controle é fácil de copiar.

<!-- feature: subghz-band -->
## Trocar de banda

**Onde encontrar:** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### O que faz

Passa o rádio Sub-GHz para a banda seguinte: 433,92, 315, 868,35 e 915 MHz, e mostra o nível de ruído nela.

<!-- section: when -->
### Quando usar

Antes de capturar um controle que usa outra banda. Na Nova Zelândia e na Austrália a maioria dos controles usa 433,92 MHz.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Ele só sintoniza o receptor. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 2. Sub-GHz, destaque 1. Cycle Band (NZ/AU) e aperte a roda.
2. Repita até o cartão mostrar a banda desejada.
3. Aperte a roda ou OK para fechar o cartão.

![Trocar de banda: o item de menu, destacado](../images/subghz-band-menu.png)

<!-- section: result -->
### O que o resultado significa

Um "Live Noise Floor" por volta de -100 dBm é uma banda silenciosa. "RADIO FAULT: CC1101 missing" em vermelho significa que o módulo de rádio não funciona.

O ruído de fundo aparece como um intervalo ("Noise floor A..B dBm (4x)") a partir de quatro leituras estabilizadas. "RSSI floor stuck" significa que o rádio não está realmente a receber: execute o autoteste.

<!-- section: next -->
### O que fazer a seguir

Não sabe a banda? Use 2. Freq Hopper Sweep enquanto aperta o controle.

<!-- feature: subghz-hopper -->
## Varredura de frequências

**Onde encontrar:** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### O que faz

Escuta por vez em 315, 433,92, 868 e 915 MHz (1 segundo em cada banda, 2 passagens: 8 segundos no total) e informa o sinal mais forte.

<!-- section: when -->
### Quando usar

Para descobrir a banda de um controle: continue apertando-o durante a varredura.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só recebe. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 2. Sub-GHz, destaque 2. Freq Hopper Sweep e aperte a roda.
2. Continue apertando o botão do controle perto do dispositivo durante a varredura.
3. Leia o cartão final.

![Varredura de frequências: o item de menu, destacado](../images/subghz-hopper-menu.png)

![Varredura de frequências: a tela de execução enquanto trabalha](../images/subghz-hopper-run.png)

<!-- section: result -->
### O que o resultado significa

"Strongest: X MHz" com pico acima de -82 dBm significa que um sinal foi encontrado ali. "No carrier" significa que nada forte foi ouvido. "CC1101 RSSI floor stuck" é falha de rádio, não uma banda silenciosa.

A varredura escuta 1 segundo em cada uma das 4 bandas, duas vezes. Mantenha o botão do comando premido durante toda a varredura: um toque curto passa facilmente despercebido.

<!-- section: next -->
### O que fazer a seguir

Passe para a frequência mais forte e então capture.

<!-- feature: subghz-capture -->
## Capturar um controle e verificar se pode ser copiado

**Onde encontrar:** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### O que faz

Escuta por até 30 segundos até 3 apertos do mesmo botão de um controle de rádio (espera você soltar entre um aperto e outro, para que um aperto longo nunca conte duas vezes), compara-os e diz se o controle usa código fixo (fácil de copiar) ou código variável (muda a cada aperto). Só um código FIXED (apertos idênticos) é salvo como reproduzível na lista de 8 posições. Um código ROLLING ou UNKNOWN é guardado só como evidência e nunca é repetido. Um único aperto nunca é salvo como reproduzível. Um controle infravermelho é capturado no primeiro aperto.

<!-- section: when -->
### Quando usar

Para verificar quão seguro é o controle do seu próprio portão, garagem, alarme ou tomada.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só recebe. Capture apenas controles seus. Nunca capture nem repita a chave de um carro. Controles com código variável são apenas capturados e classificados, nunca repetidos. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Escolha primeiro a banda certa (1. Cycle Band).
2. Abra 2. Sub-GHz, destaque 3. Capture Remote e aperte a roda (ou aperte OK no menu principal com Sub-GHz destacado).
3. Segure o controle perto do dispositivo e aperte o MESMO botão até 3 vezes, com cerca de 1 segundo entre cada aperto, soltando entre eles (a tela mostra "Press 1/3" e "Release the button"). Gire a roda para +30 s se precisar de mais tempo.
4. Leia o cartão: "FIXED CODE SAVED!" significa que foi salvo como reproduzível; "EVIDENCE ONLY: ..." ("Kept as evidence only - rolling/unknown: no replay") significa que foi registrado, mas nunca será repetido. Aperte a roda para fechá-lo.
5. Na GUI, clique em Carregar análises em "Análise de capturas e constatações" para ver o veredicto. O botão da GUI "Classificar um controle (3 toques)" faz os três apertos em uma única execução.

![Capturar um controle e verificar se pode ser copiado: o item de menu, destacado](../images/subghz-capture-menu.png)

![Capturar um controle e verificar se pode ser copiado: a tela de execução enquanto trabalha](../images/subghz-capture-run.png)

<!-- section: result -->
### O que o resultado significa

FIXED (High): o mesmo código a cada aperto, então quem gravá-lo uma vez pode repeti-lo. ROLLING (Low): o código muda a cada aperto e resiste à repetição simples. UNKNOWN (Info): os apertos não bateram bem; capture de novo mais perto da antena. "1 press: press 2-3 times" significa que só um aperto foi ouvido: rode de novo e aperte mais vezes. "Nothing in 30 s" significa que o rádio funcionou, mas não ouviu nada. Códigos ROLLING e UNKNOWN são guardados só como evidência (seus tempos brutos não são armazenados) e o dispositivo nunca os repete.

O rótulo do código diz o que foi decodificado: "OOK PT2262/EV1527" só é usado para um quadro completo de 24 ou 25 bits; outros quadros completos são "OOK fixed-length (N-bit frame)"; um quadro curto ou quebrado é "Unknown OOK (partial N bits)" e conta como UNKNOWN.

<!-- section: next -->
### O que fazer a seguir

Para um controle FIXED, troque o receptor por um de código variável ou atualize o firmware dele. Use Gravar constatações na GUI para levar o veredicto ao relatório.

<!-- feature: subghz-saved -->
## Controles salvos (reproduzir)

**Onde encontrar:** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### O que faz

Lista os controles capturados (rádio e infravermelho compartilham uma única lista de 8 posições). Escolha um para reproduzi-lo (uma cópia limpa) ou apagá-lo. Só códigos FIXED e códigos infravermelhos completos podem ser reproduzidos. Entradas de rádio marcadas com [?] não podem ser reproduzidas: um código variável mostra "ROLLING: never replayed" e um não verificado (por exemplo, salvo por um firmware anterior) mostra "UNKNOWN: re-capture to verify".

<!-- section: when -->
### Quando usar

Para provar, no seu próprio equipamento, que um controle de código fixo pode ser copiado.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Transmite. Repita somente para equipamentos seus. Controles com código variável ou não verificados nunca são repetidos. A região de transmissão vem bloqueada na Nova Zelândia por padrão, e o dispositivo recusa bandas não permitidas nessa região (315 e 868 MHz na Nova Zelândia). Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 2. Sub-GHz, destaque 4. Saved Remotes (Play) e aperte a roda.
2. Gire até um controle salvo (RF ou IR, com o código) e aperte a roda: abre-se um cartão com Play, Delete e Back ("Play (locked)" para uma entrada que não pode ser reproduzida).
3. Escolha Play: um quadro é enviado na hora. No cartão de resultado, aperte a roda para voltar ao cartão Play / Delete / Back, ou OK para sair.
4. Para apagar uma entrada, escolha Delete: "DELETE REMOTE N?" (Click = Sim, OK = Não). [Clear All Remotes] apaga todas as entradas IR e sub-GHz, só depois de "Delete all N remotes?" (Click = Sim, OK = Não). Registre seus resultados antes.

![Controles salvos (reproduzir): o item de menu, destacado](../images/subghz-saved-menu.png)

<!-- section: result -->
### O que o resultado significa

"SINGLE-FRAME PLAY TX!" significa que foi enviado: um quadro limpo e a pausa que o controle deixa entre quadros, enviados 5 vezes como um botão mantido, na frequência exata da captura. Entradas IR mostram o cartão infravermelho com a troca de portadora (veja Infravermelho). "PLAY FAILED" significa que nada foi enviado (por exemplo, a banda está bloqueada ou o rádio está ausente). "NOT PLAYABLE" com "Kept as evidence only - rolling/unknown: no replay" significa que a entrada é um código variável ou não verificado: capture-o de novo com 2-3 apertos. "REMOTES CLEARED" significa que Clear All Remotes esvaziou a lista inteira. Na GUI, o painel "Comandos guardados no dispositivo" lista as mesmas entradas com um botão Eliminar para cada uma (Play só nas entradas reproduzíveis, com a confirmação digitada).

<!-- section: next -->
### O que fazer a seguir

Se o seu receptor reagiu à cópia, registre como constatação e planeje a troca para código variável.

<!-- feature: subghz-universal -->
## Controle universal

**Onde encontrar:** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### O que faz

Envia códigos de ligar/desligar de 9 marcas de TVs e projetores por infravermelho (LG/Vizio, Samsung, Sony, Panasonic, Philips RC5 e RC6, TCL/Hisense Roku, Toshiba e projetor Epson, cada uma com seu próprio protocolo e portadora), depois uma rajada curta em 433,92 MHz, com progresso e um botão de parar. Ar-condicionado, bombas de calor, aquecedores, ventiladores e outros dispositivos de casa inteligente não fazem parte dessa sequência: para eles, use 3. Capture Remote e o Teach & test de infravermelho.

<!-- section: when -->
### Quando usar

Para verificar, nas suas próprias telas, se respondem a um controle genérico.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Transmite assim que você aperta a roda. Pode desligar telas próximas; avise as pessoas antes. A rajada de 433,92 MHz passa antes pela verificação de região. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Aponte o lado esquerdo do dispositivo (onde fica o LED IR) para a sua TV ou projetor, a 1-2 m de distância.
2. Abra 2. Sub-GHz, destaque 5. Universal Remote e aperte a roda.
3. Acompanhe o progresso; aperte BACK para parar a qualquer momento.
4. Leia o cartão e aperte a roda.

![Controle universal: o item de menu, destacado](../images/subghz-universal-menu.png)

<!-- section: result -->
### O que o resultado significa

"IR codes sent: N/9 brands" e "433.92MHz burst: SENT", "blocked: <motivo>" (as regras da região impediram) ou "no CC1101".

Depois do envio, o dispositivo pergunta "DID THE TARGET REACT?". Escolha YES só se você viu a tela reagir; só então o teste é salvo como resultado.

<!-- section: next -->
### O que fazer a seguir

Se nada aconteceu, verifique o LED infravermelho no lado esquerdo da caixa com a câmera de um telefone (aparece um brilho roxo).

<!-- feature: subghz-spectrum -->
## Visão do espectro

**Onde encontrar:** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### O que faz

Mostra quão ocupada está uma banda de rádio, com um gráfico de barras ao vivo e uma cascata que rola, com um marcador.

<!-- section: when -->
### Quando usar

Para ver se um controle, sensor ou alarme está transmitindo, ou para achar um canal tranquilo.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só recebe; nunca transmite. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 2. Sub-GHz, destaque 6. Spectrum View e aperte a roda.
2. Aperte a roda para mudar a banda predefinida. Gire a roda para mover o marcador.
3. Aperte OK (ou segure a roda) para sair.

![Visão do espectro: o item de menu, destacado](../images/subghz-spectrum-menu.png)

![Visão do espectro: a tela de execução enquanto trabalha](../images/subghz-spectrum-run.png)

<!-- section: result -->
### O que o resultado significa

Os picos são transmissores ativos. Uma linha plana pode ser apenas uma banda silenciosa; aperte um controle por perto para conferir que a visão funciona. "CC1101 not detected" significa que falta o módulo de rádio.

<!-- section: next -->
### O que fazer a seguir

Capture o sinal visto com 3. Capture Remote.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
