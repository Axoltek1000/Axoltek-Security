<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Primeiros passos

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

Aprenda os controles uma vez: todas as funções do dispositivo os usam da mesma maneira.

<!-- feature: start-controls -->
## Botões, roda e BACK

<!-- section: what -->
### O que faz

O dispositivo tem uma roda que gira e se aperta, e um botão lateral separado que as telas chamam de OK ou BACK. Girar move o destaque, apertar a roda abre ou inicia o item destacado e BACK volta ou para.

Desde o firmware v2.9.9, o botão lateral é Voltar (BACK) em todas as telas. BACK sempre volta um passo e nunca envia, salva, apaga nem responde YES; uma pergunta de exclusão sempre começa em NO. Quando este guia diz "pressione OK para voltar" ou "OK para", trata-se deste botão lateral.

<!-- section: when -->
### Quando usar

Sempre que usar o dispositivo sem o PC.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Navegar pelos menus nunca inicia nada sozinho. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. No menu principal, gire a roda para destacar um dos nove módulos (1. Wi-Fi a 9. Settings).
2. Aperte a roda para abrir a lista do módulo. O primeiro item fica destacado.
3. Gire a roda até o item desejado e aperte-a para iniciá-lo.
4. Aperte BACK para fechar a lista, ou escolha o último item, [Back to Main].
5. Atalho: apertar OK no menu principal inicia o item principal do módulo (Sub-GHz: 3. Capture Remote; Settings: abre a lista).
6. Em qualquer tela de função, segure a roda por cerca de um segundo para sair.

![Botões, roda e BACK: o menu principal](../images/start-controls-home.png)

<!-- section: result -->
### O que o resultado significa

A linha destacada mostra onde você está. Quando uma função termina, você volta à lista de onde a iniciou.

<!-- section: next -->
### O que fazer a seguir

Leia a próxima seção sobre a tela de execução e depois experimente Settings > 16. Hardware Self-Test.

<!-- feature: start-runscreen -->
## A tela de execução (contagem regressiva, parar, mais tempo)

<!-- section: what -->
### O que faz

Cada varredura, captura ou escuta abre a mesma tela de execução: o nome da função, uma contagem regressiva como "Listening 00:12/00:30", uma barra de progresso, linhas ao vivo e um rodapé. O rodapé mostra "BACK/Click=Stop Turn=+15s" (o tempo que você pode adicionar, que depende da opção) ou, quando o tempo não pode ser estendido, "BACK or Click = Stop".

Toda opção com tempo mostra a duração prevista. As varreduras completas (varredura Wi-Fi, linha de base da LAN, Show LAN Devices, diagnóstico de rede, o autoteste) podem terminar antes do tempo; isso conta como concluído, não como parado. As opções de captura (captura IR, captura Sub-GHz, leitura NFC) param assim que capturam algo. A GUI continua conectada durante uma execução, e o botão Stop dela funciona.

<!-- section: when -->
### Quando usar

Sempre que uma função demora mais do que um instante.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. A tela de execução em si nunca transmite nem confirma nada. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Inicie qualquer varredura, por exemplo Sub-GHz > 3. Capture Remote.
2. Acompanhe a contagem regressiva. Gire a roda um passo para adicionar o tempo mostrado no rodapé (por exemplo "Turn=+15s"). Se o rodapé não tiver "Turn=", o tempo não pode ser estendido.
3. Aperte BACK ou a roda a qualquer momento para parar. O dispositivo para em uma fração de segundo.
4. Leia o cartão final e aperte a roda ou OK para continuar.

![A tela de execução (contagem regressiva, parar, mais tempo): a tela de execução enquanto trabalha](../images/start-runscreen-run.png)

<!-- section: result -->
### O que o resultado significa

O cartão final sempre diz uma de quatro coisas. DONE: algo foi encontrado, ou uma varredura terminou antes do tempo e foi concluída. NOTHING FOUND: o rádio escutou (quase) o tempo todo, mas não havia nada. ERROR: uma peça falta ou não funciona, com o motivo. STOPPED: você parou antes, então o resultado é parcial.

<!-- section: next -->
### O que fazer a seguir

Se aparecer ERROR, execute Settings > 16. Hardware Self-Test. Se aparecer NOTHING FOUND, chegue mais perto e tente de novo, ou escute por mais tempo.

<!-- feature: start-btmode -->
## Modo Bluetooth

<!-- section: what -->
### O que faz

O Bluetooth exige que o dispositivo reinicie, porque a voz e o Wi-Fi não cabem na memória junto com o Bluetooth. O dispositivo reinicia no modo Bluetooth (cerca de 10 s), executa a opção de Bluetooth e fica nesse modo até você sair dele.

<!-- section: when -->
### Quando usar

Acontece sozinho quando você escolhe 4. BLE & 2.4G > 1. BLE Device Scan, 2. Tracker/Skimmer ou 4. BadBLE HID Test, 7. Voice & Mic > 4. Pair BT Headset ou 9. Settings > 5. Pair BT Audio/Mic, ou quando a GUI executa a parte BLE do autoteste.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Trocar de modo é só uma reinicialização: nada é enviado e nada que você não escolheu é iniciado. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Escolha a opção de Bluetooth, por exemplo 4. BLE & 2.4G > 1. BLE Device Scan.
2. A tela mostra "Restarting into Bluetooth mode (~10 s)" e o dispositivo reinicia.
3. Agora o cabeçalho mostra BT MODE e a varredura começa sozinha. A exceção é o BadBLE: ele espera na sua linha com "BT MODE READY / Not started automatically. / Press the wheel on it", e você mesmo aperta a roda.
4. Para sair, aperte BACK no menu BLE (ou escolha [Back to Main] ali), deixe o dispositivo sem uso por 5 minutos ou escolha uma opção de Wi-Fi ou de voz. O dispositivo reinicia no modo normal (cerca de 10 s).

![Modo Bluetooth: o cartão de reinicialização](../images/start-btmode-restart.png)

![Modo Bluetooth: o menu BLE com o cabeçalho BT MODE](../images/start-btmode-header.png)

<!-- section: result -->
### O que o resultado significa

Os resultados sobrevivem à reinicialização e chegam à GUI e ao relatório. No modo Bluetooth, a palavra de ativação e os comandos de voz ficam desligados, e o Wi-Fi pode estar desligado, então use o cabo USB para a GUI. "BT MODE FAILED" significa que o Bluetooth não iniciou duas vezes seguidas e o dispositivo voltou ao modo normal.

<!-- section: next -->
### O que fazer a seguir

Para verificar o próprio rádio Bluetooth, execute Settings > 16. Hardware Self-Test enquanto o dispositivo estiver no modo Bluetooth.

<!-- feature: start-pairing -->
## Parear com a GUI

**Onde encontrar:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### O que faz

Liga a GUI da plataforma Axoltek no seu PC ao dispositivo, para que a aba Wireless mostre execuções ao vivo, inicie varreduras e leia resultados.

<!-- section: when -->
### Quando usar

Na primeira vez que usar o dispositivo com um PC, ou depois de restaurar as configurações de fábrica.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Pelo cabo USB a GUI pareia sem código. Por Wi-Fi precisa do código de 6 dígitos mostrado no dispositivo, e códigos errados são bloqueados. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Ligue o dispositivo ao PC com um cabo USB.
2. Na GUI abra a aba Wireless, escolha o modo de pareamento Auto (ou USB Serial) e clique em Verify & Pair.
3. Sem cabo: conecte o PC ao ponto de acesso Wi-Fi do dispositivo, Axoltek-Field-Pair, escolha esse modo na GUI e, no dispositivo, abra 9. Settings > 4. GUI Pairing Code e digite o código de 6 dígitos na GUI.
4. Aperte BACK no dispositivo para fechar a tela do código.

![Parear com a GUI: o item de menu, destacado](../images/start-pairing-menu.png)

<!-- section: result -->
### O que o resultado significa

A GUI mostra o dispositivo como pareado e começa a exibir a tela e o estado dele. Mudanças pela GUI, como armar a armadilha de rede ou iniciar execuções, precisam do cabo USB.

Depois de uma reinicialização para entrar ou sair do modo Bluetooth, a GUI pareia de novo sozinha pelo USB; pelo Wi-Fi, ela pede o código outra vez.

O modo de privacidade, ativado pela GUI ou pelo cabo USB para fazer capturas de tela, mascara o código de pareamento, os endereços (192.168.x.x), os nomes de rede (WiFi-01), os endereços de hardware, os IDs de cartões NFC, os nomes Bluetooth e o relógio. Ele continua ativo após uma reinicialização no modo Bluetooth, mas não depois que o dispositivo é desligado.

<!-- section: next -->
### O que fazer a seguir

Abra o cartão da GUI "Execuções ao vivo, autoteste e análise de capturas" para acompanhar as execuções e clique no botão Guia do dispositivo para abrir este guia.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
