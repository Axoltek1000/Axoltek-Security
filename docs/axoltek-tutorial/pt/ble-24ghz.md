<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Bluetooth (BLE) e 2,4 GHz

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

O menu 4 lista dispositivos Bluetooth Low Energy próximos, procura rastreadores e verifica receptores de teclados sem fio. As opções de Bluetooth primeiro reiniciam o dispositivo no modo Bluetooth (veja [Modo Bluetooth](getting-started.md)).

<!-- feature: ble-scan -->
## Varredura de dispositivos BLE

**Onde encontrar:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### O que faz

Procura dispositivos Bluetooth Low Energy por 15 segundos e informa quantos são, rastreadores, possíveis skimmers de cartão e o dispositivo mais forte.

<!-- section: when -->
### Quando usar

Para ver quais dispositivos Bluetooth estão por perto, por exemplo numa sala de reunião.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só escuta, mas nomes e endereços de dispositivos podem ser dados pessoais. Guarde apenas o necessário. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 4. BLE & 2.4G, destaque 1. BLE Device Scan e aperte a roda.
2. A tela mostra "Restarting into Bluetooth mode (~10 s)" e o dispositivo reinicia. Depois o cabeçalho mostra BT MODE e a varredura roda sozinha por 15 s (gire para +15 s, BACK para parar). Os resultados sobrevivem à reinicialização e chegam à GUI.
3. Leia o cartão.

![Varredura de dispositivos BLE: o item de menu, destacado](../images/ble-scan-menu.png)

![Varredura de dispositivos BLE: a tela de execução enquanto trabalha](../images/ble-scan-run.png)

<!-- section: result -->
### O que o resultado significa

"BLE devices: N". Rastreadores em amarelo merecem uma olhada. Nas capturas de tela, os nomes dos dispositivos Bluetooth aparecem mascarados. "No BLE advertisers" significa que o rádio funcionou e não havia nada por perto. "The BLE radio did not start" é uma falha.

<!-- section: next -->
### O que fazer a seguir

Use 2. Tracker/Skimmer para focar nos rastreadores. Para sair do modo Bluetooth: aperte BACK neste menu, deixe o dispositivo sem uso por 5 minutos ou escolha qualquer opção de Wi-Fi ou de voz; o dispositivo reinicia no modo normal.

<!-- feature: ble-tracker -->
## Busca de rastreadores e skimmers

**Onde encontrar:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### O que faz

Uma varredura Bluetooth de 30 segundos (no modo Bluetooth), focada em tipos conhecidos de rastreador (como etiquetas do tipo AirTag) e em dispositivos parecidos com skimmers.

<!-- section: when -->
### Quando usar

Se suspeitar que está sendo rastreado ou que um terminal de pagamento foi adulterado.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só escuta. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 4. BLE & 2.4G, destaque 2. Tracker/Skimmer e aperte a roda.
2. Depois da reinicialização no modo Bluetooth, ande devagar durante os 30 s; gire para +30 s.
3. Leia o cartão.

![Busca de rastreadores e skimmers: o item de menu, destacado](../images/ble-tracker-menu.png)

<!-- section: result -->
### O que o resultado significa

"Trackers:" diz o tipo de rastreador encontrado. Um sinal forte que o acompanha por toda parte é o sinal de alerta.

<!-- section: next -->
### O que fazer a seguir

Verifique bolsa e carro; no caso de skimmers, avise o dono do terminal. Para sair do modo Bluetooth: aperte BACK neste menu, deixe o dispositivo sem uso por 5 minutos ou escolha qualquer opção de Wi-Fi ou de voz; o dispositivo reinicia no modo normal.

<!-- feature: ble-mousejack -->
## Verificação MouseJack com nRF24

**Onde encontrar:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### O que faz

Varre os canais de 2,4 GHz usados por muitos teclados e mouses sem fio para achar receptores que possam aceitar teclas injetadas.

<!-- section: when -->
### Quando usar

Para verificar seus próprios teclados e mouses sem fio.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só recebe. Teste apenas seus próprios teclados e mouses. Esta parte precisa do módulo nRF24 opcional. Não precisa do modo Bluetooth. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 4. BLE & 2.4G, destaque 3. nRF24 MouseJack e aperte a roda.
2. Use o teclado ou o mouse por perto durante a varredura.
3. Leia o cartão.

![Verificação MouseJack com nRF24: o item de menu, destacado](../images/ble-mousejack-menu.png)

<!-- section: result -->
### O que o resultado significa

"RISK: HID Dongle Candidate!" significa que foi visto um receptor possivelmente vulnerável. ERROR com "may not be fitted" significa que esta placa não tem módulo nRF24, então não há veredicto.

<!-- section: next -->
### O que fazer a seguir

Atualize o firmware do receptor (por exemplo Logitech Unifying) ou troque-o por um modelo Bluetooth.

<!-- feature: ble-badble -->
## Verificação BadBLE HID

**Onde encontrar:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### O que faz

Procura, por 20 s (gire para +10 s), teclados Bluetooth e outros dispositivos de entrada próximos com os quais um computador poderia parear.

<!-- section: when -->
### Quando usar

Para verificar que seus computadores não pareiam com teclados Bluetooth desconhecidos.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Neste firmware ele só varre. Mesmo assim, a GUI pede uma confirmação digitada porque ele pertence à família de testes de digitação. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 4. BLE & 2.4G, destaque 4. BadBLE HID Test e aperte a roda. O dispositivo reinicia no modo Bluetooth e volta a esta linha com "BT MODE READY / Not started automatically. / Press the wheel on it": ele nunca começa sozinho, então aperte a roda de novo para executá-lo.
2. Leia o cartão.

![Verificação BadBLE HID: o item de menu, destacado](../images/ble-badble-menu.png)

<!-- section: result -->
### O que o resultado significa

"WARN: Open BLE HID in range" significa que um dispositivo de entrada Bluetooth está se anunciando por perto. "PASS: No Rogue BLE HID Found" é bom.

<!-- section: next -->
### O que fazer a seguir

Garanta que seus computadores só pareiem dispositivos Bluetooth depois da aprovação de um usuário. Para sair do modo Bluetooth: aperte BACK neste menu, deixe o dispositivo sem uso por 5 minutos ou escolha qualquer opção de Wi-Fi ou de voz; o dispositivo reinicia no modo normal.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
