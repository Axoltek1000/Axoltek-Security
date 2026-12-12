<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Configurações e autoteste do hardware

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

O menu 9 reúne as configurações do dispositivo. Aperte OK no menu principal com Settings destacado para abrir esta lista diretamente.

<!-- feature: settings-wifi -->
## Conectar ao Wi-Fi

**Onde encontrar:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### O que faz

Procura redes, deixa você escolher uma e digitar a senha com a roda, e salva.

<!-- section: when -->
### Quando usar

Antes de usar as ferramentas de rede, a hora por NTP, a rádio pela internet ou o Ollama.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. A senha fica guardada no dispositivo e nunca aparece nas capturas de tela. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 1. Connect Local WiFi e aperte a roda.
2. Gire até a sua rede e aperte a roda.
3. Digite a senha: gire até cada caractere e aperte a roda. Aperte OK (ou escolha [SAVE]) para salvar.

![Conectar ao Wi-Fi: o item de menu, destacado](../images/settings-wifi-menu.png)

<!-- section: result -->
### O que o resultado significa

O dispositivo entra na rede; a barra de estado mostra que está conectado. Você também pode enviar os dados do Wi-Fi pela GUI.

<!-- section: next -->
### O que fazer a seguir

Defina o fuso horário (7. Time Zone) para o relógio sincronizar.

<!-- feature: settings-ai -->
## Conexão de IA (host Ollama, chave de API, provedores)

**Onde encontrar:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### O que faz

2. Set Ollama IP/Host e 3. Set LLM API Key são digitados com a roda. 10. Add LLM / Voice explica que os provedores em nuvem são adicionados pela GUI.

<!-- section: when -->
### Quando usar

Para usar a dica de IA ou os provedores de voz.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. As chaves ficam no dispositivo e não aparecem nas capturas de tela. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 2. Set Ollama IP/Host e aperte a roda.
2. Digite o endereço e a porta (por exemplo 192.168.x.x:11434, com o endereço do seu servidor) e aperte OK para salvar.
3. Para uma chave, use 3. Set LLM API Key do mesmo jeito, ou cole-a na GUI.

![Conexão de IA (host Ollama, chave de API, provedores): o item de menu, destacado](../images/settings-ai-menu.png)

<!-- section: result -->
### O que o resultado significa

O valor salvo é usado por 7. Voice & Mic > 1. Ask Ollama Voice.

<!-- section: next -->
### O que fazer a seguir

Teste com 1. Ask Ollama Voice.

<!-- feature: settings-pairing -->
## Código de pareamento da GUI

**Onde encontrar:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### O que faz

Mostra o código de 6 dígitos que a GUI precisa para parear por Wi-Fi e pode criar um novo.

<!-- section: when -->
### Quando usar

Ao parear pelo ponto de acesso Wi-Fi, ou para cortar um PC que conhecia o código antigo.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Um código novo também encerra todas as sessões Wi-Fi existentes. Esta tela nunca é capturada para as imagens. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 4. GUI Pairing Code e aperte a roda.
2. Digite o código na GUI.
3. Para um código novo, gire até New PIN e aperte a roda. Aperte BACK para sair.

![Código de pareamento da GUI: o item de menu, destacado](../images/settings-pairing-menu.png)

<!-- section: result -->
### O que o resultado significa

A GUI mostra o dispositivo como pareado.

<!-- section: next -->
### O que fazer a seguir

Veja Primeiros passos > Parear com a GUI.

<!-- feature: settings-bt -->
## Parear áudio ou microfone Bluetooth

**Onde encontrar:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### O que faz

A mesma tela de áudio Bluetooth de Voice & Mic > 4: este chip não suporta áudio Bluetooth clássico. A busca reinicia o dispositivo no modo Bluetooth (cerca de 10 s).

<!-- section: when -->
### Quando usar

Só para confirmar a limitação.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 5. Pair BT Audio/Mic e aperte a roda.
2. Leia a mensagem e escolha a última linha para sair.

![Parear áudio ou microfone Bluetooth: o item de menu, destacado](../images/settings-bt-menu.png)

<!-- section: result -->
### O que o resultado significa

"BT AUDIO UNAVAILABLE".

<!-- section: next -->
### O que fazer a seguir

Use o alto-falante e o microfone embutidos. Saia do modo Bluetooth com BACK no menu BLE, com 5 minutos sem uso ou com qualquer opção de Wi-Fi ou de voz.

<!-- feature: settings-clock -->
## Relógio, temporizador e fuso horário

**Onde encontrar:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### O que faz

6. Set Clock & Timer ajusta o dia, a hora e um temporizador (desligado, 5, 15, 30 ou 60 minutos). 7. Time Zone escolhe o seu fuso e sincroniza a hora por Wi-Fi.

<!-- section: when -->
### Quando usar

Depois do primeiro uso, ou quando o relógio estiver errado.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 7. Time Zone e aperte a roda; gire até o seu fuso e aperte a roda.
2. Para a hora manual, abra 6. Set Clock & Timer: gire até um campo, aperte para editar, gire para mudar e aperte de novo.
3. Escolha Save & Exit (ou aperte OK) para salvar.

![Relógio, temporizador e fuso horário: o item de menu, destacado](../images/settings-clock-menu.png)

<!-- section: result -->
### O que o resultado significa

"TIME ZONE SET" com "Synced" se havia Wi-Fi; senão o fuso é salvo e sincronizado depois.

Sem hora da rede? Com o dispositivo no cabo USB, abra o painel da GUI "Bases do Home Assist (armazenamento, relógio, região de transmissão)" e clique em "Sincronizar o relógio do dispositivo com este PC": o dispositivo pega o relógio do PC ("Relógio do dispositivo acertado a partir deste PC.").

<!-- section: next -->
### O que fazer a seguir

Nada mais; registros e pontos de controle agora levam a hora certa.

<!-- feature: settings-radio -->
## Rádio pela internet e volume do dispositivo

**Onde encontrar:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### O que faz

8. Internet Radio toca uma estação pelo alto-falante embutido (precisa de Wi-Fi). 9. Device Volume ajusta o volume dos bipes, da voz e da rádio.

<!-- section: when -->
### Quando usar

Para som de fundo, ou para deixar os bipes mais altos ou mais baixos.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 9. Device Volume, aperte a roda, gire para ajustar o nível e aperte a roda para salvar.
2. Para a rádio, abra 8. Internet Radio, gire até uma estação e aperte a roda; escolha Stop para parar. OK aumenta o volume.

![Rádio pela internet e volume do dispositivo: o item de menu, destacado](../images/settings-radio-menu.png)

<!-- section: result -->
### O que o resultado significa

"VOLUME SAVED" com o nível (0-21). "RADIO START FAILED" significa sem Wi-Fi ou estação inacessível.

<!-- section: next -->
### O que fazer a seguir

Nada mais.

<!-- feature: settings-display -->
## Rotação da tela e brilho

**Onde encontrar:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### O que faz

11. Rotate Screen 180 vira a tela de cabeça para baixo. 12. Brightness/Stealth alterna entre 100%, 65%, 35% e Stealth (anel de LED apagado).

<!-- section: when -->
### Quando usar

Para uso com a mão esquerda, ou para ser discreto.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 11. Rotate Screen 180 ou 12. Brightness/Stealth e aperte a roda.
2. Aperte de novo para continuar alternando.

![Rotação da tela e brilho: o item de menu, destacado](../images/settings-display-menu.png)

<!-- section: result -->
### O que o resultado significa

O cartão confirma o novo modo; ele é salvo e mantido depois de reiniciar.

<!-- section: next -->
### O que fazer a seguir

Nada mais.

<!-- feature: settings-clear -->
## Apagar capturas

**Onde encontrar:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### O que faz

Apaga todos os controles salvos, as tags NFC e o registro do percurso, incluindo as cópias guardadas no armazenamento da casa do dispositivo. As configurações de Wi-Fi e IA são mantidas.

<!-- section: when -->
### Quando usar

Depois de um teste, para que nenhum sinal capturado fique no dispositivo.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Pergunta antes, com NO selecionado. (Nas listas salvas, [Clear All Remotes] também pergunta antes, "Delete all N remotes?"; já a linha [Clear Saved NFC Tags] não pergunta: apaga na hora.) Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 13. Clear Captures e aperte a roda.
2. Gire até YES e aperte a roda para apagar, ou aperte a roda em NO para cancelar.

![Apagar capturas: o item de menu, destacado](../images/settings-clear-menu.png)

<!-- section: result -->
### O que o resultado significa

"CAPTURE VAULT CLEARED!": as listas salvas ficam vazias. "VAULT NOT FULLY CLEARED" significa que as cópias no armazenamento da casa não puderam ser removidas; um Factory Reset as apaga.

<!-- section: next -->
### O que fazer a seguir

Antes de apagar, grave no relatório as constatações de que precisar.

<!-- feature: settings-protected -->
## Restaurar padrões de fábrica e desligar

**Onde encontrar:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### O que faz

14. Factory Reset apaga todas as configurações, chaves, o código de pareamento e as capturas e reinicia o dispositivo. 15. Power Off Device o desliga.

<!-- section: when -->
### Quando usar

Antes de passar o dispositivo a outra pessoa (restaurar), ou para economizar bateria (desligar).

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Ambos são protegidos: só podem ser escolhidos no próprio dispositivo, nunca pelo PC nem por voz. A restauração pergunta antes, com NO selecionado. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings e destaque 14. Factory Reset ou 15. Power Off Device.
2. Aperte a roda. Para restaurar, gire até YES e aperte a roda para confirmar.

![Restaurar padrões de fábrica e desligar: o item de menu, destacado](../images/settings-protected-menu.png)

<!-- section: result -->
### O que o resultado significa

Depois de restaurar, o dispositivo reinicia com as configurações padrão e um novo código de pareamento.

<!-- section: next -->
### O que fazer a seguir

Pareie a GUI de novo e configure o Wi-Fi e o fuso horário.

<!-- feature: settings-selftest -->
## Autoteste do hardware

**Onde encontrar:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### O que faz

Verifica 9 componentes: rádio Sub-GHz CC1101 (identificador do chip e um teste de ruído ao vivo), leitor NFC PN532, receptor infravermelho, módulo nRF24 de 2,4 GHz, cartão MicroSD, microfone, teste em loop do alto-falante, RAM interna e o rádio BLE. Cada um recebe PASS ou FAIL com uma correção. A linha de infravermelho também verifica se o hardware de temporização usado para capturar e reproduzir IR consegue iniciar.

<!-- section: when -->
### Quando usar

Antes de uma visita de campo, depois de uma queda, ou quando uma varredura informa falha ou nunca encontra nada.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só lê o hardware e nunca transmite. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 9. Settings, destaque 16. Hardware Self-Test e aperte a roda.
2. Espere até cerca de 20 s enquanto cada componente é verificado; pode terminar antes. A GUI continua respondendo e também pode executar o autoteste no modo Bluetooth.
3. Leia o cartão de resumo. Na GUI, o painel Autoteste do hardware mostra cada linha.

![Autoteste do hardware: o item de menu, destacado](../images/settings-selftest-menu.png)

![Autoteste do hardware: a tela de execução enquanto trabalha](../images/settings-selftest-run.png)

![Autoteste do hardware: o cartão de resumo](../images/settings-selftest-done.png)

<!-- section: result -->
### O que o resultado significa

"SELF-TEST: N/M OK", em que M é o número de componentes realmente verificados (uma linha BLE pulada não conta). Cada componente com falha aparece com a correção, por exemplo "Reseat the CC1101 module" ou, para o nRF24, "Module not fitted on this board revision".

O teste agora emite um bip curto de 1 kHz e escuta-o com o microfone, e pede ao leitor NFC a sua versão de firmware. Um altifalante silenciado aparece como "not tested", não como aprovado.

Linha BLE: no modo normal, o rádio BLE não é testado. A linha informa a última inicialização no modo Bluetooth desde que o dispositivo foi ligado, ou "Not checked: BLE runs in BT mode only" (pulada, não é falha). A correção: faça uma varredura BLE (o dispositivo reinicia no modo Bluetooth) e execute o autoteste nesse modo.

Linha MicroSD: sem cartão instalado, ela mostra FAIL com uma correção. Isso é esperado se você não tem cartão; afeta apenas a unidade SD via USB e o registro de logs.

<!-- section: next -->
### O que fazer a seguir

Conserte os componentes com falha antes de confiar nas varreduras que dependem deles. A falta do nRF24 só afeta a verificação MouseJack.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
