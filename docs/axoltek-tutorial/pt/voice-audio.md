<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Voz e áudio

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

O menu 7 cobre o microfone, o alto-falante, os comandos de voz offline e o assistente de IA.

<!-- feature: voice-ollama -->
## Perguntar ao Ollama (dica de IA)

**Onde encontrar:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### O que faz

Envia um resumo curto das últimas varreduras ao seu servidor local de IA Ollama e mostra uma dica de segurança de uma linha. Sem Wi-Fi ou Ollama, mostra uma dica embutida.

<!-- section: when -->
### Quando usar

Para uma pista rápida em linguagem simples depois de uma varredura.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só são enviadas contagens e frequências, e apenas para o endereço do Ollama que você definiu. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Defina antes o servidor: 9. Settings > 2. Set Ollama IP/Host, e conecte-se a um Wi-Fi.
2. Abra 7. Voice & Mic, destaque 1. Ask Ollama Voice e aperte a roda.
3. Espere até 60 s (esse tempo não pode ser estendido) e leia o cartão. Enquanto isso, a GUI continua respondendo.

![Perguntar ao Ollama (dica de IA): o item de menu, destacado](../images/voice-ollama-menu.png)

<!-- section: result -->
### O que o resultado significa

"OLLAMA AI RESPONSE" mostra a dica da IA. "ON-DEVICE AI ADVISOR" significa que o servidor não foi alcançado e uma dica embutida é mostrada.

<!-- section: next -->
### O que fazer a seguir

Trate a dica como uma pista e confira com o relatório completo.

<!-- feature: voice-dbmeter -->
## Medidor de som (dB)

**Onde encontrar:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### O que faz

Mede o nível sonoro por 30 segundos (gire a roda para +30 s) e mostra média, mínimo e máximo, e se houve voz.

<!-- section: when -->
### Quando usar

Para verificar se uma sala é silenciosa o bastante para conversas confidenciais, ou para testar o microfone.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Nada é gravado nem enviado; só os níveis são medidos. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 7. Voice & Mic, destaque 2. Acoustic dB Meter e aperte a roda.
2. Acompanhe o nível ao vivo. Gire para +30 s; BACK para.
3. Leia o cartão.

![Medidor de som (dB): o item de menu, destacado](../images/voice-dbmeter-menu.png)

![Medidor de som (dB): a tela de execução enquanto trabalha](../images/voice-dbmeter-run.png)

<!-- section: result -->
### O que o resultado significa

"Average: N dB SPL" e "Voice / Conversation: ACTIVE" ou "Quiet Room". "Mic returns silence" é falha do microfone.

O medidor agora mostra "Leq N dB(A) uncal." com Lmin e Lmax: uma média ponderada A da energia sonora de toda a medição. O microfone não é calibrado: compare leituras entre si, não com um decibelímetro.

<!-- section: next -->
### O que fazer a seguir

Se as conversas chegam a áreas públicas, adicione mascaramento sonoro ou mude as reuniões de lugar.

<!-- feature: voice-fox -->
## Tom de caça ao sinal (fox-hunt)

**Onde encontrar:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### O que faz

Liga um tom que fica mais agudo conforme o sinal Sub-GHz fica mais forte, para você caminhar até um transmissor escondido.

<!-- section: when -->
### Quando usar

Para encontrar um transmissor que viu na visão do espectro.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só recebe na banda atual. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Sintonize antes a banda (2. Sub-GHz > 1. Cycle Band).
2. Abra 7. Voice & Mic, destaque 3. RF Fox-Hunt Tone e aperte a roda para ligar.
3. Ande; quanto mais agudo, mais perto você está.
4. Escolha o item de novo para desligar.

![Tom de caça ao sinal (fox-hunt): o item de menu, destacado](../images/voice-fox-menu.png)

<!-- section: result -->
### O que o resultado significa

"RF FOX-HUNT TONE: ON" com a banda e o nível de sinal atual.

<!-- section: next -->
### O que fazer a seguir

Depois de encontrar, capture o sinal com 2. Sub-GHz > 3. Capture Remote.

<!-- feature: voice-bt -->
## Parear um fone Bluetooth

**Onde encontrar:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### O que faz

Procura dispositivos de áudio Bluetooth. O chip do dispositivo só suporta Bluetooth Low Energy, então fones clássicos não conseguem se conectar; a tela informa isso.

<!-- section: when -->
### Quando usar

Só para confirmar essa limitação.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 7. Voice & Mic, destaque 4. Pair BT Headset e aperte a roda.
2. Escolha a linha de busca: o dispositivo reinicia no modo Bluetooth (cerca de 10 s). Depois escolha qualquer linha de fone e leia a mensagem.
3. Escolha a última linha para sair.

![Parear um fone Bluetooth: o item de menu, destacado](../images/voice-bt-menu.png)

<!-- section: result -->
### O que o resultado significa

"BT AUDIO UNAVAILABLE": use o alto-falante embutido. A mensagem é a mesma no modo Bluetooth.

<!-- section: next -->
### O que fazer a seguir

Saia do modo Bluetooth com BACK no menu BLE, com 5 minutos sem uso ou com qualquer opção de Wi-Fi ou de voz (por exemplo 5. Voice Commands); o dispositivo reinicia no modo normal.

<!-- feature: voice-commands -->
## Comandos de voz

**Onde encontrar:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### O que faz

Reconhece no próprio dispositivo comandos curtos falados em inglês, sem internet: diga "Hi ESP" e depois um comando como "scan network", "battery status", "start canary" ou "volume up". Um comando abre a mesma tela que o menu.

<!-- section: when -->
### Quando usar

Para uso sem as mãos em campo.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. A fala é processada no dispositivo. Comandos que mudam algo (canary on/off, volume) esperam você girar até YES e apertar a roda; a voz nunca transmite. No modo Bluetooth os comandos de voz ficam desligados; escolher 5. Voice Commands primeiro reinicia o dispositivo no modo normal. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 7. Voice & Mic, destaque 5. Voice Commands e aperte a roda.
2. Diga "Hi ESP", espere o bipe e diga o comando. Ou aperte a roda para falar sem a palavra de ativação.
3. Para um comando que muda uma configuração, gire até YES e aperte a roda em até 15 segundos.
4. Aperte OK (ou segure a roda) para sair.

![Comandos de voz: o item de menu, destacado](../images/voice-commands-menu.png)

![Comandos de voz: a tela de execução enquanto trabalha](../images/voice-commands-run.png)

<!-- section: result -->
### O que o resultado significa

"Heard:" mostra o comando e "Result:" o que aconteceu. "scan network" abre a tela de execução da varredura Wi-Fi. "Unavailable" significa que os modelos de voz não estão instalados.

<!-- section: next -->
### O que fazer a seguir

Ative 6. Wake Word On/Off para usar a voz sem abrir esta tela.

<!-- feature: voice-wake -->
## Ligar ou desligar a palavra de ativação

**Onde encontrar:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### O que faz

Liga ou desliga a escuta em segundo plano de "Hi ESP". Ligada, os comandos de voz funcionam também no menu principal, e a configuração continua após reiniciar.

<!-- section: when -->
### Quando usar

Se quiser controle por voz o tempo todo.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Gasta um pouco mais de bateria. Outras funções do microfone a pausam enquanto rodam. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 7. Voice & Mic, destaque 6. Wake Word On/Off e aperte a roda.
2. Leia o cartão (WAKE WORD: ON ou OFF).

![Ligar ou desligar a palavra de ativação: o item de menu, destacado](../images/voice-wake-menu.png)

<!-- section: result -->
### O que o resultado significa

ON: diga "Hi ESP" e um comando a qualquer momento. OFF: o microfone fica livre. No modo Bluetooth a palavra de ativação fica sempre desligada; ela volta quando o dispositivo reinicia no modo normal.

<!-- section: next -->
### O que fazer a seguir

Desligue quando não precisar, para economizar bateria.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
