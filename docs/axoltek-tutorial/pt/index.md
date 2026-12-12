<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Guia do dispositivo Axoltek

Idiomas: [English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

Este guia explica em linguagem simples cada função do dispositivo portátil Axoltek (um LilyGO T-Embed CC1101 Plus com Axoltek OS). Cada função tem as mesmas seis partes: o que faz, quando usar, se é segura e legal, os botões exatos que deve apertar, o que o resultado significa e o que fazer a seguir.

## Antes de começar

- Teste apenas equipamentos, redes e cartões que sejam seus ou para os quais tenha autorização por escrito.
- As funções marcadas com TRANSMITE emitem sinais de rádio, infravermelho ou Wi-Fi, que são regulamentados. A região de transmissão vem bloqueada na Nova Zelândia por padrão: lá, 315 e 868 MHz são recusados. Para mudar a região é preciso o cabo USB, o nome da região digitado na GUI e um aperto na roda do dispositivo.
- Cada transmissão é verificada pelo tipo de aparelho: aquecedores só são desligados (OFF) fora da página do próprio controle; portões, portas de garagem, alarmes, fechaduras e veículos são recusados. Enviar sem você junto ao dispositivo (envio sem supervisão ou agendado) não existe.
- Controles salvos, tags NFC e controles da casa ficam no armazenamento da casa do dispositivo. Se o dispositivo não tiver hora da rede, acerte o relógio pela GUI (ela usa o relógio do seu PC).
- Comece por [Primeiros passos](getting-started.md): explica a roda, o botão BACK e a tela de execução usada por todas as varreduras.
- As opções de Bluetooth reiniciam o dispositivo no modo Bluetooth (cerca de 10 s; o cabeçalho mostra BT MODE e a palavra de ativação fica desligada). Para sair, aperte BACK no menu BLE, deixe 5 minutos sem uso ou escolha uma opção de Wi-Fi ou de voz. Veja [Modo Bluetooth](getting-started.md).
- Se uma varredura não encontrar nada ou disser "falha de rádio", execute Settings > 16. Hardware Self-Test.

## Páginas

1. [Primeiros passos](getting-started.md): Botões, roda, BACK, a tela de execução, o modo Bluetooth e o pareamento com a GUI.
2. [Wi-Fi e ferramentas de rede](wifi-network.md): Varreduras Wi-Fi, escuta de tráfego, o teste de portal cativo e as ferramentas de rede.
3. [Rádio Sub-GHz (controles remotos)](sub-ghz.md): Controles remotos: capturar, distinguir código fixo e variável, repetir, espectro.
4. [Cartões e tags NFC (13,56 MHz)](nfc.md): Cartões de acesso e tags: ler, verificar as chaves, emular.
5. [Bluetooth (BLE) e 2,4 GHz](ble-24ghz.md): Dispositivos Bluetooth, rastreadores e receptores de teclado de 2,4 GHz.
6. [Infravermelho](infrared.md): Controles de TV, projetor e da casa: capturar, reproduzir, Find my code, aprender seus próprios controles, importar arquivos, desligamento universal.
7. [BadUSB e ferramentas USB](badusb-usb.md): Fichas de verificação USB, a sessão de teste USB e informações da versão USB.
8. [Voz e áudio](voice-audio.md): Comandos de voz, palavra de ativação, medidor de som e dicas de IA.
9. [Percurso guiado](field-walk.md): Um percurso com cinco pontos de controle por um local.
10. [Configurações e autoteste do hardware](settings-selftest.md): Wi-Fi, IA, pareamento, relógio, som, tela, restauração e o autoteste do hardware.
11. [A sala de crise (para as pessoas que decidem)](war-room.md): Para as duas pessoas que aprovam, sem conhecimentos de informática: avisos no telefone, ler um cartão, aprovar, recusar ou esperar, e desfazer.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.

O dispositivo portátil Axoltek e o seu firmware são proprietários e não fazem parte deste repositório. O firmware não é publicado e não é coberto pela Apache License 2.0.
