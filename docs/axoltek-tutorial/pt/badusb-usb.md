<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB e ferramentas USB

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

O menu 6 reúne listas de verificação de segurança USB e as ferramentas para compartilhar o cartão SD com um computador.

<!-- feature: usb-hidcards -->
## Fichas de verificação de segurança USB

**Onde encontrar:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### O que faz

Os itens 1 a 4 (Safe HID Verify, Run DuckyScript, Check USB Lockout, Reset HID State) mostram uma ficha sobre ataques com teclados USB: verifique se seus computadores bloqueiam teclados USB desconhecidos quando estão bloqueados. Neste firmware eles não digitam nada.

<!-- section: when -->
### Quando usar

Ao revisar as políticas para dispositivos USB.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só mostram uma ficha. A GUI pede uma confirmação digitada porque pertencem à família de testes de digitação. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 6. BadUSB HID, destaque um dos itens 1-4 e aperte a roda.
2. Leia a ficha e aperte a roda.

![Fichas de verificação de segurança USB: o item de menu, destacado](../images/usb-hidcards-menu.png)

<!-- section: result -->
### O que o resultado significa

A ficha diz qual é a verificação (por exemplo "Win+R Lock-Screen Check") e a política a confirmar.

O título do cartão é "GUIDANCE ONLY - not tested": nada foi enviado a um computador, por isso é uma lista de verificação, nunca uma aprovação.

<!-- section: next -->
### O que fazer a seguir

Verifique a política de controle de dispositivos USB nos seus computadores.

<!-- feature: usb-sddrive -->
## Unidade SD por USB (sessão de teste USB)

**Onde encontrar:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### O que faz

Inicia uma sessão de teste USB: o computador vê o cartão SD do dispositivo como uma unidade USB (só leitura ou leitura e escrita). É preciso um cartão MicroSD; sem ele a sessão não pode começar (veja a linha MicroSD de Settings > 16. Hardware Self-Test). A conexão USB da GUI cai durante a sessão e o dispositivo reinicia no final.

<!-- section: when -->
### Quando usar

Para copiar capturas ou registros do cartão SD sem a GUI.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Muda a conexão USB, por isso exige segurar a roda por 2 segundos e nunca é iniciada pelo PC. Em leitura e escrita o computador pode alterar ou apagar arquivos. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 6. BadUSB HID, destaque 5. USB SD Drive e aperte a roda.
2. Gire até SD drive read-only (recomendado) e aperte a roda.
3. Segure a roda por 2 segundos para confirmar (OK cancela).
4. Copie os arquivos e depois encerre a sessão no dispositivo. Ela termina sozinha após 15 minutos e o dispositivo reinicia.

![Unidade SD por USB (sessão de teste USB): o item de menu, destacado](../images/usb-sddrive-menu.png)

<!-- section: result -->
### O que o resultado significa

O computador mostra uma unidade nova. Depois de reiniciar, o dispositivo volta à sua porta USB normal.

<!-- section: next -->
### O que fazer a seguir

Reconecte a GUI depois de reiniciar.

<!-- feature: usb-info -->
## Modo e versão USB

**Onde encontrar:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### O que faz

Explica qual versão do firmware está rodando (padrão ou ferramentas USB) e como trocar.

<!-- section: when -->
### Quando usar

Quando o dispositivo não aparece no PC como esperado.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só informação. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 6. BadUSB HID, destaque 6. USB Mode / Build e aperte a roda.
2. Gire a roda para rolar; aperte OK para sair.

![Modo e versão USB: o item de menu, destacado](../images/usb-info-menu.png)

![Modo e versão USB: a tela de execução enquanto trabalha](../images/usb-info-run.png)

<!-- section: result -->
### O que o resultado significa

"USB MODE: DEFAULT BUILD" ou "TOOLS BUILD", com os passos de recuperação.

<!-- section: next -->
### O que fazer a seguir

Desde a v2.9.5, se o PC não vir o dispositivo depois que você desconectar e reconectar o cabo enquanto ele funciona na bateria, a versão padrão pode se reconectar ao PC sozinha em poucos segundos (isso ainda não foi confirmado no hardware). Se o PC continuar sem ver o dispositivo, desconecte e conecte de novo, ou segure a roda enquanto liga o cabo para entrar no modo de recuperação.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
