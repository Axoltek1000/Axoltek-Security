<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Percurso guiado

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

O menu 8 registra leituras de rádio em cinco pontos de controle enquanto você percorre um local.

<!-- feature: walk-checkpoints -->
## Marcar pontos de controle e passar ao próximo

**Onde encontrar:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### O que faz

Um percurso em cinco etapas (limite com a rua, recepção, estações de trabalho, portão/garagem, sala de servidores). Marcar um ponto registra ali os níveis de sinal Wi-Fi e Sub-GHz.

<!-- section: when -->
### Quando usar

Durante uma vistoria do local, para ver até onde os sinais vazam.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só registra níveis de sinal. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Vá até o ponto de controle mostrado como ativo (comece por 1. Street Boundary).
2. Abra 8. Field Walk, destaque 1. Mark Checkpoint e aperte a roda.
3. A medição leva 5 s (gire para +5 s). Leia o cartão; ele indica o próximo ponto. Use 2. Next Checkpoint para pular um. No modo Bluetooth, Mark Checkpoint precisa de Wi-Fi, então o dispositivo primeiro reinicia no modo normal.

![Marcar pontos de controle e passar ao próximo: o item de menu, destacado](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### O que o resultado significa

"CHECKPOINT LOGGED!" com o pico Wi-Fi e o nível Sub-GHz. Wi-Fi forte no limite com a rua significa que sua rede é captada do lado de fora.

O valor de Wi-Fi é a leitura mais forte de um ponto de acesso medido ao vivo no local durante 5 segundos: a rede escolhida na varredura Wi-Fi ou, se não houver, a primeira da lista. "Target AP not heard here" significa que não foi recebido neste ponto.

<!-- section: next -->
### O que fazer a seguir

Marque os cinco e depois leia 4. Walk Summary.

<!-- feature: walk-summary -->
## Resumo e reinício do percurso

**Onde encontrar:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### O que faz

Mostra quantos pontos de controle foram feitos e as leituras principais. 3. Reset Walk Log apaga os cinco para recomeçar.

<!-- section: when -->
### Quando usar

No fim de um percurso, ou antes de um novo.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 8. Field Walk, destaque 4. Walk Summary e aperte a roda.
2. Para recomeçar, escolha 3. Reset Walk Log.

![Resumo e reinício do percurso: o item de menu, destacado](../images/walk-summary-menu.png)

<!-- section: result -->
### O que o resultado significa

"Completed: N of 5 Checkpoints" com as leituras de Wi-Fi na rua e de Sub-GHz no portão. A GUI lê o mesmo registro para o relatório do domínio 13.

<!-- section: next -->
### O que fazer a seguir

Grave as constatações sem fio pela GUI.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
