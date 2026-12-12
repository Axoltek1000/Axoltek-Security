<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Cartões e tags NFC (13,56 MHz)

[Voltar ao índice do guia](index.md)

Idiomas: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

O menu 3 lê cartões de acesso, cartões de transporte e tags encostados na parte de trás do dispositivo e diz quão fácil é cloná-los.

<!-- feature: nfc-capture -->
## Capturar um cartão NFC

**Onde encontrar:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### O que faz

Procura um cartão de 13,56 MHz por até 15 segundos, lê o identificador e o tipo (MIFARE Classic, DESFire EV1/EV2/EV3, NTAG...) e salva (8 posições) com um veredicto de segurança. Para assim que lê um cartão; girar a roda adiciona +15 s. O leitor funciona apenas com cartões e etiquetas de 13,56 MHz (MIFARE, DESFire, NTAG, ISO 14443), não com cartões de proximidade ou chaveiros de 125 kHz.

<!-- section: when -->
### Quando usar

Para verificar quão seguro é o seu próprio cartão de acesso ou de transporte.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só lê. Leia apenas cartões seus. Nunca copie um crachá de trabalho. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 3. NFC, destaque 1. Capture NFC Badge e aperte a roda.
2. Encoste o cartão plano na parte de trás do dispositivo. Se nada for encontrado, passe-o devagar pela parte de trás e pelas bordas.
3. Leia o cartão de resultado que aparece; aperte a roda ou OK.

![Capturar um cartão NFC: o item de menu, destacado](../images/nfc-capture-menu.png)

![Capturar um cartão NFC: a tela de execução enquanto trabalha](../images/nfc-capture-run.png)

<!-- section: result -->
### O que o resultado significa

O UID e o tipo são mostrados. Na lista de análises da GUI: CLONEABLE ou DEFAULT-KEYS é High (o cartão pode ser copiado), MIFARE Classic sem chaves de fábrica é Medium e DESFire EV2/EV3 é HARDENED (Low). "PN532 not detected" é falha do leitor, não um resultado vazio. "NOTHING FOUND" depois dos 15 s completos não é falha: não havia nenhum cartão de 13,56 MHz ao alcance. O cartão explica o motivo: "Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges." Muitos chaveiros de acesso de prédios e cartões de proximidade mais antigos são de 125 kHz, que este hardware não consegue ler de forma alguma; confira o tipo do cartão com o leitor NFC de um celular. Nas capturas de tela, o ID do cartão (UID) aparece mascarado.

<!-- section: next -->
### O que fazer a seguir

Execute em seguida 2. MIFARE Key Audit. Para resultados High, planeje a troca para cartões DESFire EV2/EV3.

<!-- feature: nfc-keyaudit -->
## Auditoria de chaves MIFARE

**Onde encontrar:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### O que faz

Testa as chaves de fábrica conhecidas no último cartão capturado.

<!-- section: when -->
### Quando usar

Depois de capturar um cartão MIFARE Classic.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Só lê, no seu próprio cartão. A chave em si nunca é enviada ao PC nem colocada em um relatório. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Capture antes o cartão (1. Capture NFC Badge).
2. Abra 3. NFC, destaque 2. MIFARE Key Audit e aperte a roda.
3. Mantenha o cartão na parte de trás até aparecer o cartão de resultado. Gire a roda para +15 s se precisar de mais tempo.

![Auditoria de chaves MIFARE: o item de menu, destacado](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### O que o resultado significa

"MIFARE KEY VULNERABLE!" em vermelho significa que o cartão ainda usa uma chave de fábrica e pode ser lido e copiado. "Default Keys Rejected" é bom. STOPPED ou falha do leitor não dão veredicto.

O cartão de recusa agora mostra "KeyA sector-0 only: 4/4 rejected". Só a chave A do setor 0 foi testada com 4 chaves de fábrica, por isso não prova que todos os setores estejam seguros.

<!-- section: next -->
### O que fazer a seguir

Peça ao fornecedor dos cartões para trocar as chaves ou passe para DESFire EV2/EV3.

<!-- feature: nfc-saved -->
## Tags salvas: emular ou clonar

**Onde encontrar:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### O que faz

Lista os cartões capturados. Ao escolher um, o dispositivo se passa por esse cartão por 4 segundos; a linha depois da lista grava o primeiro cartão salvo em um cartão virgem.

<!-- section: when -->
### Quando usar

Para testar, no seu próprio leitor, se ele aceita um identificador de cartão copiado.

<!-- section: safe -->
### É seguro e legal?

> **TRANSMITE.** Age sobre outros equipamentos (emulação e gravação de cartões). Use somente com o seu próprio leitor e os seus cartões. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 3. NFC, destaque 3. Saved Tags / Play e aperte a roda.
2. Gire até uma tag salva e aperte a roda; depois encoste a parte de trás do dispositivo no seu leitor em até 4 segundos.
3. Para clonar, escolha a linha depois das tags e encoste um cartão virgem ou "mágico" na parte de trás.
4. Escolha a última linha para sair. Atenção: [Clear Saved NFC Tags] apaga todas as etiquetas salvas de uma vez, sem confirmação.

![Tags salvas: emular ou clonar: o item de menu, destacado](../images/nfc-saved-menu.png)

<!-- section: result -->
### O que o resultado significa

"NFC READER POLLED!" significa que o leitor conversou com o dispositivo. Se a sua porta ou leitor aceitou, o sistema confia apenas no identificador do cartão. "NFC TAGS CLEARED" significa que a linha Clear esvaziou a lista.

<!-- section: next -->
### O que fazer a seguir

Registre uma constatação High e planeje cartões mais seguros (DESFire EV2/EV3) e melhores configurações do leitor.

<!-- feature: nfc-reset -->
## Reiniciar o barramento do PN532

**Onde encontrar:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### O que faz

Reinicia a conexão com o leitor NFC e com o medidor de bateria.

<!-- section: when -->
### Quando usar

Quando as leituras NFC dizem que falta o leitor ou falham repetidamente.

<!-- section: safe -->
### É seguro e legal?

**Não transmite.** Sim. Só reinicia a conexão. Leia as regras em [docs/LEGAL.md](../../LEGAL.md) (seção 3) antes de usar qualquer função que transmita.

<!-- section: steps -->
### Passo a passo

1. Abra 3. NFC, destaque 4. Reset PN532 Bus e aperte a roda.
2. Leia o cartão e aperte a roda.

![Reiniciar o barramento do PN532: o item de menu, destacado](../images/nfc-reset-menu.png)

<!-- section: result -->
### O que o resultado significa

"PN532 (0x24): ONLINE" significa que o leitor voltou. STANDBY significa que ele ainda não responde.

<!-- section: next -->
### O que fazer a seguir

Se continuar em STANDBY, reencaixe o módulo e execute Settings > 16. Hardware Self-Test.

---

Este guia faz parte do Axoltek e é distribuído sob a licença Apache-2.0, como o resto da documentação (veja REUSE.toml). As capturas de tela vêm de um dispositivo real em modo de privacidade, por isso endereços, nomes de rede e códigos aparecem mascarados, e são as mesmas em todos os idiomas.
