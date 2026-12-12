<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Percorso guidato

[Torna all'indice della guida](index.md)

Lingue: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

Il menu 8 registra i livelli radio in cinque punti di controllo mentre percorri un sito.

<!-- feature: walk-checkpoints -->
## Segnare i punti di controllo e passare al successivo

**Dove si trova:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### Cosa fa

Un percorso in cinque tappe (confine con la strada, reception, postazioni di lavoro, cancello/garage, sala server). Segnare un punto registra lì i livelli dei segnali Wi-Fi e Sub-GHz.

<!-- section: when -->
### Quando usarlo

Durante un sopralluogo, per vedere fin dove arrivano i segnali.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Registra solo livelli di segnale. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Vai al punto di controllo indicato come attivo (inizia da 1. Street Boundary).
2. Apri 8. Field Walk, evidenzia 1. Mark Checkpoint e premi la rotella.
3. La misura dura 5 s (gira per +5 s). Leggi la scheda; indica il punto successivo. Usa 2. Next Checkpoint per saltarne uno. In modalità Bluetooth, Mark Checkpoint richiede il Wi-Fi, quindi il dispositivo si riavvia prima in modalità normale.

![Segnare i punti di controllo e passare al successivo: la voce di menu, evidenziata](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"CHECKPOINT LOGGED!" con il picco Wi-Fi e il livello Sub-GHz. Un Wi-Fi forte al confine con la strada significa che la tua rete si sente dall'esterno.

Il valore Wi-Fi è la lettura più forte di un access point misurato dal vivo in quel punto per 5 secondi: la rete scelta nella scansione Wi-Fi, altrimenti la prima dell'elenco. "Target AP not heard here" significa che qui non è stato ricevuto.

<!-- section: next -->
### Cosa fare dopo

Segna tutti e cinque, poi leggi 4. Walk Summary.

<!-- feature: walk-summary -->
## Riepilogo e azzeramento del percorso

**Dove si trova:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### Cosa fa

Mostra quanti punti di controllo sono stati fatti e le letture principali. 3. Reset Walk Log li azzera tutti e cinque per ricominciare.

<!-- section: when -->
### Quando usarlo

Alla fine di un percorso o prima di uno nuovo.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 8. Field Walk, evidenzia 4. Walk Summary e premi la rotella.
2. Per ricominciare, scegli invece 3. Reset Walk Log.

![Riepilogo e azzeramento del percorso: la voce di menu, evidenziata](../images/walk-summary-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"Completed: N of 5 Checkpoints" con le letture Wi-Fi in strada e Sub-GHz al cancello. La GUI legge lo stesso registro per il rapporto del dominio 13.

<!-- section: next -->
### Cosa fare dopo

Salva i risultati wireless dalla GUI.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
