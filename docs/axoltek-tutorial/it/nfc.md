<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Tessere e tag NFC (13,56 MHz)

[Torna all'indice della guida](index.md)

Lingue: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

Il menu 3 legge tessere di accesso, tessere per i trasporti e tag appoggiati sul retro del dispositivo e ti dice quanto è facile clonarli.

<!-- feature: nfc-capture -->
## Catturare una tessera NFC

**Dove si trova:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### Cosa fa

Cerca una tessera a 13,56 MHz per al massimo 15 secondi, ne legge identificativo e tipo (MIFARE Classic, DESFire EV1/EV2/EV3, NTAG...) e la salva (8 posizioni) con un verdetto di sicurezza. Si ferma appena legge una tessera; girare la rotella aggiunge +15 s. Il lettore funziona solo con tessere e tag a 13,56 MHz (MIFARE, DESFire, NTAG, ISO 14443), non con le tessere di prossimità o i portachiavi a 125 kHz.

<!-- section: when -->
### Quando usarlo

Per verificare quanto è sicura la tua tessera di accesso o dei trasporti.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Legge soltanto. Leggi solo tessere tue. Non copiare mai un badge di lavoro. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 3. NFC, evidenzia 1. Capture NFC Badge e premi la rotella.
2. Appoggia la tessera piatta sul retro del dispositivo. Se non trova nulla, muovila lentamente sul retro e lungo i bordi.
3. Leggi la scheda che compare; premi la rotella o OK.

![Catturare una tessera NFC: la voce di menu, evidenziata](../images/nfc-capture-menu.png)

![Catturare una tessera NFC: la schermata di esecuzione mentre lavora](../images/nfc-capture-run.png)

<!-- section: result -->
### Cosa significa il risultato

Vengono mostrati UID e tipo. Nell'elenco delle analisi della GUI: CLONEABLE o DEFAULT-KEYS è High (la tessera si può copiare), una MIFARE Classic senza chiavi di fabbrica è Medium e DESFire EV2/EV3 è HARDENED (Low). "PN532 not detected" è un guasto del lettore, non un risultato vuoto. "NOTHING FOUND" dopo tutti i 15 s non è un guasto: non c'era nessuna tessera a 13,56 MHz in portata. La scheda spiega perché: "Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges." Molti portachiavi d'accesso degli edifici e le tessere di prossimità più vecchie sono a 125 kHz, che questo hardware non può leggere affatto; verifica il tipo di tessera con il lettore NFC di un telefono. Nelle schermate l'identificativo della tessera (UID) è mascherato.

<!-- section: next -->
### Cosa fare dopo

Esegui poi 2. MIFARE Key Audit. Per i risultati High pianifica il passaggio a tessere DESFire EV2/EV3.

<!-- feature: nfc-keyaudit -->
## Verifica delle chiavi MIFARE

**Dove si trova:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### Cosa fa

Prova le chiavi di fabbrica note sull'ultima tessera catturata.

<!-- section: when -->
### Quando usarlo

Dopo aver catturato una tessera MIFARE Classic.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Legge soltanto, sulla tua tessera. La chiave non viene mai inviata al PC né messa in un rapporto. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Cattura prima la tessera (1. Capture NFC Badge).
2. Apri 3. NFC, evidenzia 2. MIFARE Key Audit e premi la rotella.
3. Tieni la tessera sul retro finché non compare la scheda del risultato. Gira la rotella per +15 s se ti serve più tempo.

![Verifica delle chiavi MIFARE: la voce di menu, evidenziata](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"MIFARE KEY VULNERABLE!" in rosso significa che la tessera usa ancora una chiave di fabbrica e può essere letta e copiata. "Default Keys Rejected" è un buon risultato. STOPPED o un guasto del lettore non danno verdetto.

La scheda di rifiuto ora indica "KeyA sector-0 only: 4/4 rejected". È stata provata solo la chiave A del settore 0 con 4 chiavi di fabbrica, quindi non dimostra che tutti i settori siano sicuri.

<!-- section: next -->
### Cosa fare dopo

Chiedi al fornitore delle tessere di cambiare le chiavi o passa a DESFire EV2/EV3.

<!-- feature: nfc-saved -->
## Tag salvati: emulare o clonare

**Dove si trova:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### Cosa fa

Elenca le tessere catturate. Scegliendone una, il dispositivo si finge quella tessera per 4 secondi; la riga dopo l'elenco scrive la prima tessera salvata su una tessera vergine.

<!-- section: when -->
### Quando usarlo

Per verificare, sul tuo lettore, se accetta un identificativo di tessera copiato.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Agisce su altri apparecchi (emulazione e scrittura di tessere). Usalo solo con il tuo lettore e le tue tessere. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 3. NFC, evidenzia 3. Saved Tags / Play e premi la rotella.
2. Gira fino a un tag salvato e premi la rotella, poi avvicina il retro del dispositivo al tuo lettore entro 4 secondi.
3. Per clonare, scegli la riga dopo i tag e appoggia una tessera vergine o "magic" sul retro.
4. Scegli l'ultima riga per uscire. Attenzione: [Clear Saved NFC Tags] elimina subito tutti i tag salvati, senza conferma.

![Tag salvati: emulare o clonare: la voce di menu, evidenziata](../images/nfc-saved-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"NFC READER POLLED!" significa che il lettore ha comunicato con il dispositivo. Se la tua porta o il tuo lettore l'ha accettato, il sistema si fida solo dell'identificativo della tessera. "NFC TAGS CLEARED" significa che la riga Clear ha svuotato l'elenco.

<!-- section: next -->
### Cosa fare dopo

Registra un risultato High e pianifica tessere più sicure (DESFire EV2/EV3) e impostazioni migliori del lettore.

<!-- feature: nfc-reset -->
## Riavviare il bus del PN532

**Dove si trova:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### Cosa fa

Riavvia il collegamento con il lettore NFC e con l'indicatore della batteria.

<!-- section: when -->
### Quando usarlo

Quando le letture NFC dicono che il lettore manca o falliscono di continuo.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Riavvia soltanto il collegamento. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 3. NFC, evidenzia 4. Reset PN532 Bus e premi la rotella.
2. Leggi la scheda e premi la rotella.

![Riavviare il bus del PN532: la voce di menu, evidenziata](../images/nfc-reset-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"PN532 (0x24): ONLINE" significa che il lettore è tornato. STANDBY significa che ancora non risponde.

<!-- section: next -->
### Cosa fare dopo

Se resta su STANDBY, reinserisci il modulo ed esegui Settings > 16. Hardware Self-Test.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
