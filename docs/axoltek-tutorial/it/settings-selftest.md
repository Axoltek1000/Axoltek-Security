<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Impostazioni e autotest dell'hardware

[Torna all'indice della guida](index.md)

Lingue: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

Il menu 9 contiene le impostazioni del dispositivo. Premi OK nel menu principale con Settings evidenziato per aprire subito questo elenco.

<!-- feature: settings-wifi -->
## Collegarsi al Wi-Fi

**Dove si trova:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### Cosa fa

Cerca le reti, ti fa sceglierne una, digitarne la password con la rotella e la salva.

<!-- section: when -->
### Quando usarlo

Prima di usare gli strumenti di rete, l'ora NTP, la radio via Internet od Ollama.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. La password è salvata sul dispositivo e non compare mai nelle schermate. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 1. Connect Local WiFi e premi la rotella.
2. Gira fino alla tua rete e premi la rotella.
3. Digita la password: gira fino a ogni carattere e premi la rotella. Premi OK (o scegli [SAVE]) per salvare.

![Collegarsi al Wi-Fi: la voce di menu, evidenziata](../images/settings-wifi-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Il dispositivo si collega alla rete; la barra di stato mostra che è connesso. Puoi anche inviare i dati del Wi-Fi dalla GUI.

<!-- section: next -->
### Cosa fare dopo

Imposta il fuso orario (7. Time Zone) perché l'orologio si sincronizzi.

<!-- feature: settings-ai -->
## Collegamento IA (host Ollama, chiave API, fornitori)

**Dove si trova:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### Cosa fa

2. Set Ollama IP/Host e 3. Set LLM API Key si digitano con la rotella. 10. Add LLM / Voice spiega che i fornitori cloud si aggiungono dalla GUI.

<!-- section: when -->
### Quando usarlo

Per usare il consiglio dell'IA o i fornitori vocali.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Le chiavi restano sul dispositivo e non compaiono nelle schermate. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 2. Set Ollama IP/Host e premi la rotella.
2. Digita indirizzo e porta (ad esempio 192.168.x.x:11434, con l'indirizzo del tuo server) e premi OK per salvare.
3. Per una chiave usa 3. Set LLM API Key allo stesso modo, oppure incollala nella GUI.

![Collegamento IA (host Ollama, chiave API, fornitori): la voce di menu, evidenziata](../images/settings-ai-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Il valore salvato è usato da 7. Voice & Mic > 1. Ask Ollama Voice.

<!-- section: next -->
### Cosa fare dopo

Provalo con 1. Ask Ollama Voice.

<!-- feature: settings-pairing -->
## Codice di abbinamento della GUI

**Dove si trova:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Cosa fa

Mostra il codice a 6 cifre che serve alla GUI per abbinarsi via Wi-Fi e può crearne uno nuovo.

<!-- section: when -->
### Quando usarlo

Per l'abbinamento tramite l'hotspot Wi-Fi, o per escludere un PC che conosceva il codice precedente.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Un codice nuovo chiude anche tutte le sessioni Wi-Fi esistenti. Questa schermata non viene mai catturata per le immagini. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 4. GUI Pairing Code e premi la rotella.
2. Digita il codice nella GUI.
3. Per un codice nuovo gira fino a New PIN e premi la rotella. Premi BACK per uscire.

![Codice di abbinamento della GUI: la voce di menu, evidenziata](../images/settings-pairing-menu.png)

<!-- section: result -->
### Cosa significa il risultato

La GUI mostra il dispositivo come abbinato.

<!-- section: next -->
### Cosa fare dopo

Vedi Primi passi > Abbinamento con la GUI.

<!-- feature: settings-bt -->
## Abbinare audio o microfono Bluetooth

**Dove si trova:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### Cosa fa

La stessa schermata audio Bluetooth di Voice & Mic > 4: questo chip non supporta l'audio Bluetooth classico. La sua ricerca riavvia il dispositivo in modalità Bluetooth (circa 10 s).

<!-- section: when -->
### Quando usarlo

Solo per confermare il limite.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 5. Pair BT Audio/Mic e premi la rotella.
2. Leggi il messaggio e scegli l'ultima riga per uscire.

![Abbinare audio o microfono Bluetooth: la voce di menu, evidenziata](../images/settings-bt-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"BT AUDIO UNAVAILABLE".

<!-- section: next -->
### Cosa fare dopo

Usa l'altoparlante e il microfono integrati. Esci dalla modalità Bluetooth con BACK nel menu BLE, dopo 5 minuti di inattività o con una qualsiasi voce Wi-Fi o vocale.

<!-- feature: settings-clock -->
## Orologio, timer e fuso orario

**Dove si trova:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### Cosa fa

6. Set Clock & Timer imposta giorno, ora e un timer (spento, 5, 15, 30 o 60 minuti). 7. Time Zone sceglie il tuo fuso e sincronizza l'ora via Wi-Fi.

<!-- section: when -->
### Quando usarlo

Dopo il primo utilizzo o quando l'orologio è sbagliato.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 7. Time Zone e premi la rotella; gira fino al tuo fuso e premi la rotella.
2. Per l'ora manuale apri 6. Set Clock & Timer: gira fino a un campo, premi per modificarlo, gira per cambiarlo e premi di nuovo.
3. Scegli Save & Exit (o premi OK) per salvare.

![Orologio, timer e fuso orario: la voce di menu, evidenziata](../images/settings-clock-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"TIME ZONE SET" con "Synced" se c'era il Wi-Fi; altrimenti il fuso viene salvato e sincronizzato più tardi.

Niente ora di rete? Con il dispositivo collegato al cavo USB, apri il pannello della GUI "Basi di Home Assist (archiviazione, orologio, regione di trasmissione)" e premi "Sincronizza l'orologio del dispositivo con questo PC": il dispositivo prende l'orologio del PC ("Orologio del dispositivo impostato da questo PC.").

<!-- section: next -->
### Cosa fare dopo

Nient'altro; registri e punti di controllo ora hanno l'ora giusta.

<!-- feature: settings-radio -->
## Radio via Internet e volume del dispositivo

**Dove si trova:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### Cosa fa

8. Internet Radio riproduce una stazione dall'altoparlante integrato (serve il Wi-Fi). 9. Device Volume imposta il volume di bip, voce e radio.

<!-- section: when -->
### Quando usarlo

Per un sottofondo audio o per alzare o abbassare i bip.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 9. Device Volume, premi la rotella, gira per impostare il livello e premi la rotella per salvare.
2. Per la radio apri 8. Internet Radio, gira fino a una stazione e premi la rotella; scegli Stop per fermarla. OK alza il volume.

![Radio via Internet e volume del dispositivo: la voce di menu, evidenziata](../images/settings-radio-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"VOLUME SAVED" con il livello (0-21). "RADIO START FAILED" significa nessun Wi-Fi o stazione non raggiungibile.

<!-- section: next -->
### Cosa fare dopo

Nient'altro.

<!-- feature: settings-display -->
## Rotazione dello schermo e luminosità

**Dove si trova:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### Cosa fa

11. Rotate Screen 180 capovolge lo schermo. 12. Brightness/Stealth passa tra 100%, 65%, 35% e Stealth (anello LED spento).

<!-- section: when -->
### Quando usarlo

Per l'uso con la mano sinistra o per passare inosservati.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 11. Rotate Screen 180 o 12. Brightness/Stealth e premi la rotella.
2. Premi di nuovo per continuare a cambiare.

![Rotazione dello schermo e luminosità: la voce di menu, evidenziata](../images/settings-display-menu.png)

<!-- section: result -->
### Cosa significa il risultato

La scheda conferma la nuova modalità; viene salvata e mantenuta dopo un riavvio.

<!-- section: next -->
### Cosa fare dopo

Nient'altro.

<!-- feature: settings-clear -->
## Cancellare le catture

**Dove si trova:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### Cosa fa

Cancella tutti i telecomandi salvati, i tag NFC e il registro del percorso, comprese le copie conservate nella memoria di casa del dispositivo. Le impostazioni Wi-Fi e IA vengono mantenute.

<!-- section: when -->
### Quando usarlo

Dopo un test, perché sul dispositivo non restino segnali catturati.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Chiede prima conferma, con NO selezionato. (Negli elenchi salvati anche [Clear All Remotes] chiede prima conferma, "Delete all N remotes?"; la riga [Clear Saved NFC Tags] invece non chiede nulla: cancella subito.) Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 13. Clear Captures e premi la rotella.
2. Gira su YES e premi la rotella per cancellare, oppure premi la rotella su NO per annullare.

![Cancellare le catture: la voce di menu, evidenziata](../images/settings-clear-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"CAPTURE VAULT CLEARED!": gli elenchi salvati sono vuoti. "VAULT NOT FULLY CLEARED" significa che le copie nella memoria di casa non si sono potute rimuovere; un Factory Reset le cancella.

<!-- section: next -->
### Cosa fare dopo

Prima di cancellare, salva nel rapporto i risultati che ti servono.

<!-- feature: settings-protected -->
## Ripristino di fabbrica e spegnimento

**Dove si trova:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### Cosa fa

14. Factory Reset cancella tutte le impostazioni, le chiavi, il codice di abbinamento e le catture e riavvia il dispositivo. 15. Power Off Device lo spegne.

<!-- section: when -->
### Quando usarlo

Prima di dare il dispositivo a un'altra persona (ripristino) o per risparmiare batteria (spegnimento).

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sono entrambi protetti: si possono scegliere solo sul dispositivo stesso, mai dal PC o con la voce. Il ripristino chiede prima conferma, con NO selezionato. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings ed evidenzia 14. Factory Reset o 15. Power Off Device.
2. Premi la rotella. Per il ripristino, gira su YES e premi la rotella per confermare.

![Ripristino di fabbrica e spegnimento: la voce di menu, evidenziata](../images/settings-protected-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Dopo un ripristino il dispositivo si riavvia con le impostazioni predefinite e un nuovo codice di abbinamento.

<!-- section: next -->
### Cosa fare dopo

Abbina di nuovo la GUI e imposta Wi-Fi e fuso orario.

<!-- feature: settings-selftest -->
## Autotest dell'hardware

**Dove si trova:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### Cosa fa

Controlla 9 componenti: radio Sub-GHz CC1101 (identificativo del chip e un test del rumore dal vivo), lettore NFC PN532, ricevitore a infrarossi, modulo nRF24 a 2,4 GHz, scheda MicroSD, microfono, prova in loop dell'altoparlante, RAM interna e radio BLE. Ognuno ottiene PASS o FAIL con una soluzione. La riga infrarossi controlla anche che l'hardware di temporizzazione usato per catturare e riprodurre l'IR possa avviarsi.

<!-- section: when -->
### Quando usarlo

Prima di un sopralluogo, dopo una caduta o quando una scansione segnala un guasto o non trova mai nulla.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Legge solo l'hardware e non trasmette mai. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 9. Settings, evidenzia 16. Hardware Self-Test e premi la rotella.
2. Attendi fino a circa 20 s mentre viene controllato ogni componente; può finire prima. La GUI resta reattiva e può eseguire l'autotest anche in modalità Bluetooth.
3. Leggi la scheda di riepilogo. Nella GUI, il pannello Autotest dell'hardware mostra ogni riga.

![Autotest dell'hardware: la voce di menu, evidenziata](../images/settings-selftest-menu.png)

![Autotest dell'hardware: la schermata di esecuzione mentre lavora](../images/settings-selftest-run.png)

![Autotest dell'hardware: la scheda di riepilogo](../images/settings-selftest-done.png)

<!-- section: result -->
### Cosa significa il risultato

"SELF-TEST: N/M OK", dove M è il numero di componenti effettivamente controllati (una riga BLE saltata non viene contata). Ogni componente guasto è elencato con la sua soluzione, ad esempio "Reseat the CC1101 module" o, per l'nRF24, "Module not fitted on this board revision".

Il test ora emette un breve bip a 1 kHz e lo ascolta con il microfono, e chiede al lettore NFC la sua versione firmware. Un altoparlante silenziato risulta "not tested", non superato.

Riga BLE: in modalità normale la radio BLE non viene interrogata. La riga riporta l'ultimo avvio in modalità Bluetooth dall'accensione, oppure "Not checked: BLE runs in BT mode only" (saltata, non un guasto). La soluzione: esegui una scansione BLE (il dispositivo si riavvia in modalità Bluetooth) e lancia lì l'autotest.

Riga MicroSD: senza una scheda inserita mostra FAIL con una soluzione. È normale se non hai una scheda; riguarda solo l'unità SD via USB e la registrazione dei log.

<!-- section: next -->
### Cosa fare dopo

Ripara i componenti guasti prima di fidarti delle scansioni che ne dipendono. La mancanza dell'nRF24 riguarda solo il controllo MouseJack.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
