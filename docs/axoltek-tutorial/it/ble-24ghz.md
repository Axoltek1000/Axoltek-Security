<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Bluetooth (BLE) e 2,4 GHz

[Torna all'indice della guida](index.md)

Lingue: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

Il menu 4 elenca i dispositivi Bluetooth Low Energy vicini, cerca i tracker e controlla i ricevitori delle tastiere senza fili. Le voci Bluetooth riavviano prima il dispositivo in modalità Bluetooth (vedi [Modalità Bluetooth](getting-started.md)).

<!-- feature: ble-scan -->
## Scansione dei dispositivi BLE

**Dove si trova:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### Cosa fa

Cerca dispositivi Bluetooth Low Energy per 15 secondi e indica quanti sono, i tracker, i possibili skimmer di carte e il dispositivo più forte.

<!-- section: when -->
### Quando usarlo

Per vedere quali dispositivi Bluetooth ci sono intorno, ad esempio in una sala riunioni.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Ascolta soltanto, ma i nomi e gli indirizzi dei dispositivi possono essere dati personali. Conserva solo ciò che serve. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 4. BLE & 2.4G, evidenzia 1. BLE Device Scan e premi la rotella.
2. Lo schermo mostra "Restarting into Bluetooth mode (~10 s)" e il dispositivo si riavvia. Poi l'intestazione mostra BT MODE e la scansione parte da sola per 15 s (gira per +15 s, BACK per fermare). I risultati sopravvivono al riavvio e arrivano alla GUI.
3. Leggi la scheda.

![Scansione dei dispositivi BLE: la voce di menu, evidenziata](../images/ble-scan-menu.png)

![Scansione dei dispositivi BLE: la schermata di esecuzione mentre lavora](../images/ble-scan-run.png)

<!-- section: result -->
### Cosa significa il risultato

"BLE devices: N". I tracker in giallo meritano un'occhiata. Nelle schermate i nomi dei dispositivi Bluetooth sono mascherati. "No BLE advertisers" significa che la radio funzionava e non c'era nulla vicino. "The BLE radio did not start" è un guasto.

<!-- section: next -->
### Cosa fare dopo

Usa 2. Tracker/Skimmer per concentrarti sui tracker. Per uscire dalla modalità Bluetooth: premi BACK in questo menu, lascia il dispositivo inattivo per 5 minuti o scegli una qualsiasi voce Wi-Fi o vocale; il dispositivo si riavvia in modalità normale.

<!-- feature: ble-tracker -->
## Ricerca di tracker e skimmer

**Dove si trova:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### Cosa fa

Una scansione Bluetooth di 30 secondi (in modalità Bluetooth), concentrata sui tipi noti di tracker (come i tag simili ad AirTag) e sui dispositivi simili a skimmer.

<!-- section: when -->
### Quando usarlo

Se sospetti di essere seguito o che un terminale di pagamento sia stato manomesso.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Ascolta soltanto. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 4. BLE & 2.4G, evidenzia 2. Tracker/Skimmer e premi la rotella.
2. Dopo il riavvio in modalità Bluetooth, muoviti lentamente durante i 30 s; gira per +30 s.
3. Leggi la scheda.

![Ricerca di tracker e skimmer: la voce di menu, evidenziata](../images/ble-tracker-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"Trackers:" indica il tipo di tracker trovato. Un segnale forte che ti segue ovunque è il segnale d'allarme.

<!-- section: next -->
### Cosa fare dopo

Controlla borsa e auto; per gli skimmer, avvisa il proprietario del terminale. Per uscire dalla modalità Bluetooth: premi BACK in questo menu, lascia il dispositivo inattivo per 5 minuti o scegli una qualsiasi voce Wi-Fi o vocale; il dispositivo si riavvia in modalità normale.

<!-- feature: ble-mousejack -->
## Controllo MouseJack con nRF24

**Dove si trova:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### Cosa fa

Esamina i canali a 2,4 GHz usati da molte tastiere e mouse senza fili per trovare ricevitori che potrebbero accettare battute iniettate.

<!-- section: when -->
### Quando usarlo

Per controllare le tue tastiere e i tuoi mouse senza fili.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Riceve soltanto. Prova solo tastiere e mouse tuoi. Questa parte richiede il modulo nRF24 opzionale. Non richiede la modalità Bluetooth. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 4. BLE & 2.4G, evidenzia 3. nRF24 MouseJack e premi la rotella.
2. Usa la tastiera o il mouse vicino durante la scansione.
3. Leggi la scheda.

![Controllo MouseJack con nRF24: la voce di menu, evidenziata](../images/ble-mousejack-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"RISK: HID Dongle Candidate!" significa che è stato visto un ricevitore forse vulnerabile. ERROR con "may not be fitted" significa che questa scheda non ha il modulo nRF24, quindi non c'è verdetto.

<!-- section: next -->
### Cosa fare dopo

Aggiorna il firmware del ricevitore (ad esempio Logitech Unifying) o sostituiscilo con un modello Bluetooth.

<!-- feature: ble-badble -->
## Controllo BadBLE HID

**Dove si trova:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### Cosa fa

Cerca per 20 s (gira per +10 s) tastiere Bluetooth e altri dispositivi di input vicini con cui un computer potrebbe abbinarsi.

<!-- section: when -->
### Quando usarlo

Per verificare che i tuoi computer non si abbinino a tastiere Bluetooth sconosciute.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Con questo firmware esegue solo una scansione. La GUI chiede comunque una conferma digitata perché appartiene alla famiglia dei test di battitura. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 4. BLE & 2.4G, evidenzia 4. BadBLE HID Test e premi la rotella. Il dispositivo si riavvia in modalità Bluetooth e torna su questa riga con "BT MODE READY / Not started automatically. / Press the wheel on it": non parte mai da solo, quindi premi di nuovo la rotella per avviarlo.
2. Leggi la scheda.

![Controllo BadBLE HID: la voce di menu, evidenziata](../images/ble-badble-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"WARN: Open BLE HID in range" significa che un dispositivo di input Bluetooth si annuncia nelle vicinanze. "PASS: No Rogue BLE HID Found" è un buon risultato.

<!-- section: next -->
### Cosa fare dopo

Assicurati che i tuoi computer abbinino dispositivi Bluetooth solo dopo l'approvazione di un utente. Per uscire dalla modalità Bluetooth: premi BACK in questo menu, lascia il dispositivo inattivo per 5 minuti o scegli una qualsiasi voce Wi-Fi o vocale; il dispositivo si riavvia in modalità normale.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
