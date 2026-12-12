<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Primi passi

[Torna all'indice della guida](index.md)

Lingue: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

Impara i comandi una volta sola: tutte le funzioni del dispositivo li usano allo stesso modo.

<!-- feature: start-controls -->
## Tasti, rotella e BACK

<!-- section: what -->
### Cosa fa

Il dispositivo ha una rotella che si gira e si preme, e un tasto laterale separato che le schermate chiamano OK o BACK. Girare sposta l'evidenziazione, premere la rotella apre o avvia la voce evidenziata e BACK torna indietro o ferma.

Dal firmware v2.9.9 il tasto laterale è Indietro (BACK) in ogni schermata. BACK ti porta sempre indietro di un passo e non invia, non salva, non elimina e non risponde mai YES; una domanda di eliminazione parte sempre da NO. Quando questa guida dice "premi OK per tornare indietro" o "OK ferma", si intende questo tasto laterale.

<!-- section: when -->
### Quando usarlo

Ogni volta che usi il dispositivo senza il PC.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Muoversi nei menu non avvia mai nulla da solo. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Nel menu principale, gira la rotella per evidenziare uno dei nove moduli (da 1. Wi-Fi a 9. Settings).
2. Premi la rotella per aprire l'elenco del modulo. Viene evidenziata la prima voce.
3. Gira la rotella fino alla voce che vuoi e premila per avviarla.
4. Premi BACK per chiudere l'elenco, oppure scegli l'ultima voce, [Back to Main].
5. Scorciatoia: premere OK nel menu principale avvia la voce principale del modulo (Sub-GHz: 3. Capture Remote; Settings: apre l'elenco).
6. In qualsiasi schermata di funzione, tieni premuta la rotella per circa un secondo per uscire.

![Tasti, rotella e BACK: il menu principale](../images/start-controls-home.png)

<!-- section: result -->
### Cosa significa il risultato

La riga evidenziata mostra dove ti trovi. Al termine di una funzione torni all'elenco da cui l'avevi avviata.

<!-- section: next -->
### Cosa fare dopo

Leggi la sezione successiva sulla schermata di esecuzione, poi prova Settings > 16. Hardware Self-Test.

<!-- feature: start-runscreen -->
## La schermata di esecuzione (conto alla rovescia, arresto, più tempo)

<!-- section: what -->
### Cosa fa

Ogni scansione, cattura o ascolto apre la stessa schermata di esecuzione: il nome della funzione, un conto alla rovescia come "Listening 00:12/00:30", una barra di avanzamento, righe in tempo reale e un piè di pagina. Il piè di pagina mostra "BACK/Click=Stop Turn=+15s" (il tempo che puoi aggiungere, che dipende dalla voce) oppure, quando il tempo non si può prolungare, "BACK or Click = Stop".

Ogni voce a tempo mostra la durata prevista. Le scansioni complete (scansione Wi-Fi, baseline LAN, Show LAN Devices, diagnostica di rete, autotest) possono finire prima dello scadere: in quel caso risultano completate, non fermate. Le voci di cattura (cattura IR, cattura Sub-GHz, lettura NFC) si fermano appena catturano qualcosa. Durante un'esecuzione la GUI resta collegata e il suo pulsante Stop funziona.

<!-- section: when -->
### Quando usarlo

Ogni volta che una funzione dura più di un istante.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. La schermata di esecuzione da sola non trasmette e non conferma mai nulla. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Avvia una scansione qualsiasi, ad esempio Sub-GHz > 3. Capture Remote.
2. Guarda il conto alla rovescia. Gira la rotella di uno scatto per aggiungere il tempo indicato nel piè di pagina (ad esempio "Turn=+15s"). Se il piè di pagina non mostra "Turn=", il tempo non si può prolungare.
3. Premi BACK o la rotella in qualsiasi momento per fermare. Il dispositivo si ferma in una frazione di secondo.
4. Leggi la scheda finale e premi la rotella o OK per continuare.

![La schermata di esecuzione (conto alla rovescia, arresto, più tempo): la schermata di esecuzione mentre lavora](../images/start-runscreen-run.png)

<!-- section: result -->
### Cosa significa il risultato

La scheda finale dice sempre una di quattro cose. DONE: è stato trovato qualcosa, oppure una scansione è finita prima del tempo ed è completata. NOTHING FOUND: la radio ha ascoltato per (quasi) tutto il tempo ma non c'era nulla. ERROR: un componente manca o non funziona, con il motivo. STOPPED: l'hai fermata prima, quindi il risultato è parziale.

<!-- section: next -->
### Cosa fare dopo

Se ottieni ERROR, esegui Settings > 16. Hardware Self-Test. Se ottieni NOTHING FOUND, avvicinati e riprova, oppure ascolta più a lungo.

<!-- feature: start-btmode -->
## Modalità Bluetooth

<!-- section: what -->
### Cosa fa

Il Bluetooth richiede un riavvio del dispositivo, perché voce e Wi-Fi non stanno in memoria insieme al Bluetooth. Il dispositivo si riavvia in modalità Bluetooth (circa 10 s), esegue la voce Bluetooth e resta in questa modalità finché non ne esci.

<!-- section: when -->
### Quando usarlo

Succede da solo quando scegli 4. BLE & 2.4G > 1. BLE Device Scan, 2. Tracker/Skimmer o 4. BadBLE HID Test, 7. Voice & Mic > 4. Pair BT Headset oppure 9. Settings > 5. Pair BT Audio/Mic, o quando la GUI esegue la parte BLE dell'autotest.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Cambiare modalità è solo un riavvio: non viene inviato nulla e non parte nulla che tu non abbia scelto. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Scegli la voce Bluetooth, ad esempio 4. BLE & 2.4G > 1. BLE Device Scan.
2. Lo schermo mostra "Restarting into Bluetooth mode (~10 s)" e il dispositivo si riavvia.
3. Ora l'intestazione mostra BT MODE e la scansione parte da sola. Fa eccezione BadBLE: resta in attesa sulla sua riga con "BT MODE READY / Not started automatically. / Press the wheel on it" e sei tu a premere la rotella.
4. Per uscire, premi BACK nel menu BLE (o scegli lì [Back to Main]), lascia il dispositivo inattivo per 5 minuti oppure scegli una voce Wi-Fi o vocale. Il dispositivo si riavvia in modalità normale (circa 10 s).

![Modalità Bluetooth: la schermata di riavvio](../images/start-btmode-restart.png)

![Modalità Bluetooth: il menu BLE con l'intestazione BT MODE](../images/start-btmode-header.png)

<!-- section: result -->
### Cosa significa il risultato

I risultati sopravvivono al riavvio e arrivano alla GUI e al report. In modalità Bluetooth la parola di attivazione e i comandi vocali sono spenti e il Wi-Fi può essere spento, quindi collega la GUI con il cavo USB. "BT MODE FAILED" significa che il Bluetooth non è partito per due volte di seguito e il dispositivo è tornato in modalità normale.

<!-- section: next -->
### Cosa fare dopo

Per controllare la radio Bluetooth vera e propria, esegui Settings > 16. Hardware Self-Test mentre il dispositivo è in modalità Bluetooth.

<!-- feature: start-pairing -->
## Abbinamento con la GUI

**Dove si trova:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Cosa fa

Collega la GUI della piattaforma Axoltek sul tuo PC al dispositivo, così la scheda Wireless può mostrare le esecuzioni dal vivo, avviare scansioni e leggere i risultati.

<!-- section: when -->
### Quando usarlo

La prima volta che usi il dispositivo con un PC, o dopo un ripristino di fabbrica.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Con il cavo USB la GUI si abbina senza codice. Via Wi-Fi serve il codice a 6 cifre mostrato dal dispositivo e i codici errati vengono bloccati. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Collega il dispositivo al PC con un cavo USB.
2. Nella GUI apri la scheda Wireless, scegli la modalità di abbinamento Auto (o USB Serial) e premi Verify & Pair.
3. Senza cavo: collega il PC all'hotspot Wi-Fi del dispositivo, Axoltek-Field-Pair, scegli quella modalità nella GUI, poi sul dispositivo apri 9. Settings > 4. GUI Pairing Code e digita il codice a 6 cifre nella GUI.
4. Premi BACK sul dispositivo per chiudere la schermata del codice.

![Abbinamento con la GUI: la voce di menu, evidenziata](../images/start-pairing-menu.png)

<!-- section: result -->
### Cosa significa il risultato

La GUI mostra il dispositivo come abbinato e inizia a mostrarne schermo e stato. Le modifiche dalla GUI, come armare la trappola di rete o avviare esecuzioni, richiedono il cavo USB.

Dopo un riavvio verso o dalla modalità Bluetooth, la GUI si riabbina da sola via USB; via Wi-Fi chiede di nuovo il codice.

La modalità privacy, che si attiva dalla GUI o tramite il cavo USB per fare le schermate, maschera il codice di abbinamento, gli indirizzi (192.168.x.x), i nomi di rete (WiFi-01), gli indirizzi hardware, gli identificativi delle tessere NFC, i nomi Bluetooth e l'orologio. Resta attiva durante un riavvio in modalità Bluetooth, ma non dopo lo spegnimento del dispositivo.

<!-- section: next -->
### Cosa fare dopo

Apri nella GUI la scheda "Esecuzioni dal vivo, autotest e analisi delle catture" per seguire le esecuzioni e premi il suo pulsante Guida del dispositivo per aprire questa guida.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
