<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Infrarossi

[Torna all'indice della guida](index.md)

Lingue: [English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

Il menu 5 lavora con i telecomandi di TV, proiettori, ventilatori, luci e pompe di calore (condizionatori). Gli infrarossi non hanno alcuna sicurezza: qualsiasi codice copiato funziona. Il LED IR e il ricevitore IR si trovano entrambi sul lato sinistro del case, quindi punta sempre il lato sinistro ("LEFT side IR window") verso il telecomando o l'apparecchio. Dal firmware v2.9.8, 2. Universal Remote apre la scelta delle categorie UNIVERSAL REMOTE: sequenze di invio del codice di accensione/spegnimento e Find my brand per categoria (TV, proiettore, soundbar, decoder, pompa di calore solo SPEGNIMENTO, ventilatore, luce LED, purificatore), Learn or capture e My remotes. Dalla v2.9.7, 5. Home Remotes è il telecomando di tutti i giorni per i tuoi apparecchi e 6. Rooms li elenca per stanza.

<!-- feature: ir-capture -->
## Catturare un telecomando a infrarossi

**Dove si trova:** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### Cosa fa

Ascolta per al massimo 20 secondi la pressione di un telecomando a infrarossi (si ferma appena cattura un codice; girare la rotella aggiunge +20 s) e la registra con una temporizzazione hardware da 1 µs. Decodifica NEC, Samsung, Sony (12, 15 o 20 bit), Panasonic, Philips RC5/RC6, LG, Sharp e JVC e, dalla v2.9.6, anche RCA, Midea24, RC6-6-32 (Windows Media Center) e Symphony; tutto il resto viene conservato come temporizzazione grezza. I codici lunghi di pompe di calore / condizionatori che arrivano in più parti vengono uniti in un unico frame completo (fino a 4 parti). Annota anche se il telecomando ripete il codice mentre il tasto è premuto, poi lo salva.

<!-- section: when -->
### Quando usarlo

Per copiare il telecomando della tua TV, del proiettore o del condizionatore, o per vedere quali apparecchi si controllano a infrarossi.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Riceve soltanto. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 5. Infrared, evidenzia 1. Capture IR Remote e premi la rotella.
2. Lo schermo dice "Aim at LEFT side IR window": punta il telecomando verso il lato sinistro del dispositivo, da vicino, e premi un tasto una volta.
3. Leggi la scheda.

![Catturare un telecomando a infrarossi: la voce di menu, evidenziata](../images/ir-capture-menu.png)

![Catturare un telecomando a infrarossi: la schermata di esecuzione mentre lavora](../images/ir-capture-run.png)

<!-- section: result -->
### Cosa significa il risultato

"IR SAVED TO REMOTE LIST!" con il protocollo, l'indirizzo e il comando (o il numero di fronti grezzi), quante ripetizioni ha sentito e quanti frame invia una riproduzione. Ogni codice IR può essere copiato (Info), il che conta solo per gli apparati di sicurezza. "Frame incomplete: retry" significa che il dispositivo ha preso un codice lungo a metà: premi di nuovo il tasto. "IR receiver stuck LOW" è un guasto, spesso dovuto alla luce del sole o a una lampada. "RMT ... busy" significa che l'hardware del ricevitore non è partito; esegui l'autotest.

La scheda offre anche **Apprendi e prova**: premi la rotella e poi altre 2 volte lo stesso tasto del telecomando. Il dispositivo confronta le catture (stesso codice decodificato o tempi grezzi entro la tolleranza) e mostra TEACH: CONSISTENT o TEACH: INCONSISTENT. La cattura non trasmette.

<!-- section: next -->
### Cosa fare dopo

Ritrasmettilo da 3. Saved Remotes (Play) per verificare che funzioni. Per conservare un telecomando intero (ogni tasto, con un nome), usa invece Learn a remote in Home Remotes.

Per trovare un replay che funzioni davvero sulla tua TV o apparecchio, usa Apprendi e prova (vedi Telecomandi IR salvati).

<!-- feature: ir-universal -->
## Universal Remote (sequenze di invio del codice di accensione/spegnimento per categoria, trova la marca, impara, i tuoi telecomandi)

**Dove si trova:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Cosa fa

Dal firmware v2.9.8, 2. Universal Remote apre la schermata UNIVERSAL REMOTE: un telecomando preprogrammato organizzato per categoria, con circa 1.070 set di codici dalla tabella di Axoltek e da raccolte con licenza aperta (i file NOTICE e PROVENANCE accompagnano il codice sorgente). Le categorie sono TV, Projector, Soundbar / AV, Set-top box, Heat pump / AC (OFF), Fan, LED light e Air purifier, poi Learn or capture e My remotes. Ogni categoria offre:

- **Power sweep**: una pressione invia il codice di accensione/spegnimento di ogni marca in ordine di popolarità in Nuova Zelanda (TV: circa 300 codici), con la marca sullo schermo. Per pompe di calore e condizionatori è un **OFF sweep**: viene inviato solo il codice di SPEGNIMENTO di ogni marca.
- **TV power sweep (quick)** (solo TV): la vecchia sequenza di invio di 9 marche, seguita da un impulso a 433,92 MHz.
- **Find my brand**: scegli la marca (o "I don't know the brand") e prova i suoi set di codici, una pressione alla volta.
- **Brand list A-Z**: lo stesso, con le marche in ordine alfabetico.

Learn or capture copia il tuo telecomando tasto per tasto; My remotes elenca ogni telecomando trovato, imparato o installato. Una pompa di calore / un condizionatore trovato con lo sweep di SPEGNIMENTO contiene solo il codice di SPEGNIMENTO; per il controllo completo (modalità, temperatura, ventilazione) usa Heat pump / AC > Full remote set-up (vedi la sezione sul telecomando della pompa di calore / AC più sotto).

<!-- section: when -->
### Quando usarlo

Per accendere o spegnere una TV, un proiettore, una soundbar, un decoder, un ventilatore, una luce LED o un purificatore quando non sai quale codice usa (per esempio in una casa che stai visitando), per spegnere una pompa di calore, o per dimostrare che i dispositivi a infrarossi obbediscono a qualsiasi telecomando in linea di vista.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Le sequenze di invio, Find my brand, gli invii di prova e i tuoi telecomandi trasmettono a infrarossi (la sequenza di invio TV rapida invia anche un impulso a 433,92 MHz). Una sequenza di invio parte solo premendo la rotella sul dispositivo e poi invia un codice per marca con una breve pausa; OK la ferma subito. Ogni altro invio richiede una propria pressione della rotella. La GUI può solo aprire la scheda di avvio di una sequenza di invio (con la conferma TRANSMIT digitata); può scorrere gli elenchi ma non avviare mai una sequenza di invio o un invio, e il dispositivo mostra allora "Press the wheel on device". Ogni codice è controllato in base al tipo di apparecchio: pompe di calore e condizionatori ricevono solo il codice di SPEGNIMENTO, le stufe non vengono mai incluse in una sequenza di invio e cancelli, porte da garage, allarmi, serrature e veicoli sono rifiutati. Anche il pulsante Universal Remote della GUI (con la conferma digitata) apre solo la scheda di avvio della sequenza di invio TV rapida; la sequenza di invio parte premendo la rotella sul dispositivo. Usalo solo sui tuoi apparecchi o con il permesso del proprietario. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione di trasmissione.

<!-- section: steps -->
### Passo dopo passo

1. Apri 5. Infrared, evidenzia 2. Universal Remote e premi la rotella. Si apre l'elenco UNIVERSAL REMOTE (ruota per spostarti, premi la rotella per aprire, OK per tornare indietro).
2. Scegli la categoria, per esempio TV, poi Power sweep (Heat pump / AC: OFF sweep).
3. Punta il lato sinistro del dispositivo verso l'apparecchio, a 1-3 m, e premi la rotella sulla scheda di avvio. Il codice di ogni marca viene inviato a turno con il suo nome sullo schermo.
4. Appena l'apparecchio reagisce, premi la rotella ("it reacted"). OK invece ferma la sequenza di invio.
5. Se hai fermato con OK o la sequenza di invio è finita, rispondi a "DID IT REACT?": ruota su YES e premi la rotella solo se ha reagito. NO è selezionato all'inizio.
6. Su "WHICH ONE?" il dispositivo mostra il codice appena prima dell'arresto. Premi la rotella per inviarlo di nuovo; ruota per passare a un codice precedente o successivo. Ogni invio è una pressione.
7. Quando l'apparecchio reagisce, rispondi YES: l'intero telecomando della marca viene salvato ("REMOTE BOUND") e compare in My remotes. NO mostra il codice precedente.
8. Find my brand o Brand list A-Z: scegli la marca; ogni set di codici ha la sua scheda SEND (premi la rotella), poi rispondi a DID IT REACT?.
9. Learn or capture: scegli il tipo e cattura ogni tasto del tuo telecomando, puntato verso la finestra IR sul lato SINISTRO. My remotes: apri un telecomando e premi la rotella su un tasto per inviarlo.

![Universal Remote: la voce di menu, evidenziata](../images/ir-universal-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"REMOTE BOUND ... Saved as <id>": il set di codici di quella marca ha funzionato e l'intero telecomando è salvato. "NO REACTION ... Nothing was saved.": nessun codice ha fatto reagire l'apparecchio; prova Find my brand, un altro puntamento o Learn or capture. "Not sent: <motivo>" significa che il controllo di trasmissione ha rifiutato quel codice e non è stato inviato nulla. Un telecomando trovato viene salvato per il rapporto come risultato Info con il nome della marca: gli infrarossi non hanno password, quindi chiunque in linea di vista (anche attraverso una finestra) può controllare quell'apparecchio.

<!-- section: next -->
### Cosa fare dopo

Usa il telecomando salvato da My remotes o Home Remotes. Nel pannello Home remotes della GUI, Universal sweep prepara la sequenza di invio di una categoria sul dispositivo (TRANSMIT digitato, tramite il cavo USB); la rotella la premi comunque sul dispositivo. Tieni gli apparecchi a infrarossi lontano dalla vista delle finestre. Se non reagisce nulla, controlla il LED IR sul lato sinistro del case con la fotocamera di un telefono.

<!-- feature: ir-home-files -->
## Importare ed esportare file di telecomandi (GUI)

**Dove si trova:** la GUI della piattaforma, pannello Home remotes (Find my code, importazione, telecomandi installati), con il dispositivo collegato via USB.

<!-- section: what -->
### Cosa fa

Legge file di codici di telecomandi dal tuo computer, li controlla e li installa sul dispositivo come telecomandi di casa. Formati: Flipper .ir, Pronto Hex, LIRC (raw), IRDB CSV e Climate JSON. Dai file Flipper legge NEC, NECext, Samsung32, SIRC, RC5, RC6, RCA, Pioneer e codici raw; gli altri protocolli vengono saltati con un avviso, mai indovinati. Il dispositivo sa anche inviare i nuovi protocolli NECext, RC6-6-32 (Windows Media Center), RCA, Pioneer, Denon, Symphony, Midea24 e LEGO Power Functions. Lo stesso pannello elenca i telecomandi del dispositivo, ne esporta uno come file Flipper .ir e ne elimina uno.

I pacchetti di libreria firmati (file .axopack) sono un altro modo per aggiungere codici di telecomando: il manutentore li crea e li firma con lo strumento pacchetti della piattaforma (vedi le note per sviluppatori in [docs/CHANGELOG.md](../../CHANGELOG.md)). Finché il manutentore non ha creato una chiave di rilascio, il dispositivo rifiuta ogni pacchetto. Un pacchetto non contiene mai classi di apparecchi di riscaldamento o di sicurezza (stufe, allarmi, cancelli, serrature e simili).

<!-- section: when -->
### Quando usarlo

Per riutilizzare un file di telecomando che hai già, fare una copia di un telecomando imparato sul dispositivo o riordinare i telecomandi del dispositivo.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Controllare e installare un file carica solo codici tramite il cavo USB; nulla viene inviato ad alcun apparecchio. L'invio resta sul dispositivo, una pressione della rotella per invio. I file IRDB CSV hanno una propria licenza restrittiva: importa solo un file ottenuto da te, per i tuoi apparecchi, dopo aver letto l'avviso. I telecomandi da file IRDB o di origine sconosciuta restano sul tuo computer e sul dispositivo e sono esclusi da ogni pacchetto condiviso. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Collega il dispositivo con il cavo USB e apri il pannello Home remotes nella GUI.
2. Nell'importazione dei file, scegli il formato, il tipo di apparecchio, la provenienza del file e un nome, poi scegli il file di codici (al massimo 512 KB).
3. Per un file IRDB CSV, leggi l'avviso di licenza e spunta la casella che conferma che hai ottenuto il file da te e lo userai solo sui tuoi apparecchi.
4. Premi il pulsante per controllare il file. Per ogni telecomando pronto, premi il pulsante per installarlo sul dispositivo.
5. Nell'elenco dei telecomandi del dispositivo, premi il pulsante per caricare l'elenco. Export .ir salva un telecomando come file; il pulsante di eliminazione lo rimuove dopo la conferma.

<!-- section: result -->
### Cosa significa il risultato

Dopo il controllo vedi quanti telecomandi sono pronti e quanti codici sono stati saltati. Una volta installato, il telecomando compare in HOME REMOTES sul dispositivo. Un file di oltre 512 KB non viene letto. Nella v2.9.9 i file di pompe di calore / AC (Climate JSON) sono ancora salvati solo per l'apprendimento e non si possono inviare; per il controllo completo della pompa di calore usa Heat pump / AC > Full remote set-up sul dispositivo.

<!-- section: next -->
### Cosa fare dopo

Sul dispositivo apri 5. Infrared > 5. Home Remotes e scegli il telecomando per nome per inviarne i tasti (una pressione della rotella per invio).

<!-- feature: ir-home-remotes -->
## Home Remotes (telecomandi quotidiani, tasti grandi, tester, puntamento e portata)

**Dove si trova:** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### Cosa fa

Dal firmware v2.9.7, 5. Home Remotes trasforma il dispositivo nel telecomando di tutti i giorni per gli apparecchi che hai configurato (con Find my code, Learn a remote o un'importazione dalla GUI). L'elenco HOME REMOTES contiene:

- **I tuoi telecomandi per nome.** Ognuno apre una pagina telecomando a schermo intero: 12 tasti per pagina (accensione, volume, muto, canali, ingresso, frecce e OK, numeri, guida, play / pausa / stop, indietro / avanti veloce); l'ultima casella è Options.
- **By type**: TV, Sound / AV / players (soundbar, sintoamplificatore AV, DVD / Blu-ray, console, PC multimediali), Projector / screen, Set-top box / media (decoder Freeview, lettore Roku, Windows MCE / Kodi), Lights, Fans, Heaters, Heat pumps / AC, Other.
- **Big buttons: ON / OFF**: un telecomando a caratteri grandi e alto contrasto con da 4 a 7 tasti grandi per apparecchio (per esempio Power, Vol +, Vol -, Ch +, Ch -, Mute su un televisore) e MORE per tutti i tasti.
- **Remote tester**: controlla se un telecomando funziona. Riceve soltanto e non salva mai.
- **Aim helper**: prova un tasto innocuo (Mute, Info, ...) in un massimo di 6 modi (come appreso, inviato 2 o 3 volte, portante 38, 36 o 40 kHz) e tiene quello a cui l'apparecchio reagisce.
- **Range test (1/3/5 m)**: 10 invii di un tasto innocuo a 1, 3 o 5 m; la percentuale di successo viene conservata per il rapporto.
- **Set up remotes**: la schermata di 2. Universal Remote (la scelta delle categorie UNIVERSAL REMOTE: sequenze di invio, Find my brand, Learn or capture, My remotes).

Per tipo: su un proiettore lo spegnimento è il tasto "Off x2" (inviato due volte, a 1,5 s di distanza) e l'accensione viene rifiutata per 90 secondi dopo (raffreddamento della lampada); gli schermi motorizzati hanno Scr down, Scr up e Scr stop; le luci LED hanno acceso, spento, luminosità e colori, e le modalità lampeggianti o stroboscopiche non vengono mai inviate. Un telecomando di pompa di calore / condizionatore appreso invia solo il suo SPEGNIMENTO; uno preprogrammato (Heat pump / AC > Full remote set-up, vedi sotto) apre la propria schermata di telecomando della pompa di calore.

<!-- section: when -->
### Quando usarlo

Ogni giorno, come telecomando del tuo televisore, soundbar, proiettore, decoder o luci LED; Big buttons per i familiari che preferiscono tasti grandi e chiari; il tester quando un telecomando sembra morto; l'aiuto al puntamento e il test di portata prima di affidarti al dispositivo dall'altra parte della stanza.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Ogni tasto invia infrarossi e ogni invio è una pressione della rotella sul dispositivo stesso. Tenere premuta la rotella ripete solo Vol, Ch, le frecce e la luminosità (circa 3 al secondo, al massimo 10 invii) e si ferma quando la rilasci. La GUI, i comandi vocali e il controllo remoto non possono premere al posto tuo: le pagine telecomando rifiutano selezione, rotazione e indietro remoti, e avviare 5. Home Remotes o 6. Rooms dalla GUI non apre nulla e non invia nulla. Niente viene inviato da un timer o da una programmazione. Ogni invio passa il controllo per tipo di apparecchio: un tasto di stufa che potrebbe ACCENDERLA mostra prima un avviso rosso HEATER WARNING e non si ripete mai; cancelli, porte del garage, allarmi, serrature e veicoli vengono rifiutati. Il tester riceve soltanto. Usalo solo sui tuoi apparecchi. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 5. Infrared, evidenzia 5. Home Remotes e premi la rotella. Si apre l'elenco HOME REMOTES (ruota per spostarti, premi la rotella per aprire, OK per tornare indietro).
2. Scegli un telecomando per nome, oppure By type, poi il tipo, poi il telecomando. Si apre la sua pagina: ruota la rotella per spostarti tra i tasti, premi la rotella per inviare una volta il tasto evidenziato, premi OK per tornare indietro.
3. Per cambiare in fretta volume, canale, frecce o luminosità, tieni premuta la rotella su quel tasto: dopo mezzo secondo invia di nuovo circa 3 volte al secondo, al massimo 10 invii, finché non la rilasci.
4. Big buttons: scegli "Big buttons: OFF" nell'elenco per attivarlo (viene ricordato). I telecomandi si aprono poi con da 4 a 7 tasti grandi; MORE mostra tutti i tasti.
5. Options (l'ultima casella di una pagina completa): All buttons / Big buttons, Room, Aim helper, Range test (1/3/5 m) o Button list / delete per questo telecomando.
6. Remote tester: sceglilo, punta il tuo telecomando verso il lato SINISTRO del dispositivo e premi un tasto qualsiasi. La scheda mostra il codice ricevuto e se appartiene a uno dei tuoi telecomandi. Premi OK per fermare.
7. Aim helper: scegli il telecomando, punta il lato SINISTRO del dispositivo verso l'apparecchio, premi la rotella su ogni scheda AIM per inviare una volta il tasto di prova e rispondi a DID IT REACT? (YES solo se ha reagito).
8. Range test: mettiti a 1, 3 o 5 m dall'apparecchio, scegli il telecomando e la distanza, poi premi la rotella su ognuna delle 10 schede RANGE e rispondi a DID IT REACT? dopo ogni invio. Ripeti per le altre distanze. Per una pompa di calore, spegnila prima: il test invia il suo tasto SPEGNI.
9. Set up remotes apre la stessa schermata di 2. Universal Remote (la scelta delle categorie UNIVERSAL REMOTE: sequenze di invio, Find my brand, Learn or capture, My remotes).

![Home Remotes: la voce di menu, evidenziata](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Il piè di pagina mostra "Sent: <tasto>" (con "x N" dopo un tasto tenuto premuto). "NOT SENT" con un motivo significa che il controllo di trasmissione ha rifiutato quell'invio. "OFF sent twice. Cooling down" segue lo spegnimento di un proiettore; "Cooling down: wait N s" significa che l'accensione è ancora rifiutata. Una pompa di calore / condizionatore mostra "Learned remote: OFF only".

Aim helper: "AIM SAVED" significa che ogni invio successivo di quel telecomando usa la variante; "NO VARIANT WORKED" significa che non è stato cambiato nulla. Range test: "RANGE 3 m: 9/10" con RELIABLE (9 o 10 reazioni), PARTIAL (da 5 a 8) o UNRELIABLE (meno di 5). Un test fermato prima di 10 invii è NOT EVALUATED. Ogni risultato viene salvato per il rapporto come Info (una misura del dispositivo, non una debolezza della tua casa) ed è elencato nel pannello Home remotes della GUI, nel test di portata infrarossi. Remote tester: "REMOTE WORKS: N HEARD" con protocollo e codice; "Nothing heard yet" significa controllare le pile e il puntamento del telecomando.

<!-- section: next -->
### Cosa fare dopo

Metti ogni telecomando in una stanza (Options > Room, o nella GUI) e usa 6. Rooms. Esegui il test di portata a 1, 3 e 5 m verso il televisore e l'unità interna della pompa di calore. Un telecomando di pompa di calore appreso si prova con il suo tasto di SPEGNIMENTO; uno preprogrammato si verifica con "Send OFF now" sulla propria schermata di telecomando a 1, 3 e 5 m. Tieni gli apparecchi controllati a infrarossi lontano dalla vista delle finestre.

<!-- feature: ir-heat-pump -->
## Telecomando pompa di calore / condizionatore (preprogrammato, tutte le marche principali)

**Dove si trova:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Cosa fa

Dal firmware v2.9.9 il dispositivo è un telecomando completo per pompe di calore e condizionatori di tutte le marche principali, senza dover insegnare alcun tasto. Conosce i protocolli di 22 marche nell'ordine NZ (Panasonic, Mitsubishi Electric, Daikin, Fujitsu, Samsung, LG, Toshiba, Hitachi, Mitsubishi Heavy, Midea, Haier, Gree, Carrier, Kelvinator, Hisense, TCL, Electrolux, Sharp, Hyundai, Teco e altre), con più famiglie di modelli per marca. La configurazione è una prova di SPEGNIMENTO per famiglia: il dispositivo invia lo SPEGNIMENTO di quella famiglia e tu rispondi se l'unità si è spenta. Il telecomando salvato mostra poi lo stato completo: accensione, modalità (automatico, freddo, caldo, deumidifica, solo ventola), temperatura 16-31 C entro i limiti dell'unità, velocità ventola, oscillazione, silenzioso / potente / eco dove presenti, e il timer di spegnimento dell'unità. Nel dispositivo, il firmware proprietario genera i segnali con la libreria IRremoteESP8266 (v2.9.0, LGPL-2.1), ne usa la numerazione dei protocolli e li invia dal normale trasmettitore infrarosso del dispositivo. Il catalogo delle pompe di calore che il generatore di pacchetti della piattaforma invia al dispositivo contiene solo dati di protocollo (numeri di protocollo e di modello, limiti di temperatura) e nessun codice della libreria.

<!-- section: when -->
### Quando usarlo

Quando vuoi regolare la pompa di calore dall'altra parte della stanza, o il telecomando originale è perso o rotto. L'infrarosso è a senso unico: l'unità non risponde mai, quindi lo schermo mostra l'ultimo stato inviato (segnato con "~" per le unità il cui telecomando invia codici a commutazione).

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Ogni invio è una pressione della rotella sul dispositivo, su una scheda OFF TEST o sulla riga SEND. Cambiare un'impostazione non invia mai nulla. La GUI può solo preparare uno stato o aprire la configurazione; non può premere al posto tuo, e una selezione remota su SEND viene rifiutata. Non c'è timer di accensione né programmazione: solo il timer di spegnimento dell'unità. Sequenze di invio e scene restano solo SPEGNIMENTO, e le stufe restano solo SPEGNIMENTO (una pompa di calore non è una stufa). Usalo solo sulle tue apparecchiature. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione di trasmissione.

<!-- section: steps -->
### Passo dopo passo

1. Apri 5. Infrared, evidenzia 2. Universal Remote e premi la rotella. Scegli Heat pump / AC, poi Full remote set-up.
2. Scegli la marca (ordine NZ). Una marca segnata "(learn only)" non ha codici integrati: usa Learn a remote o la sequenza di invio di SPEGNIMENTO.
3. Scegli "Try each in order" (consigliato) o il modello stampato sul tuo telecomando. Accendi la pompa di calore con il suo telecomando e punta il lato SINISTRO del dispositivo verso l'unità interna.
4. Su ogni scheda OFF TEST premi la rotella una volta: il dispositivo invia lo SPEGNIMENTO di quella famiglia. Rispondi a DID IT TURN OFF? sul dispositivo (NO è predefinito). NO mostra la famiglia successiva; YES salva il telecomando e lo apre.
5. Nella schermata del telecomando ruota la rotella su un'impostazione (Power, Mode, Temp, Fan, Swing, Quiet, Powerful, Econo, Off timer) e premila per cambiarla. Mentre cambi le impostazioni non viene inviato nulla; la prima riga mostra SEND* se ci sono modifiche non inviate.
6. Evidenzia SEND e premi la rotella: l'intero stato viene inviato una volta. "Send OFF now" invia subito lo SPEGNIMENTO. Premi OK per tornare indietro.
7. In seguito aprilo da 5. Home Remotes (per nome, o By type > Heat pumps / AC). Nel pannello Home remotes della GUI puoi preparare uno stato: appare sul dispositivo e viene inviato solo quando premi la rotella su SEND.

<!-- section: result -->
### Cosa significa il risultato

"SENT" con lo stato (per esempio "ON Heat 21C") significa che il segnale è partito; "Unit state saved" significa che il dispositivo lo ricorda come stato presunto, "State assumed (toggle)" indica le unità con codici a commutazione. "NOT SENT" con un motivo significa che il controllo di trasmissione l'ha rifiutato. "NONE TURNED IT OFF" significa che nessuna famiglia di quella marca ha funzionato: non è stato salvato nulla. La riga del timer mostra una nota quando l'unità ha bisogno dell'ora (sincronizza prima l'orologio del dispositivo dal PC).

<!-- section: next -->
### Cosa fare dopo

Assegna la pompa di calore a una stanza (Opzioni in Home Remotes o nella GUI) e verifica la portata da dove ti siedi con "Send OFF now". Se nessuna famiglia funziona, usa Learn a remote: i tasti appresi di una pompa di calore restano solo SPEGNIMENTO.

<!-- feature: ir-rooms -->
## Stanze

**Dove si trova:** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### Cosa fa

6. Rooms elenca i tuoi telecomandi per stanza: Lounge, Bedroom, Kids room, Garage, Kitchen, Dining room, Office e Outdoor (e qualsiasi stanza da un'importazione della GUI), ognuna con il numero di telecomandi, poi "No room" e "How to put one in a room". Scegli una stanza per vederne i telecomandi, poi un telecomando per aprire la sua pagina, la stessa di 5. Home Remotes. La stanza viene salvata con ogni telecomando nella memoria domestica del dispositivo.

<!-- section: when -->
### Quando usarlo

Quando hai diversi telecomandi e li pensi per stanza, per esempio televisore, soundbar e proiettore del soggiorno insieme.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Le pagine telecomando aperte da una stanza inviano infrarossi esattamente come in 5. Home Remotes: una pressione della rotella per invio, niente viene inviato da solo, gli stessi controlli per tipo di apparecchio. Scegliere o cambiare una stanza non invia nulla. Usalo solo sui tuoi apparecchi. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Mettere un telecomando in una stanza: aprilo in 5. Home Remotes, scegli la casella Options, poi Room, e scegli la stanza (o No room). "ROOM SAVED" lo conferma.
2. Apri 5. Infrared, evidenzia 6. Rooms e premi la rotella.
3. Scegli una stanza, poi un telecomando. Invia i suoi tasti come in Home Remotes (una pressione della rotella per invio); OK torna indietro.
4. Dalla GUI (dispositivo sul cavo USB): pannello Home remotes > Remotes on the device > Load list. Ogni telecomando ha un elenco di stanze; cambiarlo salva la stanza sul dispositivo.

![Stanze: la voce di menu, evidenziata](../images/ir-rooms-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Ogni stanza mostra quanti telecomandi contiene, per esempio "Lounge (3)". "No remotes here yet." significa che la stanza è vuota. "Home storage not ready." significa che la memoria domestica non è montata (vedi 9. Settings e le informazioni Home nella GUI); i tuoi telecomandi non sono persi.

<!-- section: next -->
### Cosa fare dopo

I nomi delle stanze restano sul tuo dispositivo e nei tuoi backup; nei rapporti pubblici sono mascherati. Apri ogni giorno dalla loro stanza i telecomandi che usi di più.

<!-- feature: ir-saved -->
## Telecomandi a infrarossi salvati (ritrasmetti)

**Dove si trova:** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### Cosa fa

Invia un codice a infrarossi catturato come fa il telecomando originale: stesso protocollo, stessa frequenza portante e temporizzazione, ripetuto come una vera pressione del tasto. La lista è condivisa con i telecomandi Sub-GHz salvati.

<!-- section: when -->
### Quando usarlo

Per dimostrare che un codice a infrarossi copiato funziona sui tuoi apparecchi.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Trasmette a infrarossi. Usalo sui tuoi apparecchi. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 5. Infrared, evidenzia 3. Saved Remotes (Play) e premi la rotella.
2. Gira fino a una voce IR e premi la rotella: si apre una scheda con Play, Delete e Back. Scegli Play per inviarla.
3. Se l'apparecchio non ha reagito, gira la rotella per scegliere un'altra portante (36, 38, 40 o 56 kHz) e premi la rotella per inviarla di nuovo.
4. Premi OK per tornare all'elenco. Per eliminare una voce, aprila e scegli Delete: "DELETE REMOTE N?" (Click = Sì, OK = No). [Clear All Remotes] elimina tutte le voci IR e sub-GHz (l'elenco è condiviso) solo dopo "Delete all N remotes?" (Click = Sì, OK = No).

**Apprendi e prova** (dalla scheda di cattura di 1. Capture IR Remote):

5. Premi la rotella sulla scheda del risultato, poi premi altre 2 volte lo stesso tasto del telecomando.
6. Premi la rotella per avviare la prova, punta il lato sinistro del dispositivo verso l'apparecchio da 1-2 m (la distanza provata) e premi la rotella sulla scheda SEND per inviare una variante.
7. Rispondi a DID THE DEVICE RESPOND? sul dispositivo: YES salva la variante che funziona con il telecomando, NO propone la successiva. OK interrompe.

![Telecomandi a infrarossi salvati (ritrasmetti): la voce di menu, evidenziata](../images/ir-saved-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"IR SENT" mostra il protocollo, la portante usata e quanti frame sono stati inviati. "IR PLAY FAILED" mostra perché non è stato inviato nulla. Se un codice grezzo funziona solo con una portante, è quella usata dal tuo telecomando. Un codice grezzo salvato solo in parte mostra "RAW frame truncated" (segnato [!] nell'elenco, "Play (locked)" sulla sua scheda) e non viene inviato: catturalo di nuovo. Il pannello della GUI "Telecomandi salvati sul dispositivo" elenca le stesse voci, con un pulsante Elimina per ciascuna.

Apprendi e prova tenta le varianti in questo ordine: il protocollo decodificato, i tempi grezzi, portanti a 38, 36, 40 e 56 kHz, 1, 2 o 3 ripetizioni e (solo codici grezzi) compensazione del ricevitore di 0, 60 o 120 µs. Ogni invio richiede una pressione della rotella sul dispositivo; la GUI mostra solo le indicazioni e può annullare. YES salva la variante (segnata [T] nell'elenco) e registra "riproducibile (nessun codice variabile né autenticazione)": Info per una TV, High se l'IR comanda una porta, un cancello o un allarme. Se nessuna variante funziona, non viene salvato nulla e il risultato lo indica.

<!-- section: next -->
### Cosa fare dopo

Gli infrarossi non si possono proteggere; proteggi gli apparecchi di sicurezza in altro modo (copri il ricevitore, disattiva il controllo a infrarossi).

<!-- feature: ir-projector -->
## Provare l'infrarosso di un proiettore

**Dove si trova:** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### Cosa fa

Invia un codice di accensione Epson/BenQ e un codice Sony a un proiettore o a uno schermo.

<!-- section: when -->
### Quando usarlo

Per verificare se i proiettori delle sale riunioni si possono spegnere dalla sala.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Trasmette appena premi la rotella. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Punta il lato sinistro del dispositivo (dove si trova il LED IR) verso il proiettore, a 1-2 m di distanza.
2. Apri 5. Infrared, evidenzia 4. Test Projector IR e premi la rotella.
3. Leggi la scheda.

![Provare l'infrarosso di un proiettore: la voce di menu, evidenziata](../images/ir-projector-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Se il proiettore ha reagito, chiunque nella sala può controllarlo.

Dopo l'invio il dispositivo chiede "DID THE TARGET REACT?". Scegli YES solo se hai visto reagire il proiettore; solo allora il test viene salvato come risultato.

<!-- section: next -->
### Cosa fare dopo

Disattiva il controllo a infrarossi nelle impostazioni del proiettore se è importante.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
