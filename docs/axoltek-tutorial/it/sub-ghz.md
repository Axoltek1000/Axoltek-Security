<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Radio Sub-GHz (telecomandi)

[Torna all'indice della guida](index.md)

Lingue: [English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

Il menu 2 lavora con i telecomandi radio di cancelli, garage, allarmi e prese (315, 433,92, 868 e 915 MHz). Può dirti se un telecomando è facile da copiare.

<!-- feature: subghz-band -->
## Cambiare banda

**Dove si trova:** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### Cosa fa

Porta la radio Sub-GHz sulla banda successiva: 433,92, 315, 868,35 e 915 MHz, e mostra il livello di rumore.

<!-- section: when -->
### Quando usarlo

Prima di catturare un telecomando che usa un'altra banda. In Nuova Zelanda e Australia la maggior parte dei telecomandi usa 433,92 MHz.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Sintonizza soltanto il ricevitore. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 2. Sub-GHz, evidenzia 1. Cycle Band (NZ/AU) e premi la rotella.
2. Ripeti finché la scheda mostra la banda che vuoi.
3. Premi la rotella o OK per chiudere la scheda.

![Cambiare banda: la voce di menu, evidenziata](../images/subghz-band-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Un "Live Noise Floor" intorno a -100 dBm indica una banda tranquilla. "RADIO FAULT: CC1101 missing" in rosso significa che il modulo radio non funziona.

Il rumore di fondo è mostrato come intervallo ("Noise floor A..B dBm (4x)") da quattro letture stabilizzate. "RSSI floor stuck" significa che la radio non riceve davvero: esegui l'autotest.

<!-- section: next -->
### Cosa fare dopo

Non conosci la banda? Usa 2. Freq Hopper Sweep mentre premi il telecomando.

<!-- feature: subghz-hopper -->
## Scansione delle frequenze

**Dove si trova:** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### Cosa fa

Ascolta a turno 315, 433,92, 868 e 915 MHz (1 secondo per banda, 2 passaggi: 8 secondi in tutto) e segnala il segnale più forte.

<!-- section: when -->
### Quando usarlo

Per scoprire la banda di un telecomando: continua a premerlo durante la scansione.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Riceve soltanto. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 2. Sub-GHz, evidenzia 2. Freq Hopper Sweep e premi la rotella.
2. Continua a premere il tasto del telecomando vicino al dispositivo durante la scansione.
3. Leggi la scheda finale.

![Scansione delle frequenze: la voce di menu, evidenziata](../images/subghz-hopper-menu.png)

![Scansione delle frequenze: la schermata di esecuzione mentre lavora](../images/subghz-hopper-run.png)

<!-- section: result -->
### Cosa significa il risultato

"Strongest: X MHz" con un picco sopra -82 dBm significa che lì è stato trovato un segnale. "No carrier" significa che non si è sentito nulla di forte. "CC1101 RSSI floor stuck" è un guasto radio, non una banda tranquilla.

La scansione ascolta 1 secondo su ciascuna delle 4 bande, due volte. Tieni premuto il tasto del telecomando per tutta la scansione: una pressione breve si perde facilmente.

<!-- section: next -->
### Cosa fare dopo

Passa alla frequenza più forte e poi cattura.

<!-- feature: subghz-capture -->
## Catturare un telecomando e verificare se si può copiare

**Dove si trova:** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### Cosa fa

Ascolta per al massimo 30 secondi fino a 3 pressioni dello stesso tasto di un telecomando radio (aspetta che tu lo rilasci tra una pressione e l'altra, così una pressione lunga non conta mai due volte), le confronta e ti dice se il telecomando usa un codice fisso (facile da copiare) o un codice variabile (cambia a ogni pressione). Solo un codice FIXED (pressioni identiche) viene salvato come riproducibile nell'elenco da 8 posizioni. Un codice ROLLING o UNKNOWN viene conservato solo come prova e non viene mai ritrasmesso. Una singola pressione non viene mai salvata come riproducibile. Un telecomando a infrarossi viene catturato dalla prima pressione.

<!-- section: when -->
### Quando usarlo

Per verificare quanto è sicuro il telecomando del tuo cancello, garage, allarme o presa.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Riceve soltanto. Cattura solo telecomandi tuoi. Non catturare né ritrasmettere mai la chiave di un'auto. I telecomandi a codice variabile vengono solo catturati e classificati, mai ritrasmessi. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Scegli prima la banda giusta (1. Cycle Band).
2. Apri 2. Sub-GHz, evidenzia 3. Capture Remote e premi la rotella (oppure premi OK nel menu principale con Sub-GHz evidenziato).
3. Tieni il telecomando vicino al dispositivo e premi lo STESSO tasto fino a 3 volte, a circa 1 secondo l'una dall'altra, rilasciandolo tra una pressione e l'altra (lo schermo mostra "Press 1/3" e "Release the button"). Gira la rotella per +30 s se ti serve più tempo.
4. Leggi la scheda: "FIXED CODE SAVED!" significa che è stato salvato come riproducibile; "EVIDENCE ONLY: ..." ("Kept as evidence only - rolling/unknown: no replay") significa che è stato registrato ma non verrà mai ritrasmesso. Premi la rotella per chiuderla.
5. Nella GUI premi Carica analisi in "Analisi delle catture e risultati" per vedere il verdetto. Il pulsante della GUI "Classifica un telecomando (3 pressioni)" fa le tre pressioni in un'unica esecuzione.

![Catturare un telecomando e verificare se si può copiare: la voce di menu, evidenziata](../images/subghz-capture-menu.png)

![Catturare un telecomando e verificare se si può copiare: la schermata di esecuzione mentre lavora](../images/subghz-capture-run.png)

<!-- section: result -->
### Cosa significa il risultato

FIXED (High): lo stesso codice a ogni pressione, quindi chi lo registra una volta può ritrasmetterlo. ROLLING (Low): il codice cambia a ogni pressione e resiste alla semplice ritrasmissione. UNKNOWN (Info): le pressioni non coincidono bene; ricattura più vicino all'antenna. "1 press: press 2-3 times" significa che è stata sentita una sola pressione: ripeti e premi più volte. "Nothing in 30 s" significa che la radio funzionava ma non ha sentito nulla. I codici ROLLING e UNKNOWN vengono conservati solo come prova (i loro tempi grezzi non vengono salvati) e il dispositivo non li ritrasmette mai.

L'etichetta del codice indica cosa è stato decodificato: "OOK PT2262/EV1527" si usa solo per un frame completo da 24 o 25 bit; gli altri frame completi sono "OOK fixed-length (N-bit frame)"; un frame corto o rotto è "Unknown OOK (partial N bits)" e conta come UNKNOWN.

<!-- section: next -->
### Cosa fare dopo

Per un telecomando FIXED, sostituisci il ricevitore con uno a codice variabile o aggiornane il firmware. Usa Salva risultati nella GUI per portare il verdetto nel rapporto.

<!-- feature: subghz-saved -->
## Telecomandi salvati (ritrasmetti)

**Dove si trova:** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### Cosa fa

Elenca i telecomandi catturati (radio e infrarossi condividono un unico elenco da 8 posizioni). Scegline uno per riprodurlo (una copia pulita) o eliminarlo. Si possono riprodurre solo i codici FIXED e i codici a infrarossi completi. Le voci radio segnate [?] non si possono riprodurre: un codice variabile mostra "ROLLING: never replayed" e uno non verificato (ad esempio salvato da un firmware precedente) mostra "UNKNOWN: re-capture to verify".

<!-- section: when -->
### Quando usarlo

Per dimostrare, sui tuoi apparecchi, che un telecomando a codice fisso si può copiare.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Trasmette. Ritrasmetti solo verso apparecchi tuoi. I telecomandi a codice variabile e quelli non verificati non vengono mai ritrasmessi. La regione di trasmissione è bloccata sulla Nuova Zelanda per impostazione predefinita e il dispositivo rifiuta le bande non ammesse in quella regione (315 e 868 MHz in Nuova Zelanda). Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 2. Sub-GHz, evidenzia 4. Saved Remotes (Play) e premi la rotella.
2. Gira fino a un telecomando salvato (RF o IR, con il suo codice) e premi la rotella: si apre una scheda con Play, Delete e Back ("Play (locked)" per una voce che non si può riprodurre).
3. Scegli Play: viene inviato subito un frame. Sulla scheda del risultato premi la rotella per tornare alla scheda Play / Delete / Back, oppure OK per uscire.
4. Per eliminare una voce scegli Delete: "DELETE REMOTE N?" (Click = Sì, OK = No). [Clear All Remotes] elimina tutte le voci IR e sub-GHz, solo dopo "Delete all N remotes?" (Click = Sì, OK = No). Registra prima i tuoi risultati.

![Telecomandi salvati (ritrasmetti): la voce di menu, evidenziata](../images/subghz-saved-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"SINGLE-FRAME PLAY TX!" significa che è stato inviato: un frame pulito e la pausa che il telecomando lascia tra i frame, inviati 5 volte come un tasto tenuto premuto, sulla frequenza esatta della cattura. Le voci IR mostrano la scheda infrarossi con il cambio di portante (vedere Infrarossi). "PLAY FAILED" significa che non è stato inviato nulla (ad esempio la banda è bloccata o la radio manca). "NOT PLAYABLE" con "Kept as evidence only - rolling/unknown: no replay" significa che la voce è un codice variabile o non verificato: catturalo di nuovo con 2-3 pressioni. "REMOTES CLEARED" significa che Clear All Remotes ha svuotato l'intero elenco. Nella GUI il pannello "Telecomandi salvati sul dispositivo" elenca le stesse voci con un pulsante Elimina per ciascuna (Play solo sulle voci riproducibili, con la conferma digitata).

<!-- section: next -->
### Cosa fare dopo

Se il tuo ricevitore ha reagito alla copia, registralo come risultato e pianifica il passaggio al codice variabile.

<!-- feature: subghz-universal -->
## Telecomando universale

**Dove si trova:** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### Cosa fa

Invia i codici di accensione di 9 marche di TV e proiettori a infrarossi (LG/Vizio, Samsung, Sony, Panasonic, Philips RC5 e RC6, TCL/Hisense Roku, Toshiba e proiettore Epson, ciascuna con il proprio protocollo e portante), poi una breve raffica a 433,92 MHz, con avanzamento e arresto. Condizionatori, pompe di calore, stufe, ventilatori e altri dispositivi domotici non fanno parte di questa sequenza: per questi usa 3. Capture Remote e il Teach & test degli infrarossi.

<!-- section: when -->
### Quando usarlo

Per verificare, sui tuoi schermi, se reagiscono a un telecomando generico.

<!-- section: safe -->
### È sicuro e legale?

> **TRASMETTE.** Trasmette appena premi la rotella. Può spegnere gli schermi vicini; avvisa prima le persone. La raffica a 433,92 MHz passa prima il controllo della regione. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Punta il lato sinistro del dispositivo (dove si trova il LED IR) verso la TV o il proiettore, a 1-2 m di distanza.
2. Apri 2. Sub-GHz, evidenzia 5. Universal Remote e premi la rotella.
3. Segui l'avanzamento; premi BACK per fermare in qualsiasi momento.
4. Leggi la scheda e premi la rotella.

![Telecomando universale: la voce di menu, evidenziata](../images/subghz-universal-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"IR codes sent: N/9 brands" e "433.92MHz burst: SENT", "blocked: <motivo>" (le regole della regione l'hanno impedito) o "no CC1101".

Dopo l'invio il dispositivo chiede "DID THE TARGET REACT?". Scegli YES solo se hai visto lo schermo reagire; solo allora la prova viene salvata come risultato.

<!-- section: next -->
### Cosa fare dopo

Se non è successo nulla, controlla il LED a infrarossi sul lato sinistro del case con la fotocamera di un telefono (si vede un lampo viola).

<!-- feature: subghz-spectrum -->
## Vista dello spettro

**Dove si trova:** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### Cosa fa

Mostra quanto è occupata una banda radio, con un grafico a barre in tempo reale e una cascata che scorre, con un marcatore.

<!-- section: when -->
### Quando usarlo

Per vedere se un telecomando, un sensore o un allarme sta trasmettendo, o per trovare un canale tranquillo.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Solo ricezione; non trasmette mai. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 2. Sub-GHz, evidenzia 6. Spectrum View e premi la rotella.
2. Premi la rotella per cambiare la banda predefinita. Gira la rotella per spostare il marcatore.
3. Premi OK (o tieni premuta la rotella) per uscire.

![Vista dello spettro: la voce di menu, evidenziata](../images/subghz-spectrum-menu.png)

![Vista dello spettro: la schermata di esecuzione mentre lavora](../images/subghz-spectrum-run.png)

<!-- section: result -->
### Cosa significa il risultato

I picchi sono trasmettitori attivi. Una linea piatta può significare semplicemente una banda tranquilla; premi un telecomando vicino per verificare che la vista funzioni. "CC1101 not detected" significa che manca il modulo radio.

<!-- section: next -->
### Cosa fare dopo

Cattura il segnale visto con 3. Capture Remote.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
