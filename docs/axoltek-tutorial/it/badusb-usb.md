<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB e strumenti USB

[Torna all'indice della guida](index.md)

Lingue: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

Il menu 6 contiene liste di controllo sulla sicurezza USB e gli strumenti per condividere la scheda SD con un computer.

<!-- feature: usb-hidcards -->
## Schede di controllo della sicurezza USB

**Dove si trova:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### Cosa fa

Le voci da 1 a 4 (Safe HID Verify, Run DuckyScript, Check USB Lockout, Reset HID State) mostrano una scheda sugli attacchi con tastiere USB: verifica che i tuoi computer blocchino le tastiere USB sconosciute quando sono bloccati. Con questo firmware non digitano nulla.

<!-- section: when -->
### Quando usarlo

Quando rivedi le regole sui dispositivi USB.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Mostrano solo una scheda. La GUI chiede una conferma digitata perché appartengono alla famiglia dei test di battitura. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 6. BadUSB HID, evidenzia una delle voci 1-4 e premi la rotella.
2. Leggi la scheda e premi la rotella.

![Schede di controllo della sicurezza USB: la voce di menu, evidenziata](../images/usb-hidcards-menu.png)

<!-- section: result -->
### Cosa significa il risultato

La scheda indica il controllo (ad esempio "Win+R Lock-Screen Check") e la regola da verificare.

Il titolo della scheda è "GUIDANCE ONLY - not tested": non è stato inviato nulla a un computer, quindi è una lista di controllo, mai un esito positivo.

<!-- section: next -->
### Cosa fare dopo

Controlla la regola di controllo dei dispositivi USB sui tuoi computer.

<!-- feature: usb-sddrive -->
## Unità SD via USB (sessione di test USB)

**Dove si trova:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### Cosa fa

Avvia una sessione di test USB: il computer vede la scheda SD del dispositivo come unità USB (sola lettura o lettura e scrittura). Serve una scheda MicroSD: senza, la sessione non può partire (controlla la riga MicroSD di Settings > 16. Hardware Self-Test). Il collegamento USB della GUI si interrompe durante la sessione e alla fine il dispositivo si riavvia.

<!-- section: when -->
### Quando usarlo

Per copiare catture o registri dalla scheda SD senza la GUI.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Cambia la connessione USB, quindi richiede di tenere premuta la rotella per 2 secondi e non si avvia mai dal PC. In lettura e scrittura il computer può modificare o cancellare file. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 6. BadUSB HID, evidenzia 5. USB SD Drive e premi la rotella.
2. Gira fino a SD drive read-only (consigliato) e premi la rotella.
3. Tieni premuta la rotella per 2 secondi per confermare (OK annulla).
4. Copia i file, poi termina la sessione sul dispositivo. Termina da sola dopo 15 minuti e il dispositivo si riavvia.

![Unità SD via USB (sessione di test USB): la voce di menu, evidenziata](../images/usb-sddrive-menu.png)

<!-- section: result -->
### Cosa significa il risultato

Il computer mostra una nuova unità. Dopo il riavvio il dispositivo torna sulla sua normale porta USB.

<!-- section: next -->
### Cosa fare dopo

Ricollega la GUI dopo il riavvio.

<!-- feature: usb-info -->
## Modalità e versione USB

**Dove si trova:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### Cosa fa

Spiega quale versione del firmware è in uso (standard o strumenti USB) e come cambiarla.

<!-- section: when -->
### Quando usarlo

Quando il dispositivo non compare sul PC come previsto.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Solo informazioni. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 6. BadUSB HID, evidenzia 6. USB Mode / Build e premi la rotella.
2. Gira la rotella per scorrere; premi OK per uscire.

![Modalità e versione USB: la voce di menu, evidenziata](../images/usb-info-menu.png)

![Modalità e versione USB: la schermata di esecuzione mentre lavora](../images/usb-info-run.png)

<!-- section: result -->
### Cosa significa il risultato

"USB MODE: DEFAULT BUILD" o "TOOLS BUILD", con i passaggi di ripristino.

<!-- section: next -->
### Cosa fare dopo

Dalla v2.9.5, se il PC non vede il dispositivo dopo che hai scollegato e ricollegato il cavo mentre funziona a batteria, la versione predefinita potrebbe ricollegarsi al PC da sola entro pochi secondi (questo non è ancora stato confermato sull'hardware). Se il PC continua a non vedere il dispositivo, scollega e ricollega di nuovo, oppure tieni premuta la rotella mentre colleghi il cavo per entrare in modalità di ripristino.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
