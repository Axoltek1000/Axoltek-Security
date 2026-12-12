<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Guida al dispositivo Axoltek

Lingue: [English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

Questa guida spiega in modo semplice ogni funzione del dispositivo portatile Axoltek (un LilyGO T-Embed CC1101 Plus con Axoltek OS). Ogni funzione ha le stesse sei parti: cosa fa, quando usarla, se è sicura e legale, i tasti esatti da premere, cosa significa il risultato e cosa fare dopo.

## Prima di iniziare

- Prova solo apparecchi, reti e tessere che ti appartengono o per cui hai un permesso scritto.
- Le funzioni segnate con TRASMETTE emettono segnali radio, a infrarossi o Wi-Fi, che sono regolamentati. La regione di trasmissione è bloccata sulla Nuova Zelanda per impostazione predefinita: lì i 315 e gli 868 MHz vengono rifiutati. Per cambiare regione servono il cavo USB, il nome della regione digitato nella GUI e una pressione della rotella sul dispositivo.
- Ogni trasmissione è controllata in base al tipo di apparecchio: le stufe vengono solo spente (OFF) fuori dalla pagina del loro telecomando; cancelli, porte da garage, allarmi, serrature e veicoli vengono rifiutati. L'invio senza di te presente al dispositivo (invio non presidiato o programmato) non esiste.
- Telecomandi salvati, tag NFC e telecomandi di casa sono conservati nella memoria di casa del dispositivo. Se il dispositivo non ha l'ora di rete, imposta l'orologio dalla GUI (usa l'orologio del tuo PC).
- Inizia da [Primi passi](getting-started.md): spiega la rotella, il tasto BACK e la schermata di esecuzione usata da ogni scansione.
- Le voci Bluetooth riavviano il dispositivo in modalità Bluetooth (circa 10 s; l'intestazione mostra BT MODE e la parola di attivazione è spenta). Per uscirne premi BACK nel menu BLE, attendi 5 minuti di inattività o scegli una voce Wi-Fi o vocale. Vedi [Modalità Bluetooth](getting-started.md).
- Se una scansione non trova nulla o segnala "guasto radio", esegui Settings > 16. Hardware Self-Test.

## Pagine

1. [Primi passi](getting-started.md): Tasti, rotella, BACK, la schermata di esecuzione, la modalità Bluetooth e l'abbinamento con la GUI.
2. [Wi-Fi e strumenti di rete](wifi-network.md): Scansioni Wi-Fi, ascolto del traffico, test del captive portal e strumenti di rete.
3. [Radio Sub-GHz (telecomandi)](sub-ghz.md): Telecomandi: catturare, distinguere codice fisso e variabile, ritrasmettere, spettro.
4. [Tessere e tag NFC (13,56 MHz)](nfc.md): Tessere di accesso e tag: leggere, verificare le chiavi, emulare.
5. [Bluetooth (BLE) e 2,4 GHz](ble-24ghz.md): Dispositivi Bluetooth, tracker e ricevitori di tastiere a 2,4 GHz.
6. [Infrarossi](infrared.md): Telecomandi di TV, proiettori e di casa: catturare, ritrasmettere, Find my code, imparare i tuoi telecomandi, importare file, spegnimento universale.
7. [BadUSB e strumenti USB](badusb-usb.md): Schede di controllo USB, la sessione di test USB e le informazioni sulla versione USB.
8. [Voce e audio](voice-audio.md): Comandi vocali, parola di attivazione, fonometro e consigli dell'IA.
9. [Percorso guidato](field-walk.md): Un percorso con cinque punti di controllo in un sito.
10. [Impostazioni e autotest dell'hardware](settings-selftest.md): Wi-Fi, IA, abbinamento, orologio, audio, schermo, ripristino e autotest dell'hardware.
11. [La sala crisi (per le persone che decidono)](war-room.md): Per le due persone che approvano, senza conoscenze di informatica: avvisi sul telefono, leggere una scheda, approvare, rifiutare o aspettare, e annullare.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.

Il dispositivo portatile Axoltek e il suo firmware sono proprietari e non fanno parte di questo repository. Il firmware non è pubblicato e non è coperto dalla Apache License 2.0.
