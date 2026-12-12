<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Voce e audio

[Torna all'indice della guida](index.md)

Lingue: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

Il menu 7 riguarda microfono, altoparlante, comandi vocali offline e l'assistente IA.

<!-- feature: voice-ollama -->
## Chiedere a Ollama (consiglio dell'IA)

**Dove si trova:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### Cosa fa

Invia un breve riepilogo delle ultime scansioni al tuo server IA Ollama locale e mostra un consiglio di sicurezza di una riga. Senza Wi-Fi o Ollama mostra invece un consiglio integrato.

<!-- section: when -->
### Quando usarlo

Per un suggerimento rapido in linguaggio semplice dopo una scansione.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Si inviano solo conteggi e frequenze, e solo all'indirizzo Ollama che hai impostato. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Imposta prima il server: 9. Settings > 2. Set Ollama IP/Host, e collegati a un Wi-Fi.
2. Apri 7. Voice & Mic, evidenzia 1. Ask Ollama Voice e premi la rotella.
3. Attendi fino a 60 s (questo tempo non si può prolungare) e leggi la scheda. Nel frattempo la GUI resta reattiva.

![Chiedere a Ollama (consiglio dell'IA): la voce di menu, evidenziata](../images/voice-ollama-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"OLLAMA AI RESPONSE" mostra il consiglio dell'IA. "ON-DEVICE AI ADVISOR" significa che il server non è stato raggiunto e viene mostrato un consiglio integrato.

<!-- section: next -->
### Cosa fare dopo

Prendi il consiglio come un suggerimento e verificalo con il rapporto completo.

<!-- feature: voice-dbmeter -->
## Fonometro (dB)

**Dove si trova:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### Cosa fa

Misura il livello sonoro per 30 secondi (gira la rotella per +30 s) e mostra media, minimo e massimo, e se si è sentita una voce.

<!-- section: when -->
### Quando usarlo

Per verificare se una stanza è abbastanza silenziosa per conversazioni riservate, o per provare il microfono.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Non viene registrato né inviato nulla; si misurano solo i livelli. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 7. Voice & Mic, evidenzia 2. Acoustic dB Meter e premi la rotella.
2. Guarda il livello in tempo reale. Gira per +30 s; BACK ferma.
3. Leggi la scheda.

![Fonometro (dB): la voce di menu, evidenziata](../images/voice-dbmeter-menu.png)

![Fonometro (dB): la schermata di esecuzione mentre lavora](../images/voice-dbmeter-run.png)

<!-- section: result -->
### Cosa significa il risultato

"Average: N dB SPL" e "Voice / Conversation: ACTIVE" o "Quiet Room". "Mic returns silence" è un guasto del microfono.

Il misuratore ora mostra "Leq N dB(A) uncal." con Lmin e Lmax: una media ponderata A dell'energia sonora su tutta la misura. Il microfono non è calibrato: confronta le letture tra loro, non con un fonometro.

<!-- section: next -->
### Cosa fare dopo

Se le conversazioni si sentono nelle zone pubbliche, aggiungi un mascheramento sonoro o sposta le riunioni.

<!-- feature: voice-fox -->
## Tono di ricerca del segnale (fox-hunt)

**Dove si trova:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### Cosa fa

Attiva un tono la cui altezza sale man mano che il segnale Sub-GHz si rafforza, per guidarti verso un trasmettitore nascosto.

<!-- section: when -->
### Quando usarlo

Per trovare un trasmettitore visto nella vista dello spettro.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Riceve solo sulla banda attuale. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Sintonizza prima la banda (2. Sub-GHz > 1. Cycle Band).
2. Apri 7. Voice & Mic, evidenzia 3. RF Fox-Hunt Tone e premi la rotella per attivarlo.
3. Muoviti; più il tono è acuto, più sei vicino.
4. Scegli di nuovo la voce per disattivarlo.

![Tono di ricerca del segnale (fox-hunt): la voce di menu, evidenziata](../images/voice-fox-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"RF FOX-HUNT TONE: ON" con la banda e il livello del segnale attuale.

<!-- section: next -->
### Cosa fare dopo

Una volta trovato, cattura il segnale con 2. Sub-GHz > 3. Capture Remote.

<!-- feature: voice-bt -->
## Abbinare cuffie Bluetooth

**Dove si trova:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### Cosa fa

Cerca dispositivi audio Bluetooth. Il chip del dispositivo supporta solo Bluetooth Low Energy, quindi le cuffie classiche non possono collegarsi; lo schermo lo indica.

<!-- section: when -->
### Quando usarlo

Solo per confermare questo limite.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 7. Voice & Mic, evidenzia 4. Pair BT Headset e premi la rotella.
2. Scegli la riga di ricerca: il dispositivo si riavvia in modalità Bluetooth (circa 10 s). Poi scegli una qualsiasi riga di cuffie e leggi il messaggio.
3. Scegli l'ultima riga per uscire.

![Abbinare cuffie Bluetooth: la voce di menu, evidenziata](../images/voice-bt-menu.png)

<!-- section: result -->
### Cosa significa il risultato

"BT AUDIO UNAVAILABLE": usa l'altoparlante integrato. Il messaggio è lo stesso in modalità Bluetooth.

<!-- section: next -->
### Cosa fare dopo

Esci dalla modalità Bluetooth con BACK nel menu BLE, dopo 5 minuti di inattività o con una qualsiasi voce Wi-Fi o vocale (ad esempio 5. Voice Commands); il dispositivo si riavvia in modalità normale.

<!-- feature: voice-commands -->
## Comandi vocali

**Dove si trova:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### Cosa fa

Riconosce sul dispositivo brevi comandi parlati in inglese, senza Internet: di' "Hi ESP" e poi un comando come "scan network", "battery status", "start canary" o "volume up". Un comando apre la stessa schermata del menu.

<!-- section: when -->
### Quando usarlo

Per l'uso a mani libere sul campo.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. La voce è elaborata sul dispositivo. I comandi che cambiano qualcosa (canary on/off, volume) aspettano che tu giri su YES e prema la rotella; la voce non trasmette mai. In modalità Bluetooth i comandi vocali sono spenti; scegliere 5. Voice Commands riavvia prima il dispositivo in modalità normale. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 7. Voice & Mic, evidenzia 5. Voice Commands e premi la rotella.
2. Di' "Hi ESP", attendi il bip e pronuncia il comando. Oppure premi la rotella per parlare senza la parola di attivazione.
3. Per un comando che cambia un'impostazione, gira su YES e premi la rotella entro 15 secondi.
4. Premi OK (o tieni premuta la rotella) per uscire.

![Comandi vocali: la voce di menu, evidenziata](../images/voice-commands-menu.png)

![Comandi vocali: la schermata di esecuzione mentre lavora](../images/voice-commands-run.png)

<!-- section: result -->
### Cosa significa il risultato

"Heard:" mostra il comando e "Result:" cosa è successo. "scan network" apre la schermata di esecuzione della scansione Wi-Fi. "Unavailable" significa che i modelli vocali non sono installati.

<!-- section: next -->
### Cosa fare dopo

Attiva 6. Wake Word On/Off per usare la voce senza aprire questa schermata.

<!-- feature: voice-wake -->
## Attivare o disattivare la parola di attivazione

**Dove si trova:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### Cosa fa

Attiva o disattiva l'ascolto in background di "Hi ESP". Quando è attivo, i comandi vocali funzionano anche dal menu principale e l'impostazione resta dopo un riavvio.

<!-- section: when -->
### Quando usarlo

Se vuoi il controllo vocale sempre disponibile.

<!-- section: safe -->
### È sicuro e legale?

**Non trasmette.** Sì. Consuma un po' più di batteria. Le altre funzioni del microfono lo mettono in pausa mentre lavorano. Leggi le regole in [docs/LEGAL.md](../../LEGAL.md) (sezione 3) prima di usare qualsiasi funzione che trasmette.

<!-- section: steps -->
### Passo dopo passo

1. Apri 7. Voice & Mic, evidenzia 6. Wake Word On/Off e premi la rotella.
2. Leggi la scheda (WAKE WORD: ON o OFF).

![Attivare o disattivare la parola di attivazione: la voce di menu, evidenziata](../images/voice-wake-menu.png)

<!-- section: result -->
### Cosa significa il risultato

ON: di' "Hi ESP" e un comando in qualsiasi momento. OFF: il microfono viene rilasciato. In modalità Bluetooth la parola di attivazione è sempre spenta; torna quando il dispositivo si riavvia in modalità normale.

<!-- section: next -->
### Cosa fare dopo

Disattivalo quando non serve, per risparmiare batteria.

---

Questa guida fa parte di Axoltek ed è distribuita con licenza Apache-2.0, come il resto della documentazione (vedi REUSE.toml). Le schermate provengono da un dispositivo reale in modalità privacy, quindi indirizzi, nomi di rete e codici sono mascherati, e sono le stesse per tutte le lingue.
