<!-- translation: lang=it source=plugins/resilience-and-response/skills/alerting-and-approved-auto-response/SKILL.md source-sha256=1cf5dd0ef97b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Avvisi e risposta automatica approvata (Alerting and Approved Auto-Response)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Un avviso che nessuno vede è sprecato, e un blocco automatico che mette fuori uso il gateway
dell'ufficio è peggio dell'attacco. Questa skill configura un piccolo servizio di avvisi che
informa rapidamente le persone giuste, consente a due di loro di approvare una risposta dal
telefono e agisce da solo solo in un caso ristretto e reversibile, attivato da una persona
indicata per nome.

**Prerequisiti:** il controllo del perimetro è superato, la cartella dell'incarico esiste e si
opera nel rispetto di `safety-ruleset`. Leggere lo stato, verificare il registro di audit e
inviare una notifica di prova sono Tier 1. Eseguire il servizio affinché riceva avvisi è
Tier 2 (resta in ascolto sulla rete e invia messaggi). Qualsiasi contenimento di un asset reale
è Tier 3 e passa da `containment-and-dfir`.

## Come funziona

- **Ricezione.** Le fonti SIEM e canary firmano ogni richiesta (HMAC con timestamp e nonce); il
  dispositivo portatile firma con la propria chiave di dispositivo. Le richieste non firmate,
  ripetute, troppo grandi o malformate vengono rifiutate. Si applicano limiti di frequenza.
- **Le notifiche** contengono esattamente cinque campi: id breve dell'incarico, gravità, classe
  di evento, id del pacchetto e un link. Nomi host, nomi utente, indirizzi IP e valori delle
  esche non possono mai raggiungere un canale di terze parti. SMTP usa sempre STARTTLS.
- **Approvazioni.** Una proposta di contenimento diventa un pacchetto con uno SHA-256. Ogni
  approvatore riceve il proprio link monouso (predefinito 2 ore, mai più delle 4 ore del
  pacchetto). Aprire il link mostra solo una pagina di conferma; per approvare servono il nome
  digitato dall'approvatore e una motivazione, e tre tentativi errati annullano il link. Due
  persone diverse indicate per nome rendono il pacchetto APPROVED; poi decidono i controlli di
  contenimento, e al massimo viene scritto un pacchetto di esecuzione che una persona dovrà
  avviare.
- **Regola delle due persone all'avvio.** Il servizio rifiuta di partire se gli approvatori non
  sono due persone reali diverse o se condividono un canale.
- **Risposta automatica alle esche (disattivata per impostazione predefinita).** Solo quando
  una persona indicata per nome l'ha attivata, con nome e data, in `scope.json` o
  `alerting.json`. Può fare solo due cose: disattivare l'oggetto esca indicato nel registro
  dell'inganno (mai un account o un host citato nell'avviso) e bloccare un indirizzo di origine
  esterno per 1 ora, rinnovabile una volta, mai oltre 2 ore. Gateway, server DNS, domain
  controller, host da non toccare mai, reti degli approvatori, indirizzi privati e di loopback
  non vengono mai bloccati. I blocchi scaduti vengono rimossi e la rimozione viene
  verificata; una rimozione non verificata genera un avviso urgente finché una persona non la
  conferma.
- **Audit.** Ogni evento finisce in un registro concatenato con hash, la cui testa è ancorata
  nel manifesto delle evidenze, così modifiche o cancellazioni vengono rilevate.

## Registrare i rilievi

Registrare le lacune di preparazione in `engagement/findings/` (schema di `risk-scoring`):
avvisi senza un percorso verso una persona, un solo approvatore, approvatori che condividono un
telefono o un canale, nessuna notifica di prova nell'ultima esercitazione. Riferimenti ai
framework: NIST CSF 2.0 DE.AE / RS.CO, CIS Control 17. Una notifica che ha visto arrivare è
confermata; una che si presume funzioni è `candidate`.

## Tutele

- Non attivi mai da solo l'esecuzione reale (`execution.live`) o la risposta automatica alle
  esche. Entrambe richiedono la decisione di una persona indicata per nome, registrata con nome
  e data.
- Non inventi mai nomi di approvatori e non permetta mai che una sola persona occupi entrambi i
  posti di approvatore.
- I segreti (segreti HMAC del SIEM, token ntfy, URL dei webhook, la chiave del dispositivo)
  restano in variabili d'ambiente indicate dalle chiavi `*Env` o nella cartella dell'incarico
  esclusa da git. Non chieda mai all'utente di incollarli in chat e non ripeta mai una chiave
  di dispositivo stampata dallo strumento.
- Associare il servizio al loopback, a meno che l'utente non abbia esplicitamente bisogno di un
  ascolto sulla LAN e abbia impostato `service.allowNonLoopbackBind` a true.
- Abbinare a `deception-and-canary-tokens` (che cosa sono le esche) e a `containment-and-dfir`
  (che cosa fa un pacchetto approvato).

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS) e apra il pannello **Avvisi e approvazioni**
(`dev28.alert_title`, help id `rf.alerting`) nella scheda **Strumenti Wi-Fi, di rete e radio**
(`dev28.card_title`, help id `rf.v28`).

1. Prema **Aggiorna** (`dev28.refresh`). Il pannello mostra se il servizio è in esecuzione, il
   suo indirizzo, i dispositivi collegati, gli approvatori e se è in modalità di prova o reale.
2. La piattaforma non avvia mai il servizio al posto Suo. Copi il comando di avvio mostrato dal
   pannello (**Copia**, `dev28.copy`) e lo esegua in un terminale.
3. Con il dispositivo portatile associato via USB, **Collega il dispositivo al servizio di
   avvisi** (`dev28.alert_link`) crea la chiave del dispositivo e la consegna al dispositivo
   tramite il cavo. **Invia evento di prova** (`dev28.alert_test`) verifica il percorso da un
   capo all'altro.
4. **Richieste di contenimento in attesa di due approvatori** (`dev28.alert_pending`) elenca i
   pacchetti aperti. I link di approvazione non vengono mai mostrati qui; arrivano solo sul
   telefono di ciascun approvatore.
5. **Risposta automatica quando viene toccata un'esca** (`dev28.alert_decoy`) è in sola
   lettura.

**CLI.** Prima copi `data/alerting/alerting.template.json` in `engagement/alerting.json` e
sostituisca ogni valore `REPLACE` con nomi reali e topic casuali lunghi. Poi, dalla cartella
`tools`:

| Attività | Comando |
|---|---|
| Controllare configurazione, consensi, blocchi e pacchetti | `python -m axoltek.alerting status --engagement ../engagement` |
| Inviare una notifica di prova a tutti i canali (o a uno) | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| Avviare il servizio (loopback per impostazione predefinita) | `python -m axoltek.alerting serve --engagement ../engagement` |
| Ascolto sulla LAN (richiede anche il consenso nella configurazione) | aggiungere `--bind <address> --port 8711` |
| Rimuovere subito i blocchi scaduti | `python -m axoltek.alerting sweep --engagement ../engagement` |
| Verificare il registro di audit | `python -m axoltek.alerting verify --engagement ../engagement` |
| Una persona conferma la rimozione non verificata di un blocco | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| Creare una chiave di dispositivo senza l'interfaccia grafica | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device` stampa la chiave una sola volta. Preferisca il pulsante dell'interfaccia
grafica, che consegna la chiave direttamente al dispositivo. Se usa il comando, è l'utente a
trasmettere la chiave al dispositivo tramite il collegamento seriale associato; non deve essere
incollata in chat né salvata altrove.

**Dove finiscono i risultati.** `engagement/alerting.json` (configurazione e chiavi dei
dispositivi, escluso da git), `engagement/alerts/packages/<PKG-ID>.json`,
`engagement/alerts/approvals/tokens.json` (solo gli hash dei link),
`engagement/alerts/state/blocks.json`, `engagement/alerts/audit.jsonl` e gli ancoraggi di audit
in `engagement/evidence/evidence-manifest.jsonl`.

**Tier.** Tier 1 per `status`, `verify` e `test-notify`. Tier 2 per eseguire il servizio. Tier
3, con due approvatori indicati per nome, per qualsiasi cosa contenga un asset reale. La
risposta automatica alle esche è l'unica azione automatica, e solo dopo il consenso di una
persona indicata per nome.

**Come verificare.** `status` mostra `execution_live: false` e `decoy_auto_response: false`, a
meno che qualcuno non li abbia modificati deliberatamente, con i motivi elencati. `serve`
termina con codice 2 e spiega il motivo se la regola delle due persone non è rispettata.
`verify` restituisce `"ok": true`. `test-notify` restituisce `ok` per ogni canale e gli
approvatori confermano che il messaggio è arrivato.

---

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | Avvisi e approvazioni |
| `help.rf.alerting.title` | Alerts and approvals | Avvisi e approvazioni |
| `dev28.card_title` | Wi-Fi, network & radio tools | Strumenti Wi-Fi, di rete e radio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Strumenti Wi-Fi, di rete e radio |
| `dev28.refresh` | Refresh | Aggiorna |
| `dev28.copy` | Copy | Copia |
| `dev28.alert_link` | Link device to alert service | Collega il dispositivo al servizio di avvisi |
| `dev28.alert_test` | Send test event | Invia evento di prova |
| `dev28.alert_pending` | Containment requests waiting for two approvers | Richieste di contenimento in attesa di due approvatori |
| `dev28.alert_decoy` | Automatic response when a decoy is touched | Risposta automatica quando viene toccata un'esca |
<!-- labels:end -->