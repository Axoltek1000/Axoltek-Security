<!-- translation: lang=it source=plugins/resilience-and-response/skills/containment-and-dfir/SKILL.md source-sha256=5a39401bfd43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Contenimento e DFIR (Containment and DFIR)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Quando qualcosa va storto, le persone agiscono in fretta e rompono le cose: isolano il domain
controller, cancellano le evidenze o mancano una scadenza di legge. Questa skill fornisce a chi
risponde passaggi verificati e parametrizzati, un piano di raccolta forense e i conteggi per le
notifiche, e tiene traccia di chi ha deciso che cosa. Prepara e documenta; i passaggi li
eseguono le persone.

**Prerequisiti:** il controllo del perimetro è superato; l'incidente o l'esercitazione è
indicato in `engagement/scope.md`; si opera nel rispetto di `safety-ruleset`. Generare piani,
pacchetti di triage, record di custodia e timer è Tier 1 (solo file nella cartella
dell'incarico). Eseguire una raccolta Velociraptor in produzione è Tier 2, coordinata con il
blue team. Eseguire qualsiasi passaggio di contenimento è Tier 3.

## Runbook di contenimento e relativi controlli

I runbook coprono: disattivare un account AD, disattivare un account Entra, revocare le sessioni
Entra, disattivare una chiave di accesso AWS, isolare un dispositivo in Defender, CrowdStrike o
SentinelOne, e bloccare una categoria di egress. Una richiesta di contenimento è un piccolo file
JSON scritto **da una persona**. Viene verificata rispetto a questi controlli, nel codice:

1. **Mai attivata dall'output di un'IA.** L'origine della richiesta deve essere `human` o
   `operator`. Lei, l'assistente, è un'IA: può spiegare il formato o mostrare l'esempio, ma è
   la persona a compilare obiettivo, segnali, ticket e approvazioni e a salvare il file. Non
   scriva mai `"origin": "human"` al suo posto e non inventi mai nomi di approvatori.
2. **Gli asset da non toccare mai vengono rifiutati**, qualunque cosa dicano le approvazioni:
   domain controller, server di backup, hypervisor, OT e tutto ciò che è in
   `scope.neverTouchAssets`. Isolarli può fare più danni dell'attaccante.
3. **Evidenze:** almeno due segnali indipendenti da rilevatori diversi, oppure un'attivazione
   umana indicata per nome.
4. **Governance Tier 3:** `scope.tier3Governance` attivato, SOC informato, un ticket di modifica
   reale.
5. **Regola delle due persone:** due approvatori diversi indicati per nome, ogni approvazione al
   massimo di 4 ore prima.
6. **Richiesta esplicita:** senza `--execute` il risultato è sempre una prova a vuoto (dry run).

Anche quando tutti i controlli sono superati, Axoltek scrive solo un pacchetto di esecuzione
vincolato a uno SHA-256. Non esegue mai un comando né chiama un'API; è una persona ad avviarlo.

## Triage DFIR e catena di custodia

- Il pacchetto di triage elenca gli artefatti Velociraptor per sistema operativo nell'ordine
  RFC 3227, prima i dati volatili (memoria e stato di rete prima del disco). L'operatore li
  esegue sul proprio server Velociraptor; Axoltek non raccoglie nulla. I nomi degli artefatti
  seguono il riferimento di Velociraptor; li verifichi rispetto alla versione del Suo server.
- La checklist di conservazione dei log chiede se i log necessari a un'indagine esistono, sono
  conservati abbastanza a lungo e non possono essere alterati.
- Ogni passaggio di consegne di un'evidenza è un evento di custodia (da, a, scopo, ora UTC,
  conservazione, SHA-256 facoltativo) aggiunto al manifesto delle evidenze concatenato con hash.

## Conteggi per la notifica delle violazioni

A partire dalle date fornite dall'utente (`aware_at`, `suspected_at`, `believed_at` e ciò che è
già stato notificato), Axoltek calcola conteggi di pianificazione per il NZ Privacy Act 2020
(s 114, non appena ragionevolmente possibile; obiettivo interno di 72 h mostrato come
indicazione), lo schema australiano NDB (valutazione entro 30 giorni, poi non appena
ragionevolmente possibile) e il GDPR (72 h verso l'autorità). Ogni risultato è etichettato
"verificare con un consulente legale". Non decide se una violazione debba essere notificata. I
modelli sono in `docs/templates/`.

## Registrare i rilievi

Le lacune emerse durante la preparazione (nessun responsabile del runbook, nessun secondo
approvatore, log non conservati, nessun processo di custodia) vanno in `engagement/findings/`
secondo lo schema di `risk-scoring`, con la fase NIST SP 800-61, NIST CSF 2.0 Respond/Recover,
CIS Control 17 e riferimenti NZISM. Una lacuna confermata provando il processo è confermata;
una ricavata solo da un'intervista è `candidate`.

## Tutele

- Non eseguire mai un passaggio di contenimento da questa skill e non passare mai `--execute`,
  a meno che l'utente non chieda un pacchetto di esecuzione e le approvazioni siano sue.
- Non toccare mai la classe di asset da non toccare. Non distruggere né alterare mai evidenze.
- Non chiedere mai in chat password di EDR, SIEM, cloud o directory. I nomi degli approvatori e
  i numeri dei ticket li inserisce l'utente.
- Considerare i conteggi per le violazioni come aiuti alla pianificazione; dire all'utente di
  confermare con un consulente legale.
- Abbinare a `incident-response-readiness`, `compromise-assessment` e
  `alerting-and-approved-auto-response` (link di approvazione per gli stessi pacchetti).

## Eseguirlo con Axoltek

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS). Il pannello **Avvisi e approvazioni** (`dev28.alert_title`,
help id `rf.alerting`) nella scheda **Strumenti Wi-Fi, di rete e radio** (`dev28.card_title`,
help id `rf.v28`) elenca le richieste di contenimento in attesa di due approvatori. I link di
approvazione arrivano solo sul telefono di ciascun approvatore e non vengono mai mostrati
nell'interfaccia grafica. Per scelta progettuale, non esiste alcun pulsante dell'interfaccia
grafica che avvii un contenimento. Runbook, pacchetti DFIR, custodia e timer usano la CLI.

**CLI.** Eseguire dalla cartella `tools` (la cartella dell'incarico si trova accanto):

| Attività | Comando |
|---|---|
| Elencare i runbook e i relativi parametri | `python -m axoltek.response runbooks` |
| Verificare una richiesta scritta da una persona (dry run) | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| Richiedere un pacchetto di esecuzione (tutti i controlli devono essere superati) | aggiungere `--execute` |
| Creare il pacchetto di triage DFIR | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Aggiungere dati sulla conservazione già noti | aggiungere `--retention retention-facts.json` |
| Registrare un passaggio di custodia | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| Conteggi per le violazioni | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

Una richiesta di esempio con valori inventati si trova in
`tools/axoltek/tests/fixtures/respond/containment-request.sample.json`. La custodia richiede
persone reali indicate per nome (i segnaposto vengono rifiutati). `--path` è sempre un percorso
relativo alla cartella dell'incarico e al suo interno (per le evidenze conservate altrove, usi
un percorso segnaposto come `evidence/offsite/disk-01.e01` che le identifichi). Quando il file
non è nella cartella, indichi `--sha256` come 64 caratteri esadecimali minuscoli. Il codice di
uscita 3 significa che la richiesta o il record di custodia è stato rifiutato; l'output JSON ne
spiega il motivo.

**Dove finiscono i risultati.** `engagement/response/runbooks/<runbook>-<time>.md` (i passaggi
generati), `engagement/response/decisions/decision-<time>.json` (ogni decisione, rifiutata o
no), `engagement/response/approved/<runbook>-<time>.json` (solo quando tutti i controlli sono
superati), `engagement/response/dfir-triage-pack.json` e `.md`,
`engagement/response/log-retention-assessment.json`, `engagement/response/custody-log.jsonl` e
le voci di custodia in `engagement/evidence/evidence-manifest.jsonl`. I timer vengono stampati
solo a schermo.

**Tier.** Tier 1 per generare e registrare. Tier 2 per eseguire una raccolta Velociraptor.
Tier 3, con due approvatori indicati per nome, per eseguire qualsiasi passaggio di
contenimento.

**Come verificare.** Legga il campo `decision`: `DRY_RUN`, `REFUSED` o
`EXECUTION_PACKAGE_APPROVED`, con `gate_failures` e `hard_refusals` che elencano ogni motivo.
Una richiesta contro un asset da non toccare deve tornare `REFUSED`. Apra il runbook generato e
controlli i passaggi di verifica preliminare, rollback e verifica finale prima che qualcuno lo
usi.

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
<!-- labels:end -->