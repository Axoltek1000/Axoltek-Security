<!-- translation: lang=it source=plugins/reporting-and-benchmark/skills/posture-drift-monitoring/SKILL.md source-sha256=970aca4fa0c6 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Monitoraggio delle variazioni di postura (Posture Drift Monitoring)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Una valutazione è un'istantanea. La direzione vuole una tendenza: stiamo migliorando, le
correzioni hanno funzionato, è comparso qualcosa di nuovo? Questa skill confronta un incarico di
**riferimento** (baseline) con uno **attuale** e descrive la differenza con onestà.

## Le regole di onestà per "corretto"

- I rilievi vengono abbinati su `check_id` + `asset_key`, non sui titoli.
- **Correzione verificata** solo quando lo *stesso controllo* è stato rieseguito sullo *stesso
  asset* nell'esecuzione attuale ed è stato superato. Un rilievo che semplicemente non è
  ricomparso è **non ritestato**: il controllo potrebbe non essere stato eseguito, l'host
  potrebbe essere stato spento o il controllo potrebbe essere fallito. Non riportarlo mai come
  corretto.
- Le decisioni degli analisti (`false_positive`, `risk_accepted`) sono elencate a parte e non
  contano mai come aperte o corrette.
- I dati demo non vengono mai confrontati con dati reali.
- Un rilievo potenziale escluso da un controllo con credenziali viene chiuso dal sistema come
  falso positivo (motivo `credentialed-check`). Se ricompare in seguito, viene riaperto
  automaticamente. La decisione di un analista prevale sempre su quella del sistema.

## Che cosa mostra il confronto

- Stati dei rilievi: correzione verificata, non ritestato, nuovo, persistente.
- Variazioni della superficie: porte nuove o chiuse, nuovi endpoint esterni, modifiche al grafo
  di attacco.
- Ciclo di vita dei rilievi (a meno di `-NoTriage`): stati, tempo medio di correzione, rispetto
  degli SLA ed elementi scaduti, da `lifecycle/triage.json` (SLA predefiniti: Critical 7
  giorni, High 30, Medium 90, Low 180; KEV 14).
- Tendenza della maturità: vedere il limite noto più sotto.

Anche qui si applica il mascheramento: a meno che `reporting.credentialDisclosure` non sia
`full`, nomi degli account e nomi host vengono sostituiti da token.

## Rivalutazione pianificata

Axoltek può **generare** (mai installare) una pianificazione che riesegue la valutazione senza
interfaccia con `tools/easy-run.ps1 -NonInteractive -ScanProfile Standard`: un XML per
l'Utilità di pianificazione di Windows, un timer e un servizio systemd per Linux, una riga
crontab o un plist launchd per macOS, con cadenza `daily`, `weekly` o `monthly`, ritardo casuale
e limite di tempo. L'esecuzione senza interfaccia rifiuta di partire finché la policy di uso
accettabile non è stata accettata almeno una volta, gira al Tier 1 (il valore predefinito di
`easy-run.ps1`) e resta entro il perimetro dell'incarico: una pianificazione non amplia mai i
permessi. Un attivatore separato, una tantum, riesegue solo la rilevazione Tier 1 (profilo
Quick, `-Delta`) per gli asset colpiti da CVE appena aggiunte all'elenco CISA KEV; gli asset da
non toccare mai in automatico vengono invece elencati per una persona. Le attività Tier 2 e
Tier 3 richiedono sempre un'approvazione nominativa.

Prima di installare una pianificazione, verifichi con l'utente che l'autorizzazione scritta
copra test ripetuti in quelle date e a quegli orari.

## Eseguirlo con Axoltek

- **Interfaccia grafica:** la scheda `gui.card_deliverables` ("04 · Deliverable & hub
  dirigenziale"; help id `deliverables`) contiene `gui.deliv_baseline` "Diff baseline &
  validazione". Attualmente mostra il comando da eseguire (sotto); non esegue il confronto da
  sola. La generazione delle pianificazioni non ha ancora un pulsante nell'interfaccia grafica
  (il server locale dell'interfaccia grafica ha un endpoint `/api/schedule/generate`).
- **CLI** (PowerShell, dalla radice del repository):

  ```powershell
  # Compare two engagement folders (writes into the CURRENT folder's report/)
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4
  # Same, without touching lifecycle/triage.json
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4 -NoTriage
  # Lifecycle only (after $env:PYTHONPATH = 'tools')
  python -m axoltek.lifecycle.store update ./engagements/2026-Q4 --baseline ./engagements/2026-Q3
  python -m axoltek.lifecycle.store metrics ./engagements/2026-Q4
  ```

  Per generare, da esaminare, la definizione di una pianificazione settimanale per Windows
  (nulla viene registrato):

  ```powershell
  python -c "from axoltek.drift.scheduler import generate_task_scheduler_xml; open('axoltek-reassess.xml', 'w', encoding='utf-16').write(generate_task_scheduler_xml(cadence='weekly', start_time='02:00:00'))"
  ```

  Il file viene scritto in UTF-16 perché l'XML dichiara quella codifica.

  Altri generatori in `axoltek.drift.scheduler`: `generate_systemd_timer`,
  `generate_crontab`, `generate_launchd_plist` e `generate_kev_delta_rescan_trigger` per la
  corsia rapida KEV.
- **Dove finiscono i risultati:** `report/posture-delta.md`, `report/posture-delta.html` e
  `report/posture-delta.json` nell'incarico attuale, più `lifecycle/triage.json`. Un file di
  pianificazione finisce dove Lei lo reindirizza; lo esamini prima di registrarlo con
  `schtasks`, `systemctl` o `launchctl`.
- **Tier:** il confronto in sé non ne richiede alcuno (legge due cartelle). Una riesecuzione
  pianificata è una valutazione Tier 1. I ricontrolli con credenziali sono Tier 2 e vengono
  eseguiti da una persona dall'interfaccia grafica, con chiavi host approvate e un accesso che
  l'utente inserisce lì, mai in chat.
- **Verificare il risultato:** la console stampa un riepilogo di una riga (`Fixed`,
  `NotRetested`, `New`, `Persistent`). Ogni elemento "fixed" ha un nuovo test superato in
  `assets/correlation-coverage.json` dell'esecuzione attuale; la sezione delle note elenca ogni
  input che non è stato possibile leggere.
- **Limite noto:** la tendenza della maturità legge `report/maturity.json`, che l'attuale
  generatore del report non scrive, quindi il lato attuale mostra "n/a" e la console indica
  "maturity not compared". Citi invece la maturità da `report/report-model.json`
  (`maturity_scorecard`) di ciascun incarico e dica che la linea di tendenza non è ancora
  automatizzata.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `gui.deliv_baseline` | Baseline Diff & Validation | Diff baseline & validazione |
<!-- labels:end -->