<!-- translation: lang=it source=plugins/reporting-and-benchmark/skills/remediation-plans-and-change-tickets/SKILL.md source-sha256=2c7affae17b9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Piani di risoluzione e ticket di modifica (Remediation Plans and Change Tickets)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Trovare i problemi è metà del lavoro. Questa skill descrive come Axoltek trasforma i rilievi in
un piano e in richieste di modifica che il team IT può approvare. **Axoltek non applica mai una
correzione da solo.** Tutto ciò che si trova qui è un consiglio, un file che una persona deve
esaminare, oppure una richiesta che attende l'approvazione di una persona indicata per nome.

## I tre livelli

| Livello | Che cosa riceve l'utente | Chi agisce |
|---|---|---|
| **Tier 1, guidato** | Passaggi in linguaggio semplice ("aprire Impostazioni, attivare ...") in ordine di priorità | L'utente, a mano |
| **Tier 2, assistito** | Un comando fisso dal catalogo firmato, con verifica preliminare, prova a vuoto, verifica finale e rollback, mostrato per la revisione | Una persona approva, poi lo esegue il percorso con supervisione umana |
| **Tier 3** | Come il Tier 2, più il riferimento a un ticket di modifica e l'approvazione del CISO | Comitato per le modifiche |

Regole applicate dallo strumento:

- **I comandi provengono solo dal catalogo** (`data/remediation-commands.json`), mai da un
  modello di IA. Un modello locale può solo riformulare i passaggi Tier 1, e solo quando è
  impostato `AXOLTEK_REMEDIATION_LLM=1` ed è in esecuzione un Ollama locale.
- **Il catalogo deve essere firmato.** Se non è firmato o la verifica della firma fallisce,
  l'esecuzione Tier 2 viene rifiutata e viene offerta solo la guida Tier 1.
- **L'approvazione è vincolata al comando esatto.** Ogni richiesta conserva lo SHA-256
  dell'elenco esatto di argomenti, del rollback e del catalogo. Se uno di questi cambia dopo
  l'approvazione, il comando non viene eseguito.
- **Gli asset da non toccare mai in automatico** (domain controller, server di backup,
  hypervisor, OT) vengono sempre portati al Tier 3 ed esclusi da ogni automazione.
- **Solo persone indicate per nome.** Richieste e approvazioni richiedono un nome reale; i
  segnaposto come "admin" vengono rifiutati. L'approvatore deve confermare di aver esaminato il
  comando e il suo rollback.

## Ticket di modifica (solo per revisione)

Per ogni elemento di risoluzione viene creato un ticket con: riepilogo, gravità, indicatore KEV
(KEV lo trasforma in modifica d'emergenza), CVE, asset, scadenza secondo lo SLA, la voce del
catalogo e il suo SHA-256 degli argomenti, piano di implementazione, piano di test, piano di
rollback e campi vuoti per gli approvatori (richiedente, approvatore tecnico, approvatore della
modifica; più CISO e riferimento al ticket di modifica per il Tier 3). Ogni ticket riporta il
banner **REVIEW-BEFORE-RUN**.

L'output è in CSV (per l'importazione massiva) e JSON per **Jira**, **ServiceNow** o
**TheHive**. Axoltek non contatta mai questi sistemi; l'utente importa il file con i propri
strumenti. Le celle sono protette contro l'iniezione di formule nei fogli di calcolo.

## Esportazioni di configurazione (solo per revisione)

A partire dagli elementi basati sul catalogo, Axoltek può anche scrivere: un playbook
**Ansible** (rifiuta di essere eseguito finché, dopo la revisione, non viene passato
`-e axoltek_review_ack=true`), una baseline di registro **GPO / Intune** (testo `.reg` e JSON),
definizioni di **Azure Policy** (prima audit, poi deny), una **AWS SCP** e un elenco di
approvazioni **WSUS**. Nulla viene inviato o applicato.

## Eseguirlo con Axoltek

- **Interfaccia grafica:** dopo un'esecuzione (`gui.btn_run`; help id `run.controls`), apra
  `gui.deliv_remediation` "Piano di risoluzione (Tier 1 e 2)" nella scheda
  `gui.card_deliverables` (help id `deliverables`). Le esportazioni di ticket e configurazioni e
  le richieste di approvazione Tier 2 non hanno ancora un pulsante nell'interfaccia grafica (il
  server locale dell'interfaccia grafica ha gli endpoint `/api/remediation/catalogue`,
  `/api/remediation/approval-request` e `/api/remediation/approve`, richiamabili da altri
  strumenti).
- **CLI** (PowerShell, dalla radice del repository, dopo `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the remediation plan together with the report
  python -m axoltek.report.cli render ./engagement
  # Inspect the command catalogue
  python -m axoltek.remediation list
  python -m axoltek.remediation validate
  # Is Tier 2 allowed? Prints the signature status; exit code 1 means Tier 1 only
  python -m axoltek.remediation verify --engagement ./engagement
  ```

  Per esportare i ticket di modifica, scriva gli elementi desiderati come elenco JSON (ciascuno con `id`, `title`, `asset`, `asset_os`, `entry_id`, `params`, `severity`, `kev`, `cve`, `finding_id`), poi esegua il comando `tickets`. Scrive solo due file da rivedere (`tickets-<system>.csv` e `tickets-<system>.json`) e non contatta mai Jira, ServiceNow o TheHive:

  ```powershell
  # Review-only change tickets: writes tickets-jira.csv and tickets-jira.json, sends nothing
  python -m axoltek.remediation tickets --items ./items.json --system jira --out-dir ./engagement/report
  ```

  Per precompilare i campi degli approvatori, aggiunga `--approvers ./approvers.json` (un oggetto JSON con `requester`, `technical_approver`, `change_approver`, `ciso_approver` e `change_ticket_ref`). Senza questa opzione restano vuoti e li compilano le persone.

  Per gli altri sistemi usi `servicenow` o `thehive` al posto di `jira`. Le esportazioni di
  configurazione si trovano in `axoltek.remediation.exporters` (`export_ansible`,
  `export_gpo_baseline`, `export_azure_policy`, `export_aws_scp`, `export_wsus`).
- **Dove finiscono i risultati:** `report/remediation-report.html` (piano), script per
  rilievo solo per revisione in `assets/remediation/`, richieste e approvazioni Tier 2 in
  `approvals.json`, e ogni file di ticket o esportazione dove Lei lo scrive (lo tenga sotto
  `report/`).
- **Tier:** leggere il piano e creare i ticket non richiede alcun tier. Eseguire una correzione
  assistita è Tier 2 (Tier 3 per gli asset da non toccare mai in automatico) e richiede sempre
  un'approvazione nominativa entro la finestra autorizzata.
- **Verificare il risultato:** ogni riga di ticket inizia con `REVIEW-BEFORE-RUN`;
  `python -m axoltek.remediation verify` indica se il Tier 2 è consentito; nessuna richiesta in
  `approvals.json` risulta approvata a meno che una persona indicata per nome non l'abbia
  approvata; dopo una correzione, riesegua la valutazione e verifichi che il rilievo sia passato
  a `retest_passed` (vedere `posture-drift-monitoring`).

## Regole

- Non incollare mai un comando generato in un terminale al posto dell'utente e non suggerire
  mai di aggirare il banner di revisione o la conferma di Ansible.
- Includere sempre il rollback. Una correzione senza un modo testato per tornare indietro non è
  pronta.
- Non promettere che una correzione chiuda un rilievo finché un nuovo test non lo dimostra.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Piano di risoluzione (Tier 1 e 2) |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
<!-- labels:end -->