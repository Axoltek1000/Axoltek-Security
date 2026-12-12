<!-- translation: lang=it source=plugins/resilience-and-response/skills/incident-response-readiness/SKILL.md source-sha256=42b12bfbb9c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Preparazione alla risposta agli incidenti (Incident Response Readiness)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Un incidente non è il momento per scoprire che il piano è superato e che nessuno sa chi
chiamare. Questa skill valuta se l'organizzazione potrebbe davvero gestire un incidente
dall'inizio alla fine (rilevarlo, decidere, contenerlo, ripristinare e imparare) rispetto al
ciclo di vita NIST SP 800-61: preparazione; rilevamento e analisi; contenimento, eradicazione e
ripristino; attività successive all'incidente.

**Prerequisiti:** il controllo del perimetro è superato; la documentazione di risposta agli
incidenti nel perimetro, i contratti SOC/MDR e gli strumenti di gestione dei casi/DFIR sono
indicati in `engagement/scope.md`; si opera nel rispetto di `safety-ruleset`. Esaminare piani,
playbook, contratti e record delle esercitazioni è Tier 1 (sola lettura, autonomo). Qualsiasi
threat hunting dal vivo o raccolta DFIR in produzione è intrusiva, coordinata con il blue team,
e rientra nel Tier 2 (approvazione umana esplicita). Nessuna disattivazione di controlli,
nessuna distruzione di evidenze e nulla che simuli un incidente reale o un'azione distruttiva
(Vietato a ogni Tier).

## Valutare la preparazione

- **Piano e playbook.** Verificare che esista un piano di risposta agli incidenti, che sia
  aggiornato (rivisto entro un intervallo ragionevole) e supportato da playbook per scenario:
  ransomware, compromissione della posta aziendale, violazione dei dati, compromissione di un
  account cloud. Un piano che non indica passaggi concreti è un'aspirazione, non uno strumento
  operativo.
- **Ruoli ed escalation.** Chi è il responsabile dell'incidente? Turni di reperibilità, percorsi
  di escalation, contatti fuori banda e autorità decisionale (isolare, mettere offline i
  sistemi, notificare) sono definiti e raggiungibili? Verificare che le notifiche a ufficio
  legale, comunicazione, privacy e direzione siano integrate, compresi gli obblighi neozelandesi
  di notifica delle violazioni e di segnalazione.
- **Accordi SOC/MDR.** Se il monitoraggio è interno, gestito o ibrido; le ore di copertura; gli
  SLA di risposta; e il passaggio di consegne tra fornitore e organizzazione. Verificare che il
  contratto consenta le azioni che i playbook presuppongono.

## Valutare rilevamento, analisi e preparazione forense

- Verificare che il percorso dall'avviso all'incidente classificato funzioni: qui questa skill
  si appoggia a `detection-and-logging-coverage` per stabilire se il segnale necessario a
  rilevare l'incidente esista davvero.
- **Preparazione forense.** Le fonti di log, la conservazione e gli accessi necessari a
  un'indagine sono disponibili prima di un incidente? Esiste un processo documentato e solido
  di gestione delle evidenze e di catena di custodia, così che i risultati reggano a un esame
  accurato?
- Strumenti gestiti dal team, a titolo di esempio: Velociraptor (DFIR e hunting sugli
  endpoint), TheHive con Cortex (gestione dei casi e analisi degli osservabili; nota: TheHive 5
  è commerciale, Cortex è open source), Wazuh (SIEM/XDR aperto per telemetria di riferimento).
  Registrare strumento e versione; servono alla revisione e a hunting coordinati, non attaccano
  e non simulano un incidente.

## Valutare il ripristino e l'apprendimento dopo l'incidente

- Il ripristino si integra con `backup-and-ransomware-resilience`: il piano deve rimandare a
  procedure di ripristino testate, non limitarsi a presumere che i backup funzionino.
- **Cadenza delle esercitazioni tabletop.** Le esercitazioni si svolgono con cadenza regolare,
  coinvolgono i decisori oltre a chi risponde, e le lezioni apprese vengono seguite fino alla
  chiusura?
- Verificare che una vera fase post-incidente (lezioni apprese) riporti le correzioni in
  rilevamenti, playbook e controlli: il ciclo che trasforma un incidente in meno incidenti
  futuri.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema di `risk-scoring`: che
cosa, dove (riferimento mascherato a sistema/team/contratto), evidenza (estratto del piano,
record di un'esercitazione o nota di un hunting coordinato; mai output di un incidente
simulato), impatto sul business (rilevamento più lento, ripristino mal riuscito, obblighi non
rispettati), risoluzione e riferimenti ai framework: fase del ciclo di vita NIST SP 800-61; NIST
CSF 2.0 Respond e Recover; CIS Control 17 (Incident Response Management); NZISM; NZ PSR.
Eliminare i duplicati per causa principale e marcare gli elementi non verificati come
`candidate` (plausibile).

## Tutele

- Revisione per impostazione predefinita. Qui nulla simula un incidente reale, distribuisce un
  vero ransomware o compie azioni distruttive (Vietato a ogni Tier): la preparazione si giudica
  da documentazione, processi e revisione coordinata.
- Qualsiasi hunting dal vivo o raccolta DFIR in produzione è Tier 2, coordinato con il blue team
  e registrato in `activity-log.md`; trattare eventuali segreti o dati personali acquisiti
  secondo `safety-ruleset` (mascherare, non incollare mai).
- Abbinare a `detection-and-logging-coverage` per il lato rilevamento e a
  `backup-and-ransomware-resilience` per il ripristino; punteggio tramite `risk-scoring`,
  confronto tramite `maturity-benchmark` e report a `engagement-orchestrator`.

## Eseguirlo con Axoltek

La revisione della preparazione (piano, ruoli, contratto SOC/MDR, record delle esercitazioni) è
**solo metodologia**: leggere i documenti e registrare i rilievi. Axoltek aggiunge quattro
strumenti di supporto che trasformano il piano sulla carta in qualcosa di verificabile.
Ciascuno ha una propria skill con i dettagli: `containment-and-dfir`, `compromise-assessment`,
`deception-and-canary-tokens` e `alerting-and-approved-auto-response`.

**Percorso nell'interfaccia grafica.** Apra l'interfaccia grafica (`easy-gui.bat` su Windows,
`./easy-gui.sh` su Linux/macOS).

- **Avvisi e approvazioni** (`dev28.alert_title`, help id `rf.alerting`), un pannello nella
  scheda **Strumenti Wi-Fi, di rete e radio** (`dev28.card_title`, help id `rf.v28`). Prema
  **Aggiorna** per vedere se il servizio di avvisi è in esecuzione, quanti approvatori sono
  configurati e quali richieste di contenimento attendono due approvatori. La mancanza di un
  secondo approvatore è già di per sé un rilievo di preparazione.
- **04 · Deliverable & hub dirigenziale** (`gui.card_deliverables`, help id `deliverables`): in
  **Framework nel report** (`wiz.fw_title`, help id `frameworks`) scelga NIST CSF 2.0, CIS
  Controls v8 o NZISM per mappare i rilievi sulla risposta agli incidenti, e crei il
  **Pacchetto di evidenze per l'auditor** (`wiz.pack_title`, help id `auditorpack`) per le
  evidenze su piano ed esercitazioni. Solo mappatura, mai un verdetto di conformità.

Non esiste ancora una scheda dedicata alla risposta agli incidenti; per il resto usi la CLI
qui sotto.

**CLI.** Eseguire dalla cartella `tools` (la cartella dell'incarico si trova accanto):

| Attività | Comando |
|---|---|
| Pacchetto di preparazione forense e checklist di conservazione dei log | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Quali runbook di contenimento esistono (il piano li copre?) | `python -m axoltek.response runbooks` |
| Conteggi per la notifica delle violazioni per un'esercitazione tabletop | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| Gli avvisi sono configurati in modo sicuro? | `python -m axoltek.alerting status --engagement ../engagement` |
| Il registro di audit degli avvisi è integro? | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json` contiene solo date fornite da Lei, ad esempio
`{"aware_at": "2026-01-10T09:00:00Z"}`. L'output dei timer è un aiuto alla pianificazione
etichettato "verificare con un consulente legale"; non è una consulenza legale e non decide se
una violazione debba essere notificata. I modelli per ciascun regime sono in `docs/templates/`.

**Dove finiscono i risultati.** `engagement/response/dfir-triage-pack.json` e `.md` (l'elenco
degli artefatti Velociraptor e l'ordine di raccolta con i dati volatili per primi),
`engagement/response/log-retention-assessment.json` (controlli di conservazione a cui
rispondere), i Suoi rilievi in `engagement/findings/`, il report in `engagement/report/`.

**Tier.** Esaminare i documenti e generare il pacchetto DFIR, l'elenco dei runbook e i timer è
Tier 1: scrivono solo file nella cartella dell'incarico e non toccano alcun sistema. Eseguire un
hunting dal vivo o una raccolta Velociraptor in produzione è Tier 2, coordinato con il blue
team. Qualsiasi azione di contenimento è Tier 3 con due approvatori umani indicati per nome
(vedere `containment-and-dfir`). Non chieda mai all'utente in chat le password di SOC, EDR o
SIEM; la raccolta con credenziali usa solo la procedura guidata dell'interfaccia grafica
(`credentialed-host-collection`).

**Come verificare.** Apra `dfir-triage-pack.md` e confronti con esso il piano del cliente: è
davvero in grado di raccogliere ogni artefatto, e le risposte sulla conservazione dei log
soddisfano ciò che serve a un'indagine? Un controllo di conservazione che non ha potuto
confermare resta `candidate`, non confermato. `alerting verify` deve riportare `"ok": true`.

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
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->