<!-- translation: lang=it source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Valutazione del rischio (Risk Scoring)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

La coerenza è tutto: la stessa debolezza deve ricevere la stessa valutazione, qualunque sia il
flusso di lavoro o la sessione che l'ha trovata. Valutare ogni rilievo allo stesso modo e
registrarlo con lo stesso schema, così il report finale ordina un unico elenco confrontabile.

## Come valutare: gravità tecnica × contesto di business

**1. Gravità tecnica (partire da CVSS).** Valutare la vulnerabilità con **una sola** versione
di CVSS per incarico e registrare quale. Usare CVSS v3.1 come impostazione predefinita (la
maggior parte dei bollettini dei fornitori e dei dati NVD la pubblica ancora); usare la v4.0
solo se l'intero incarico usa la v4.0. Non mescolare mai versioni nello stesso registro, perché
lo stesso vettore dà numeri diversi. Regole:

- Registrare la **stringa del vettore** e `cvss_version`; il punteggio si calcola dal vettore
  con il calcolatore ufficiale di FIRST (o con codice che lo riproduce), mai digitato a mano o
  dedotto da una parola di gravità.
- Dove esiste un vettore del fornitore o di NVD per la CVE, usarlo e citarne la fonte.
  Altrimenti scrivere il proprio vettore e spiegare ogni metrica su cui si hanno dubbi.
- Se non si può costruire un vettore (ad es. una lacuna di configurazione o di processo),
  scrivere `cvss: n/a (not scored)` e `cvss_version: n/a` e valutare il rilievo con le
  definizioni del passo 3. Non usare 5.0 come valore predefinito.

Il punteggio base fornisce una fascia di partenza difendibile:

| CVSS base | Fascia di partenza |
|---|---|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| 0.1–3.9 | Low |

**2. Adeguare al contesto di business** (salire o scendere di una fascia, motivandolo nel
rilievo):

- **Esposizione**: esposto su internet o raggiungibile da qualsiasi dipendente → su; isolato in
  una VLAN di gestione segmentata raggiungibile da pochi → giù.
- **Sensibilità di dati / funzioni**: riguarda dati personali, sistemi finanziari, dati
  ufficiali su terreni/registri o un sistema di rilevanza nazionale → su.
- **Sfruttabilità attuale**: esiste un exploit pubblico, non serve autenticazione, è nel
  catalogo CISA Known Exploited Vulnerabilities (KEV) o la sua probabilità EPSS è alta → su.
  Registrare lo stato KEV, il punteggio/percentile EPSS e la data dello snapshot (vedere
  `threat-intel-and-vuln-prioritisation`); la threat intelligence invecchia.
- **Controlli compensativi**: realmente mitigato da segmentazione, MFA, WAF, brokering
  zero-trust Zscaler, EDR, monitoraggio in grado di rilevarlo → giù (indicare il controllo e come
  si è verificato che si applichi davvero).
- **Concatenamento nei percorsi di attacco**: un Medium che fa da perno in un percorso di
  attacco Critical viene riportato con la gravità del percorso, con riferimento incrociato.

**3. Verifica di coerenza rispetto alle definizioni:**

- **Critical**: sfruttabile banalmente, impatto elevato, probabile compromissione di
  dominio/tenant/dati; correggere subito (modifica d'emergenza).
- **High**: grave, sfruttabile con uno sforzo o condizioni modesti; correggere in pochi giorni.
- **Medium**: debolezza reale, richiede una catena o delle condizioni; correggere in qualche
  settimana.
- **Low**: minore / difesa in profondità / hardening; correggere quando se ne presenta
  l'occasione.
- **Info**: nessun rischio diretto; annotato per conoscenza.

**4. Decidere la risposta con una logica in stile SSVC** (per i rilievi basati su CVE):
combinare stato di sfruttamento (attivo / PoC / nessuno), esposizione e impatto sulla missione
in una `ssvc_decision` di **Act**, **Attend**, **Track\*** o **Track** (scrivere `not assessed`
se non è stata presa). La decisione guida i tempi di risoluzione; la fascia di gravità guida
l'ordinamento. I rilievi più vecchi che usano la chiave `ssvc` vengono ancora letti da
`build-report.ps1` (alias storico); nei nuovi rilievi scrivere `ssvc_decision`.

Ogni gravità finale diversa dalla fascia di partenza CVSS richiede una motivazione scritta che
indichi il fattore di contesto di business che l'ha spostata. Inserirla in
`severity_rationale` (una riga), che il report mostra accanto al contesto di rischio.

## Schema del rilievo (un file per rilievo in `engagement/findings/`)

È lo stesso contratto di `tools/templates/finding.template.md`, che
`tools/ConvertTo-Findings.ps1` scrive e `tools/build-report.ps1` mostra. Usare esattamente
questi nomi di chiave; una chiave che il report non conosce non viene mostrata. Ogni valore
resta su una sola riga. Chiavi e valori ammessi restano in inglese.

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

### Confermato e potenziale (controlli con credenziali)

Quanto siamo certi che una debolezza esista è una questione distinta da quanto sia grave.
Mantenere entrambe le informazioni:

- **potential**: corrispondenza da un banner di versione visto in rete (`nvd-banner`). Le
  retroportazioni e le patch dei fornitori ingannano spesso i banner, quindi va considerato
  "possibile".
- **likely (credentialed version)**: la versione esatta installata è stata letta con un
  accesso, ma i dati del bollettino non hanno potuto dirlo con certezza.
- **confirmed (credentialed)**: una fonte autorevole (dati di aggiornamento Microsoft,
  bollettini sui pacchetti della distribuzione tramite OSV, endoflife.date o una regola di
  hardening) e la versione installata concordano.

La raccolta con credenziali (WinRM o SSH con un accesso) è **Tier 2**. Richiede
l'autorizzazione firmata, una chiave host SSH approvata nell'interfaccia grafica prima del primo
contatto e un accesso che l'utente inserisce solo nell'interfaccia grafica o in variabili
d'ambiente sul proprio computer (Linux usa chiavi SSH, mai password). Non chieda mai all'utente
una password, una chiave o un token in chat.

Quando un controllo con credenziali conferma un rilievo potenziale, il report li unisce in un
unico rilievo. Quando dati autorevoli mostrano che la correzione è già installata, il rilievo
potenziale viene escluso ed elencato a parte con la fonte e la data dei dati. Non aumenti la
gravità perché un rilievo è diventato confermato e non la riduca perché è solo potenziale: la
confidenza cambia la formulazione e l'urgenza del nuovo test, non il vettore CVSS.

Una correzione di pacchetto mancante **senza ancora una correzione del fornitore** è comunque
un rilievo (valutarlo in base alla sua CVE peggiore; la risoluzione consiste in mitigazione e
monitoraggio).

### Aggiornamento dei feed

KEV, EPSS, dati di aggiornamento Microsoft, bollettini OSV ed endoflife.date sono snapshot.
Scrivere sempre la data dello snapshot in `kev` ed `epss` e indicare quanto erano vecchi i dati
quando il report è stato generato. Uno stato KEV ricavato da dati vecchi di più di qualche
giorno può essere errato: aggiornare i dati prima di fare affidamento su "no (not in KEV)".

## Regole

- Mantenere onesto lo stato. **candidate** = segnale grezzo di uno strumento o euristica in
  attesa della convalida di un analista; **validated** = osservazione deterministica in sola
  lettura; **confirmed** = un analista lo ha confermato e ha descritto il percorso di
  sfruttamento/osservazione. L'automazione scrive solo `candidate` o `validated`; solo un
  analista scrive `confirmed`. Non promuovere mai un rilievo per aumentarne la gravità. I
  risultati automatici degli scanner, le euristiche e tutto ciò che le evidenze indicano come
  "non confermato" partono come `candidate`. I dati sintetici / demo (`synthetic: true`) non
  sono mai un rilievo in un report reale.
- Ogni Critical/High richiede evidenze e una risoluzione concreta, pronta per il responsabile:
  un rilievo su cui il team non può agire è solo mezzo rilievo.
- Eliminare i duplicati: la stessa causa principale su 40 host è un unico rilievo con un
  conteggio degli interessati, non 40 rilievi. Mantenere elencato ogni asset interessato (o
  conteggiato con un rimando all'elenco completo), così l'eliminazione dei duplicati non
  nasconde mai un host alla risoluzione.

## Eseguirlo con Axoltek

- **Interfaccia grafica:** il calcolo dei punteggi avviene automaticamente durante
  un'esecuzione (`gui.btn_run`, "Avvia valutazione sicurezza"; help id `run.controls`).
  Mantenga aggiornati i dati sulle vulnerabilità nella sezione `wiz.cw_vuln_title` "Dati sulle
  vulnerabilità su questo computer" (help id `vulndata`). I risultati con credenziali compaiono
  in `wiz.cw_res_title` "Risultati con credenziali" (help id `cred.results`). Legga l'elenco con
  punteggi nella scheda `gui.card_deliverables` (help id `deliverables`).
- **CLI** (PowerShell, dalla radice del repository, dopo `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  Lo strumento CVSS stampa `(base score, severity, impact, exploitability)`, ad esempio
  `(9.8, 'Critical', 5.87, 3.89)`.
- **Dove finiscono i risultati:** i file dei rilievi in `findings/` (uno per rilievo), i fatti
  arricchiti in `report/report-model.json` (`in_cisa_kev`, `epss_score`, `epss_percentile`,
  `confidence_badge`, `disproved_findings`), e gli stati degli analisti, le scadenze SLA e i
  tempi di correzione in `lifecycle/triage.json`.
- **Tier:** il calcolo dei punteggi in sé non ne richiede alcuno (legge solo file). Le evidenze
  con credenziali alla base di un rilievo *confirmed* sono state raccolte al Tier 2.
- **Verificare il risultato:** ogni Critical/High in `report/report-model.json` ha evidenze e
  una risoluzione; `kev` ed `epss` riportano la data dello snapshot; nessun rilievo con
  `confidence: potential` è descritto come confermato; `lifecycle.store metrics` mostra il
  numero di elementi scaduti che si aspetta.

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
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Dati sulle vulnerabilità su questo computer |
| `help.vulndata.title` | Vulnerability data | Dati sulle vulnerabilità |
| `wiz.cw_res_title` | Credentialed results | Risultati con credenziali |
| `help.cred.results.title` | Credentialed results | Risultati con credenziali |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
<!-- labels:end -->