<!-- translation: lang=it source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Benchmark di maturità (Maturity Benchmark)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Un elenco di rilievi dice che cosa non funziona. Un benchmark dice alla direzione **dove si
colloca l'organizzazione rispetto a uno standard riconosciuto e che cosa serve per colmare il
divario**: ciò su cui un dirigente può agire e che può seguire nel tempo.

## Framework di riferimento

Usare i framework pertinenti per l'organizzazione. Per un ente pubblico neozelandese,
partire dai primi due:

- **NZISM** (NZ Information Security Manual): la base dei controlli di sicurezza delle
  informazioni per la pubblica amministrazione neozelandese.
- **NZ PSR** (Protective Security Requirements): mandato su governance, personale, sicurezza
  fisica e delle informazioni.
- **CIS Controls v8**: 18 controlli, utili per una base tecnica concreta e prioritizzata
  (Implementation Groups IG1–IG3).
- **ASD Essential Eight**: otto mitigazioni con un modello di maturità 0–3; una scheda di
  valutazione eccellente, diretta e comprensibile per il consiglio di amministrazione (patch,
  MFA, controllo delle applicazioni, limitazione dei privilegi amministrativi, hardening di
  macro/Office, backup).
- **NIST CSF 2.0**: sei funzioni (Govern, Identify, Protect, Detect, Respond, Recover) per una
  narrazione a livello direzionale.

Mappare ogni rilievo su almeno un ID di controllo dei framework in uso (registrarlo in
`framework_refs` del rilievo). Conta anche l'assenza: un controllo richiesto dallo standard di
cui non si è trovata alcuna evidenza è a sua volta una lacuna.

### Viste delle lacune per framework (indicatori di allineamento, non certificazione)

Oltre al punteggio di maturità per dominio, Axoltek può mappare rilievi e risultati dei
controlli sui controlli di un framework e mostrare una **vista delle lacune** per ciascuno. Le
chiavi esatte dei framework sono:

| Chiave | Framework |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022 (Allegato A più clausole 4-10) |
| `SOC2-TSC` | SOC 2 Trust Services Criteria |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0 (anche lo "hub" attraverso cui si collegano gli altri framework) |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 (i principi sulla privacy sono stati spostati qui da `NZISM-NZPA`) |
| `GDPR` | GDPR dell'UE |
| `MX-LFPDPPP-2025` | Messico LFPDPPP 2025 |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA Security Rule |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | NZ Protective Security Requirements |

Ogni riga di controllo riceve esattamente uno stato. Li spieghi all'utente con parole semplici:

- **Lacuna osservata** (Gap observed): un rilievo o un controllo non superato riguarda
  direttamente questo controllo.
- **Nessuna lacuna osservata nel perimetro testato** (No gap observed in tested scope): i
  controlli mappati sono stati eseguiti e superati. Non significa che il controllo sia
  "soddisfatto" per l'intera organizzazione.
- **Solo evidenza tecnica** (Technical evidence only): una parte del controllo è testabile e
  quella parte è stata superata. Il resto richiede persone, policy o documentazione.
- **Nessun rilievo registrato (copertura sconosciuta)** (No finding recorded (coverage
  unknown)): i controlli sono mappati, ma non c'è traccia della loro esecuzione.
- **Non valutato** (Not assessed): nulla in questa esecuzione lo ha testato.
- **Fuori dalla scansione tecnica, l'organizzazione deve fornire evidenze** (Outside technical
  scan, organisation to evidence): uno scanner non può testarlo (ad esempio una policy o una
  serratura fisica).
- **Non valutato: nessun host nel perimetro è contrassegnato come ambiente dei dati dei
  titolari di carta** (Not evaluated: no in-scope host is tagged as cardholder data
  environment) (solo PCI): nessun host nel perimetro è contrassegnato come parte dell'ambiente
  dei dati dei titolari di carta (`scope.json` `reporting.cde`).

Regole di onestà che lo strumento applica e che deve rispettare anche nelle Sue parole:

- Solo un'evidenza **diretta** determina uno stato. Le righe "Possibilmente correlato (tramite
  l'hub NIST CSF)" sono mostrate come contesto e non cambiano mai uno stato.
- **Non esiste una percentuale di conformità.** L'unico numero è la *copertura tecnica*: la
  quota di controlli tecnicamente testabili che sono stati effettivamente testati.
- Non scriva mai "conforme", "certificato", "attestazione", "report SOC 2", "scansione ASV" o
  "SoA". Una vista delle lacune è un indicatore di allineamento, non un audit, una
  certificazione o un verdetto di conformità. Le viste PCI dichiarano inoltre di non essere una
  scansione ASV né una valutazione QSA.
- I titoli dei controlli e i testi delle regole oggi sono dati in inglese. I titoli tradotti
  sono previsti per ogni controllo nei file di dati; fino ad allora il report mostra il titolo
  in inglese accanto all'interfaccia tradotta.

## Punteggio di maturità per dominio

Valutare ogni dominio su una scala semplice e difendibile da 0 a 5 (o riutilizzare la scala
0–3 di Essential Eight dove si adatta). Inserire la griglia di valutazione nel report, così i
punteggi sono riproducibili:

| Livello | Significato |
|---|---|
| 0 | Assente: controllo non presente. |
| 1 | Iniziale: occasionale, incoerente, non documentato. |
| 2 | In sviluppo: distribuito in parte, restano lacune. |
| 3 | Definito: implementato e documentato nella maggior parte dell'ambiente. |
| 4 | Gestito: applicato in modo coerente, misurato, eccezioni tracciate. |
| 5 | Ottimizzato: migliorato continuamente, testato (ad es. red/purple team), automatizzato. |

Domini suggeriti: Identità e accessi, Rete e segmentazione, Gestione di vulnerabilità e patch,
Endpoint e dispositivi, Cloud e SaaS, Esposizione esterna e resilienza a DDoS/bot,
Registrazione/rilevamento e risposta, Backup e ripristino, Governance e policy. Ricavare il
punteggio di ogni dominio dai suoi rilievi (un Critical limita il dominio a un livello basso) e
dalle evidenze positive di controlli che funzionano.

## Output

1. **Scheda di valutazione**: una tabella dominio × livello attuale × livello obiettivo, più la
   riga Essential Eight 0–3 e la copertura CIS IG. È il benchmark che la direzione segue
   trimestre dopo trimestre.
2. **Principali lacune per raggiungere un livello enterprise**: gli interventi specifici e
   prioritizzati che alzano i domini più deboli, collegati ai rilievi che li dimostrano e a un
   controllo di framework. Formularli come "per portare Identità da 2→3, fare X, Y, Z".
3. **Come si presenta un buon risultato**: una breve descrizione dello stato obiettivo per ogni
   dominio debole, così il team conosce la destinazione e non solo il passo successivo.

## Regole

- Essere onesti sulla copertura: assegnare un punteggio solo ai domini effettivamente valutati
  nell'incarico; indicare gli altri come "non valutato", senza suggerire un punteggio che non si
  può sostenere.
- Un benchmark è un'istantanea: datarlo e registrare il perimetro che rappresenta, così la
  valutazione successiva è un confronto equo.
- Collegare ogni miglioramento raccomandato a un controllo e a un rilievo; evitare consigli
  generici che il team non può ricondurre alle evidenze.
- I risultati con credenziali (Tier 2, raccolti con un accesso WinRM o SSH) valgono come
  evidenza più solida delle deduzioni dai banner. Un rilievo contrassegnato *confirmed
  (credentialed)* può limitare un dominio; una corrispondenza *potential* (dal banner di
  versione) va descritta come "possibile" finché non viene confermata o esclusa.

## Eseguirlo con Axoltek

- **Interfaccia grafica:** la scheda di maturità fa parte di ogni report. Esegua la valutazione
  (`gui.btn_run`, "Avvia valutazione sicurezza"; help id `run.controls`), poi apra la scheda
  `gui.card_deliverables` ("04 · Deliverable & hub dirigenziale"; help id `deliverables`). Per
  scegliere quali framework ricevono una vista delle lacune, usi la sezione `wiz.fw_title`
  ("Framework nel report"; help id `frameworks`) nella stessa scheda, selezioni i framework,
  prema `wiz.fw_save` ("Salva la scelta dei framework") ed esegua o rigeneri il report. La
  scelta viene salvata in `scope.json` come `reporting.frameworks`. Una volta firmato il
  perimetro, l'interfaccia grafica non lo modifica più; scelga i framework prima della firma,
  oppure passi `--frameworks` dalla riga di comando.
- **CLI** (PowerShell, dalla radice del repository, dopo `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  Una chiave di framework sconosciuta interrompe il comando con codice di uscita 2 e indica la
  chiave.
- **Dove finiscono i risultati:** `report/posture-report.html` e `.md` (scheda di valutazione,
  riga Essential Eight, una vista delle lacune per framework) e `report/report-model.json`
  (`maturity_scorecard`, `gap_views`, `selected_frameworks`).
- **Tier:** nessuno necessario. Il calcolo dei punteggi legge solo file già presenti nella
  cartella dell'incarico e non contatta mai un obiettivo.
- **Verificare il risultato:** apra `report/report-model.json` e verifichi che i domini non
  testati nell'esecuzione abbiano punteggio nullo ("Non valutato"), che ogni vista delle lacune
  riporti l'etichetta "Indicatore di allineamento, non certificazione" e che
  `selected_frameworks` elenchi ciò che ha richiesto.
- **Limite noto:** `tools/Compare-Engagement.ps1` legge ancora la maturità da
  `report/maturity.json`, che l'attuale generatore del report non scrive. Finché non viene
  corretto, la riga di maturità trimestre su trimestre in un confronto mostra "n/a"; citi
  invece la maturità da `report/report-model.json`.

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
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `wiz.fw_save` | Save framework choice | Salva la scelta dei framework |
<!-- labels:end -->