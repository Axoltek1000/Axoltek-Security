<!-- translation: lang=it source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Emulazione dell'avversario e mappatura degli attacchi (Adversary Emulation and Attack Mapping)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Un controllo vale quanto il suo comportamento di fronte a una tecnica reale. Questa skill di
purple team esegue emulazioni concordate e non distruttive di comportamenti noti degli
avversari, così il blue team può dimostrare, tecnica per tecnica, che la telemetria viene
raccolta e le rilevazioni scattano. Offre inoltre all'intero incarico un linguaggio comune,
mappando i rilievi su MITRE ATT&CK.

**Prerequisiti:** il controllo del perimetro è superato, e in `engagement/scope.md` sono
registrati un elenco di tecniche concordato, gli host/segmenti nel perimetro e un referente
del blue team; si opera nel rispetto di `safety-ruleset`. Mappare i rilievi su ATT&CK a
tavolino è Tier 1. **Ogni esecuzione di emulazione è Tier 2**: approvazione umana esplicita
per ogni esecuzione, un elenco di tecniche concordato, blue team informato, esecuzione in
laboratorio o su un obiettivo delimitato con cura, solo atomic non distruttivi e pulizia
finale. Ransomware, wiper, impatto reale sui dati, esfiltrazione di credenziali e
persistenza lasciata sul sistema sono Vietati a ogni Tier: si tratta di validare rilevazione
e risposta, mai di un attacco reale.

## Pianificare l'emulazione

- Selezionare le tecniche da un profilo basato sulle minacce (ciò che colpisce davvero la
  pubblica amministrazione neozelandese), non dall'intera matrice. Concordare prima per
  iscritto ogni tecnica ATT&CK.
- Confermare il raggio d'impatto: preferire un laboratorio o un obiettivo non di produzione
  esplicitamente nel perimetro; individuare ripristino e pulizia per ogni passo prima di
  eseguire qualsiasi cosa.
- Informare il perimetro del blue team (deve sapere che è in corso un'esercitazione
  autorizzata, anche in un'esercitazione "testare la risposta" in cui i singoli allarmi non
  vengono preannunciati).

## Eseguire emulazioni controllate e non distruttive

- Strumenti indicativi, eseguiti dal team: MITRE CALDERA (emulazione orchestrata e
  registrata) e Atomic Red Team tramite Invoke-Atomic (atomic piccoli, verificabili, per
  singola tecnica). Registrare strumento e versione e gli ID esatti delle tecniche eseguite.
- Eseguire solo atomic non distruttivi; leggere ciascuno prima di eseguirlo e saltare quelli
  che danneggiano dati, degradano il servizio o lasciano persistenza.
- Nota: i kit offensivi datati come PowerSploit sono archiviati e non più mantenuti;
  preferire framework di emulazione controllati e mantenuti, con routine di pulizia.
- Ripulire gli artefatti dopo ogni esecuzione e confermare che l'obiettivo sia tornato alla
  configurazione di riferimento.

## Validare la rilevazione e mappare i risultati

- Per ogni tecnica, lavorare con `detection-and-logging-coverage` per confermare che la
  fonte di log l'abbia registrata e che la rilevazione sia scattata e sia stata gestita:
  questo è il vero obiettivo.
- Mappare sia gli esiti dell'emulazione sia tutti gli altri rilievi dell'incarico sulle
  tattiche e tecniche ATT&CK, così le lacune si esprimono come mappa di copertura e non come
  testo descrittivo.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema `risk-scoring`: quale
tecnica, dove (host/segmento mascherato, ID ATT&CK), evidenza (è stata registrata, ha
generato un allarme, tempo di rilevazione), impatto sul business, rimedio (aggiungere
telemetria, affinare la rilevazione, rafforzare il controllo) e riferimenti ai framework
(MITRE ATT&CK, NIST CSF 2.0 Detect e Respond, metodologia PTES / OSSTMM). Trattare
qualsiasi segreto raccolto secondo `safety-ruleset`.

## Eseguirla con Axoltek

Axoltek non esegue CALDERA o Atomic Red Team al posto Suo. Fornisce due piccoli controlli
di rilevazione integrati di Tier 3, un piano di replay composto da azioni innocue e
chiaramente etichettate, e un grafo d'attacco mappato su ATT&CK nel report. Axoltek tratta
questi controlli integrati come **Tier 3** (due approvatori diversi, un ticket di modifica e
un piano di rollback), un livello più rigoroso del Tier 2 che questa skill richiede per
un'emulazione eseguita dal team.

**Percorso nell'interfaccia grafica (avviare il pannello con `tools/easy-run.ps1 -Gui`):**

1. Scheda **«02 · Livello di esecuzione & governance»** (etichetta `gui.card_tier`, help
   `tier`): scegliere Tier 3.
2. **«Attività Tier-3 che approvi (nessuna è approvata per impostazione predefinita)»**
   (etichetta `gui.legend_t3`; l'help di entrambi gli elenchi di attività è `tier.tasks`):
   spuntare solo ciò che è stato concordato:
   - `T3-PURPLE-TELEMETRY-01`: un comando di ricognizione innocuo (`whoami /groups`) sul
     computer che esegue Axoltek, più una verifica che il logging locale e Defender/Sysmon
     siano attivi. Stampa un ID di correlazione per il SOC.
   - `T3-TELEMETRY-REPLAY-01`: scrive solo un **piano** di replay. Nulla viene eseguito al
     posto Suo.
3. **«Governance a doppia approvazione Tier-3 & registro di audit»** (etichetta
   `gui.tier3_heading`, help `tier.tier3`): due approvatori diversi, il ticket di modifica
   e il piano di rollback. Prima occorre anche modificare a mano `tier3Governance` in
   `scope.json`.
4. La scheda **«Strumenti di sicurezza»** (etichetta `gui.card_tools`, help `tools`) può
   installare MITRE CALDERA e Atomic Red Team. Sono proposti con un avviso di uso
   autorizzato; la loro esecuzione resta un passo svolto dal team secondo le regole di
   Tier 2 di questa skill.
5. Scheda **«04 · Deliverable & hub dirigenziale»** (etichetta `gui.card_deliverables`,
   help `deliverables`): il pannello HTML mostra il grafo d'attacco e gli ID ATT&CK di
   ogni rilievo.

**Riga di comando:**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

Le azioni di replay sono `test_account` (account etichettato con scadenza rigida di al
massimo 4 ore, mai aggiunto a un gruppo), `dns_canary` e `owned_endpoint` (solo nomi di
proprietà dell'organizzazione in `scope.inScopeDomains`) e `caller_identity` (al massimo 20
chiamate, a distanza di almeno 3 secondi). Per `verify-cleanup`, `--output` è il testo esatto
stampato dalla verifica successiva prevista dal piano; viene accettato solo quando quel testo
è `NOT FOUND`.

**Dove finiscono i risultati (cartella dell'incarico):**

- `replay/replay-plan-<run>.md` e `.json`: il piano da eseguire a mano durante la finestra.
- `replay/replay-results.json`: ID degli allarmi per azione e verifica della pulizia.
- `assets/tier23-validation-results.json`: i record delle attività Tier 3 e le attestazioni.
- `assets/attack-graph.json`: il grafo d'attacco costruito insieme al report.
- `report/`: i report generati.

**Come verificare il risultato (con onestà su ciò che è dimostrato):**

- Un record canary riporta `CANARY_EXECUTED_AWAITING_CONFIRMATION` finché non viene
  registrato l'esito del SOC. Solo un'attestazione lo trasforma in `TELEMETRY_VERIFIED`
  (l'allarme è scattato) o `GAP_CONFIRMED` (`-SiemNoAlert`). Un sensore locale attivo
  **non** prova che il SIEM abbia generato un allarme.
- L'attività di replay registra sempre `NOT_EXECUTED`, perché la esegue l'operatore.
- Eseguire `overdue` dopo ogni replay. Ogni esecuzione elencata lì ha un account di test
  scaduto senza una cancellazione verificata: ripulirlo prima di chiudere la finestra.

## Regole di sicurezza

- Nessuna emulazione senza approvazione Tier 2 per singola esecuzione, un elenco di tecniche
  concordato e un piano di pulizia collaudato. Fermarsi e ottenere una nuova conferma se
  l'esecuzione si discosta dall'elenco approvato.
- Non eseguire mai tecniche distruttive, ransomware/wiper reali, esfiltrazione di dati o
  persistenza che sopravviva all'esercitazione: dimostrare una lacuna non richiede danni.
- Restare sugli obiettivi nel perimetro; non spostarsi lateralmente per mostrare fin dove si
  arriva. Registrare ogni esecuzione in `activity-log.md`; segnalare i passi incerti tramite
  `engagement-orchestrator`.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di
questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente.
Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | Attività Tier-3 che approvi (nessuna è approvata per impostazione predefinita) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Governance a doppia approvazione Tier-3 & registro di audit |
| `gui.card_tools` | Security Tools | Strumenti di sicurezza |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
<!-- labels:end -->
