<!-- translation: lang=it source=plugins/purple-team/skills/detection-and-logging-coverage/SKILL.md source-sha256=c1f18898290f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Copertura di rilevazione e logging (Detection and Logging Coverage)

> Traduzione automatica, in attesa di revisione da parte di un madrelingua. Fa fede il file `SKILL.md` in inglese. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese. Le etichette esatte dell'interfaccia grafica sono nella tabella «Etichette dell'interfaccia grafica» in fondo.

Prima o poi la prevenzione fallisce, quindi la vera domanda è se l'ambiente riesce a vedere l'attaccante una volta entrato. Questa skill misura la rilevazione con onestà: quali fonti di log esistono, quali mancano, se il SIEM/EDR le acquisisce davvero e genera allarmi, e quanta parte della matrice ATT&CK è coperta per davvero, non soltanto sulla carta della licenza.

**Prerequisiti:** il controllo del perimetro è superato, le fonti di log, i tenant SIEM/EDR e i repository di rilevazioni nel perimetro sono indicati in `engagement/scope.md`, e si opera nel rispetto di `safety-ruleset`. Esaminare la configurazione del logging, le pipeline e i contenuti di rilevazione è Tier 1 (sola lettura, autonomo). Generare telemetria reale per testare una rilevazione è intrusivo e spetta a `adversary-emulation-and-attack-mapping` con Tier 2 (approvazione umana esplicita). Mai disattivare il logging, mai cancellare log, mai azioni distruttive o di esfiltrazione (Vietato a ogni Tier).

## Inventariare le fonti di log e trovare le lacune

- Elencare le fonti per ambito: endpoint (EDR, Sysmon, PowerShell/script-block), Active Directory e identità (log di sicurezza dei DC, accessi/audit di Entra), cloud (audit del piano di controllo e del piano dati) e rete (firewall, DNS, proxy, NetFlow).
- Per ciascuna, confermare che sia attiva, inoltrata, analizzata (parsing) e conservata per un periodo utile. Una fonte che registra in locale ma non arriva mai al SIEM è un punto cieco.
- Segnalare le lacune classiche: nessun log della riga di comando/dei processi, logging di PowerShell disattivato, DNS e proxy non raccolti, audit trail del cloud disattivati o con conservazione breve.

## Valutare SIEM/EDR e la qualità delle regole di rilevazione

- Confermare che l'acquisizione arrivi davvero e sia interrogabile; controllare il parsing, in modo che i campi siano utilizzabili e non blocchi di testo grezzo. Un parsing difettoso vanifica in silenzio anche le buone regole.
- Esaminare copertura e qualità dei contenuti di rilevazione: le regole sono mappate su tecniche ATT&CK, calibrate contro i falsi positivi e inviano allarmi a una coda monitorata?
- Distinguere tra "esiste una regola" e "la regola scatterebbe e verrebbe gestita". L'affaticamento da allarmi e le code non monitorate sono rilievi a sé stanti.

## Valutare la copertura rispetto ad ATT&CK

- Costruire una mappa di copertura sulle tattiche/tecniche ATT&CK pertinenti all'ambiente, ponderando in base al comportamento probabile degli avversari anziché al semplice conteggio.
- Strumenti indicativi, eseguiti dal team: Sigma / sigma-cli (regole di rilevazione portabili e verificabili), MITRE ATT&CK Navigator (mappe di copertura), DeTT&CT (valutazione di fonti dati e rilevazioni), Wazuh (SIEM/XDR aperto per telemetria di riferimento). Registrare strumento e versione; servono alla revisione, non attaccano nulla.
- Abbinare a `adversary-emulation-and-attack-mapping`: emulare una tecnica, poi confermare qui se la fonte di log l'ha registrata e se la rilevazione è scattata.

## Registrare i rilievi

Scrivere ciascun rilievo in `engagement/findings/` secondo lo schema `risk-scoring`: cosa, dove (conteggi mascherati di fonti/host, tenant), evidenza (estratto di configurazione, punteggio di copertura, oppure ID dello strumento più la Sua nota), impatto sul business (cosa potrebbe fare un attaccante senza essere visto), rimedio (attivare la fonte, correggere inoltro/parsing, aggiungere o calibrare la rilevazione) e riferimenti ai framework (ID delle tecniche MITRE ATT&CK, NIST CSF 2.0 Detect, CIS Controls 8 "Audit Log Management" e 13 "Network Monitoring and Defense", registrazione e audit degli eventi secondo NZISM).

## Eseguirla con Axoltek

Axoltek aiuta in tre modi: quando genera il report scrive bozze di regole di rilevazione per ogni rilievo, dispone di un canary Tier 3 che verifica se un comando innocuo viene registrato e genera un allarme, e mappa i rilievi sui framework scelti. Non si collega al Suo SIEM o EDR e non distribuisce mai una regola.

**Percorso nell'interfaccia grafica (avviare il pannello con `tools/easy-run.ps1 -Gui`):**

1. Scheda **«04 · Deliverable & hub dirigenziale»** (etichetta `gui.card_deliverables`, help `deliverables`) → **«Report tecnico in Markdown»** (etichetta `gui.deliv_md`): include le regole di rilevazione Sigma e SIEM generate accanto ai rilievi.
2. **«Framework nel report»** (etichetta `wiz.fw_title`, help `frameworks`): scegliere i framework su cui mappare i rilievi. Mostra come i rilievi si collegano ai controlli. Non è una certificazione, né un audit, né un giudizio di conformità.
3. **«Pacchetto di evidenze per l'auditor»** (etichetta `wiz.pack_title`, help `auditorpack`): un file zip per il Suo auditor con perimetro, metodo, rilievi mappati e impronte delle evidenze a prova di manomissione.
4. Per verificare che il logging funzioni davvero da un capo all'altro, usare l'attività Tier 3 `T3-PURPLE-TELEMETRY-01` (scheda **«02 · Livello di esecuzione & governance»**, help `tier.tasks`). Quel passo spetta a `adversary-emulation-and-attack-mapping`.
5. La scheda **«Strumenti di sicurezza»** (etichetta `gui.card_tools`, help `tools`) può installare gli strumenti di revisione citati sopra (sigma-cli, ATT&CK Navigator, DeTT&CT, Wazuh).

**Riga di comando:**

```powershell
# Build the report; this also writes the detection rules and the attack graph
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Auditor evidence pack for the mapped findings
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

Il pacchetto di regole integrato Agentic Intrusion e il fingerprinting nei log degli scanner basati su IA sono trattati in `detection-as-code-and-sigma`.

**Dove finiscono i risultati (cartella dell'incarico):**

- `assets/detections/sigma/<finding-id>.yml`: una regola Sigma portabile per ogni rilievo.
- `assets/detections/sentinel/<finding-id>.kql` e `assets/detections/splunk/<finding-id>.spl`: la stessa regola come query Microsoft Sentinel e Splunk.
- `assets/remediation/`: script di correzione da rivedere prima dell'esecuzione (mai eseguiti automaticamente).
- `report/auditor-evidence-pack.zip`: il pacchetto per l'auditor (percorso predefinito).

**Tier:** generare report, regole e pacchetto è Tier 1 (nessun obiettivo viene toccato). In Axoltek, generare telemetria reale è Tier 3.

**Come verificare il risultato:**

- Contare i file in `assets/detections/sigma/`: dovrebbe essercene uno per ogni rilievo.
- Trattare ogni regola generata come una **bozza**. Leggerla, testarla in uno spazio di lavoro SIEM non di produzione e calibrarla prima che qualcuno la distribuisca. Una regola generata non prova che la copertura esista.
- Riportare la copertura solo per le regole che sono state distribuite, sono scattate in un test e hanno raggiunto una coda monitorata.

## Regole di sicurezza

- Sempre in sola lettura: esaminare configurazione e contenuti; durante la valutazione non disattivare mai il logging, non cancellare log e non modificare regole di rilevazione in produzione.
- Non esportare log grezzi all'esterno; lavorare sul posto o con campioni mascherati concordati, e trattare qualsiasi segreto raccolto secondo `safety-ruleset` (mascherare, mai incollare).
- Generare telemetria di test è Tier 2: passarla a `adversary-emulation-and-attack-mapping`. Registrare ogni azione in `activity-log.md`; segnalare i passi incerti tramite `engagement-orchestrator`.

**Lingua.** Se l'utente scrive in italiano, risponda in italiano, usando la formulazione di questo file e le etichette esatte dell'interfaccia grafica riportate nella tabella seguente. Comandi, opzioni, nomi di file e nomi delle skill restano in inglese.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `gui.deliv_md` | Technical Markdown Report | Report tecnico in Markdown |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `gui.card_tools` | Security Tools | Strumenti di sicurezza |
<!-- labels:end -->
