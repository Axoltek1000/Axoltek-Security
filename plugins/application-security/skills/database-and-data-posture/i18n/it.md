<!-- translation: lang=it source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Gestione della postura di sicurezza di database e dati (DSPM)

I database custodiscono il patrimonio più prezioso dell'azienda. Un solo nodo Redis o
Elasticsearch senza autenticazione, un listener SQL esposto su Internet o un account di
servizio con privilegi eccessivi e `xp_cmdshell` attivo permettono agli attaccanti di
aggirare i controlli a livello applicativo ed esfiltrare direttamente in blocco i dati di
clienti e finanziari.

**Prerequisiti:** `scope-and-authorization` superato e attività svolta secondo
`safety-ruleset`.

## Tier 1: rilevamento autonomo in sola lettura e revisione della configurazione

1. **Ricognizione di listener di rete ed esposizione:**
   - Individui le porte dei database raggiungibili nelle VLAN e nelle subnet cloud in ambito:
     MSSQL (`:1433`, `:1434`), PostgreSQL (`:5432`), MySQL/MariaDB (`:3306`), Oracle TNS
     (`:1521`), MongoDB (`:27017`), Redis (`:6379`), Memcached (`:11211`),
     Elasticsearch/OpenSearch (`:9200/:9300`), Cassandra (`:9042`), CouchDB (`:5984`) e
     ClickHouse (`:8123/:9000`).
   - Segnali qualsiasi listener di database raggiungibile da segmenti non attendibili (VLAN
     ospiti/IoT, postazioni utente generiche o Internet pubblico `0.0.0.0/0`) invece che solo
     da subnet del livello applicativo esplicitamente autorizzate.
2. **Cifratura a riposo e in transito:**
   - Verifichi che TLS 1.2/1.3 sia imposto sulle connessioni dei client (`encrypt=true` /
     `sslmode=verify-full`).
   - Controlli lo stato di Transparent Data Encryption (TDE) su SQL Server
     (`sys.dm_database_encryption_keys`), la cifratura dello storage RDS/Cloud SQL e si
     assicuri che i file di backup dei database (`.bak`, `.sql`, `.dump`) siano cifrati e
     separati dalle normali condivisioni di file.
3. **Igiene di identità, privilegi e funzioni pericolose:**
   - Verifichi l'uso condiviso di `sa`, `postgres`, `root` o `admin` da parte dei carichi di
     lavoro applicativi.
   - Su SQL Server, verifichi che `xp_cmdshell`, `Ole Automation Procedures`, `Ad Hoc
     Distributed Queries` e gli assembly `CLR` non attendibili siano disattivati, e verifichi
     i membri del ruolo `sysadmin` e i Linked Server.
   - Sui data warehouse cloud (Snowflake, BigQuery, Databricks, Redshift), verifichi che l'MFA
     sia imposta agli utenti umani, l'autenticazione con coppia di chiavi/OIDC per i service
     principal e la Row-Level Security (RLS) / Dynamic Data Masking sulle colonne con dati
     personali/PCI.

## Tier 2: validazione approvata dall'operatore

Richiede l'approvazione esplicita dell'operatore in `approvals.json`:
1. **Verifica di handshake senza autenticazione e con credenziali predefinite:**
   - Eseguire handshake di protocollo sicuri, in sola lettura e con un solo tentativo (ad es.
     Redis `INFO`, MongoDB `serverStatus`, metadati del cluster Elasticsearch) per confermare
     se l'accesso senza autenticazione è consentito. Non estrarre, modificare o campionare mai
     righe delle tabelle.

## Tier 3: revisione finale di hardening e telemetria DAM, fortemente limitata

Richiede l'approvazione congiunta di amministratore + CISO, la notifica al SOC e una finestra
di modifica:
1. **Verifica del Database Activity Monitoring (DAM) e degli allarmi SIEM:**
   - Eseguire una query canary innocua su una tabella honeypot sintetica designata o
     attivare un tentativo autorizzato e fallito di escalation dei privilegi (`EXECUTE AS`)
     per verificare che i log di audit del database / Defender for SQL / Guardium inoltrino in
     tempo reale al SOC allarmi di gravità elevata.

## Riferimenti ai framework

- **CIS Benchmarks:** CIS Microsoft SQL Server, CIS PostgreSQL, CIS MongoDB, CIS
  AWS/Azure/GCP Database Services
- **CIS Controls v8:** Control 3 (Data Protection: 3.3, 3.6, 3.10, 3.11), Control 4 (Secure
  Configuration), Control 6 (Access Control Management)
- **NIST CSF 2.0:** `PR.DS-01` (protezione dei dati a riposo), `PR.DS-02` (protezione dei dati
  in transito), `PR.AA-05` (privilegio minimo)
- **NZISM e ASD Essential Eight:** hardening dei database, protezione crittografica e
  privilegi amministrativi limitati

## Eseguirlo con Axoltek

**Tier:**
- Tier 1 (automatico): la normale valutazione trova le porte dei database aperte tramite il
  rilevamento di rete. Elenca inoltre i listener di database sul computer che esegue Axoltek
  e li salva in `assets/database-posture.json`.
- Tier 2 `T2-DB-HANDSHAKE-01`: controlla dallo scanner se le porte 1433, 5432 e 6379
  rispondono sull'obiettivo. Non effettua l'accesso.
- Tier 2 `T2-DB-RUNTIME-PRIV-01`: una revisione **con credenziali** e in sola lettura dei
  privilegi di runtime pericolosi (FILE/SUPER e `secure_file_priv`, `xp_cmdshell`, CLR,
  `sysadmin`, superuser, `pg_execute_server_program`, CREATE ANY DIRECTORY). Esegue solo
  query SELECT e SHOW, tramite il client `mysql`, `sqlcmd`, `psql` o `sqlplus` installato.
- `T3-DB-CANARY-01` (Tier 3) pianifica solo un honeytoken in `deception/` e resta
  `NOT_EXECUTED` finché l'operatore non registra il risultato del SOC.

I controlli su TDE, MFA dei warehouse e row-level security sono **solo metodologia**.

**Credenziali (Tier 2):** il titolare del database fornisce un account in sola lettura.
Descriva ogni connessione in `<engagement>/dbpriv/connections.json` (`name`, `engine` =
mysql/mssql/postgres/oracle, `host`, `port`, `user`, `passwordEnv`, facoltativo `appUsers`).
Il file contiene solo il **nome** di una variabile d'ambiente, mai la password. L'operatore
imposta quella variabile nel proprio terminale prima di avviare l'esecuzione, digitando
quanto segue così che la password non finisca mai nella cronologia della shell:
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`.
La variabile viene cancellata alla chiusura di quel terminale. Non metta mai la password in
uno script o in un profilo PowerShell. Non chieda mai all'utente di digitare o condividere
una password in questa chat e non ne metta mai una in un file o su una riga di comando.
Axoltek la passa al client tramite la variabile d'ambiente del client (o lo stdin per
sqlplus) e la rimuove dall'output salvato.

**Percorso nell'interfaccia grafica:** nella scheda "02 · Livello di esecuzione &
governance" (chiave dell'etichetta `gui.card_tier`, help id `tier`) scelga "Validazione
attiva controllata" (`gui.tier2_desc`), poi in "Attività Tier-2 che approvi (nessuna è
approvata per impostazione predefinita)" (`gui.legend_t2`, help id `tier.tasks`) spunti
`T2-DB-HANDSHAKE-01` e/o `T2-DB-RUNTIME-PRIV-01`. Prema "Avvia valutazione sicurezza"
(`gui.btn_run`, help id `run.controls`). La variabile d'ambiente della password deve essere
impostata nel terminale che avvia l'interfaccia grafica (`tools/easy-run.ps1 -Gui`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`.
Strumenti di supporto, da eseguire dalla cartella `tools`:
- `python -m axoltek.dbpriv queries --engine postgres --sql` mostra le query esatte in sola
  lettura, così il titolare del database può esaminarle prima.
- `python -m axoltek.dbpriv plan --engagement <engagement>` controlla `connections.json` e
  mostra come verrà richiamato ogni client, senza connettersi.
- `python -m axoltek.dbpriv report --engagement <engagement>` ricalcola il punteggio
  dell'output grezzo salvato.

**Dove finiscono i risultati:** output grezzo dei client e file di stato in `dbpriv/raw/`;
la revisione con punteggio in `findings/db-runtime-privileges.json`; i record Tier 2/3 in
`assets/tier23-validation-results.json`; il report in `report/posture-report.html`.

**Come verificare:** ogni controllo dei privilegi è `pass`, `fail` o `not_assessed`.
Un'attività `NOT_EXECUTED` con uno stato come `client_missing` o `password_env_missing` in
`dbpriv/raw/*.status` significa che quel database **non è stato valutato**. Dica all'utente
quale e perché. Una porta aperta rilevata da `T2-DB-HANDSHAKE-01` mostra che la porta è
raggiungibile, non che accetta accessi senza password.

Per associare i rilievi a ISO 27001, SOC 2, PCI DSS o a una legge sulla privacy, usi
"Framework nel report" (`wiz.fw_title`, help id `frameworks`) nella scheda "04 · Deliverable
& hub dirigenziale" (`gui.card_deliverables`, help id `deliverables`). Per un auditor,
costruisca il "Pacchetto di evidenze per l'auditor" (`wiz.pack_title`, help id
`auditorpack`) oppure esegua
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`
dalla cartella `tools`. La mappatura è un'indicazione; non la descriva mai come
certificazione o conformità.

---

**Lingua.** Risponda nella lingua dell'utente. Comandi, opzioni, nomi di file e nomi delle
skill restano in inglese. Il file `SKILL.md` in inglese fa fede.

## Etichette dell'interfaccia grafica

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels it (do not edit by hand) -->
| Key | English | Italiano |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Livello di esecuzione & governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Livello di esecuzione |
| `gui.tier2_desc` | Controlled Active Validation | Validazione attiva controllata |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Attività Tier-2 che approvi (nessuna è approvata per impostazione predefinita) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approvazione delle attività Tier 2 / Tier 3 |
| `gui.btn_run` | Run Security Assessment | Avvia valutazione sicurezza |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Avvia, Arresto di emergenza e Ricomincia da capo |
| `wiz.fw_title` | Frameworks in the report | Framework nel report |
| `help.frameworks.title` | Frameworks in the report | Framework nel report |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Deliverable & hub dirigenziale |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Deliverable (report) |
| `wiz.pack_title` | Findings pack for an auditor | Pacchetto dei rilievi per l'auditor |
| `help.auditorpack.title` | Auditor evidence pack | Pacchetto di evidenze per l'auditor |
<!-- labels:end -->
