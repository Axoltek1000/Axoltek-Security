<!-- translation: lang=de source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Sicherheitslage von Datenbanken und Daten (DSPM)

> Maschinelle Übersetzung, muttersprachliche Prüfung ausstehend. Maßgeblich ist die englische `SKILL.md`. Befehle, Flags, Dateinamen und Skill-Namen bleiben auf Englisch.

Datenbanken enthalten die Kronjuwelen eines Unternehmens. Ein einziger nicht authentifizierter Redis- oder Elasticsearch-Knoten, ein aus dem Internet erreichbarer SQL-Listener oder ein überprivilegiertes Dienstkonto mit aktiviertem `xp_cmdshell` erlaubt es Angreifern, Kontrollen der Anwendungsebene zu umgehen und Kunden- und Finanzdatensätze in großem Umfang direkt abzuziehen.

**Voraussetzungen:** `scope-and-authorization` ist bestanden, und Sie arbeiten nach dem `safety-ruleset`.

## Tier 1 — Autonome, rein lesende Erkennung und Konfigurationsprüfung
1. **Erkennung von Netzwerk-Listenern und Erreichbarkeit:**
   - Ermitteln Sie erreichbare Datenbankports in VLANs und Cloud-Subnetzen im Geltungsbereich: MSSQL (`:1433`, `:1434`), PostgreSQL (`:5432`), MySQL/MariaDB (`:3306`), Oracle TNS (`:1521`), MongoDB (`:27017`), Redis (`:6379`), Memcached (`:11211`), Elasticsearch/OpenSearch (`:9200/:9300`), Cassandra (`:9042`), CouchDB (`:5984`) und ClickHouse (`:8123/:9000`).
   - Markieren Sie jeden Datenbank-Listener, der aus nicht vertrauenswürdigen Segmenten erreichbar ist (Gast-/IoT-VLANs, allgemeine Benutzerarbeitsplätze oder das öffentliche Internet `0.0.0.0/0`), statt nur aus streng freigegebenen Subnetzen der Anwendungsebene.
2. **Verschlüsselung im Ruhezustand und bei der Übertragung:**
   - Prüfen Sie, ob TLS 1.2/1.3 für Client-Verbindungen erzwungen wird (`encrypt=true` / `sslmode=verify-full`).
   - Prüfen Sie den Status von Transparent Data Encryption (TDE) auf SQL Server (`sys.dm_database_encryption_keys`) und die Speicherverschlüsselung von RDS/Cloud SQL, und stellen Sie sicher, dass Datenbank-Sicherungsdateien (`.bak`, `.sql`, `.dump`) verschlüsselt und von normalen Dateifreigaben getrennt sind.
3. **Hygiene bei Identitäten, Rechten und gefährlichen Funktionen:**
   - Prüfen Sie, ob Anwendungs-Workloads gemeinsam genutzte Konten wie `sa`, `postgres`, `root` oder `admin` verwenden.
   - Prüfen Sie auf SQL Server, dass `xp_cmdshell`, `Ole Automation Procedures`, `Ad Hoc Distributed Queries` und nicht vertrauenswürdige `CLR`-Assemblys deaktiviert sind, und prüfen Sie die Mitgliedschaft in der Rolle `sysadmin` sowie Verbindungsserver (Linked Servers).
   - Prüfen Sie bei Cloud-Data-Warehouses (Snowflake, BigQuery, Databricks, Redshift), ob MFA für menschliche Benutzer erzwungen wird, ob Dienstprinzipale per Schlüsselpaar/OIDC authentifiziert werden und ob Row-Level Security (RLS) / dynamische Datenmaskierung auf Spalten mit personenbezogenen oder Kartendaten (PII/PCI) aktiv ist.

## Tier 2 — Vom Bediener genehmigte Validierung
Erfordert die ausdrückliche Genehmigung des Bedieners in `approvals.json`:
1. **Handshake-Prüfung ohne Authentifizierung und mit Standard-Anmeldedaten:**
   - Führen Sie sichere, rein lesende Protokoll-Handshakes mit jeweils einem einzigen Versuch aus (z. B. Redis `INFO`, MongoDB `serverStatus`, Cluster-Metadaten von Elasticsearch), um zu bestätigen, ob nicht authentifizierter Zugriff erlaubt ist. Extrahieren, verändern oder entnehmen Sie niemals Tabellenzeilen.

## Tier 3 — Stark eingeschränkte abschließende Härtung und Prüfung der DAM-Telemetrie
Erfordert die doppelte Freigabe durch Admin + CISO, eine Benachrichtigung des SOC und ein Änderungsfenster:
1. **Prüfung von Database Activity Monitoring (DAM) und SIEM-Alarmen:**
   - Führen Sie eine harmlose Canary-Abfrage gegen eine dafür vorgesehene synthetische Honeypot-Tabelle aus oder lösen Sie einen autorisierten, fehlschlagenden Versuch der Rechteausweitung (`EXECUTE AS`) aus, um zu prüfen, dass Datenbank-Audit-Protokolle / Defender for SQL / Guardium Alarme hoher Schwere in Echtzeit an das SOC weiterleiten.

## Referenzen zu Rahmenwerken
- **CIS Benchmarks:** CIS Microsoft SQL Server, CIS PostgreSQL, CIS MongoDB, CIS AWS/Azure/GCP Database Services
- **CIS Controls v8:** Control 3 (Datenschutz — 3.3, 3.6, 3.10, 3.11), Control 4 (Sichere Konfiguration), Control 6 (Verwaltung der Zugriffskontrolle)
- **NIST CSF 2.0:** `PR.DS-01` (Schutz ruhender Daten), `PR.DS-02` (Schutz übertragener Daten), `PR.AA-05` (geringste Rechte)
- **NZISM & ASD Essential Eight:** Härtung von Datenbanken, kryptografischer Schutz und eingeschränkte Administratorrechte

## Mit Axoltek ausführen

**Tier:**
- Tier 1 (automatisch): Die normale Bewertung findet offene Datenbankports über die Netzwerkerkennung. Sie listet außerdem Datenbank-Listener auf dem Computer auf, auf dem Axoltek läuft, und speichert sie in `assets/database-posture.json`.
- Tier 2 `T2-DB-HANDSHAKE-01`: prüft vom Scanner aus, ob die Ports 1433, 5432 und 6379 auf dem Ziel antworten. Es meldet sich nicht an.
- Tier 2 `T2-DB-RUNTIME-PRIV-01`: eine rein lesende Prüfung **mit Anmeldung** auf gefährliche Laufzeitrechte (FILE/SUPER und `secure_file_priv`, `xp_cmdshell`, CLR, `sysadmin`, Superuser, `pg_execute_server_program`, CREATE ANY DIRECTORY). Sie führt nur SELECT- und SHOW-Abfragen aus, über den installierten Client `mysql`, `sqlcmd`, `psql` oder `sqlplus`.
- `T3-DB-CANARY-01` (Tier 3) plant nur ein Honeytoken in `deception/` und bleibt `NOT_EXECUTED`, bis der Bediener das Ergebnis des SOC festhält.

Prüfungen von TDE, MFA im Data Warehouse und Row-Level Security sind **nur Methodik**.

**Anmeldedaten (Tier 2):** Der Datenbankeigentümer stellt ein rein lesendes Konto bereit. Beschreiben Sie jede Verbindung in `<engagement>/dbpriv/connections.json` (`name`, `engine` = mysql/mssql/postgres/oracle, `host`, `port`, `user`, `passwordEnv`, optional `appUsers`). Die Datei enthält nur den **Namen** einer Umgebungsvariablen, niemals das Passwort. Der Bediener setzt diese Variable vor dem Start des Laufs in seinem eigenen Terminal und tippt dazu Folgendes, damit das Passwort nie im Shell-Verlauf landet:
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`.
Die Variable wird gelöscht, wenn dieses Terminal geschlossen wird. Setzen Sie das Passwort niemals in ein Skript oder ein PowerShell-Profil. Bitten Sie den Benutzer niemals, ein Passwort in diesen Chat zu tippen oder es zu teilen, und schreiben Sie es niemals in eine Datei oder eine Befehlszeile. Axoltek übergibt es dem Client über dessen Umgebungsvariable (oder über stdin bei sqlplus) und entfernt es aus der gespeicherten Ausgabe.

**GUI-Weg:** Wählen Sie in der Karte „02 · Ausführungsstufe & Governance“ (Label-Schlüssel `gui.card_tier`, Hilfe-ID `tier`) „Kontrollierte aktive Validierung“ (`gui.tier2_desc`) und haken Sie dann unter „Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt)“ (`gui.legend_t2`, Hilfe-ID `tier.tasks`) `T2-DB-HANDSHAKE-01` und/oder `T2-DB-RUNTIME-PRIV-01` an. Drücken Sie „Sicherheitsbewertung starten“ (`gui.btn_run`, Hilfe-ID `run.controls`). Die Umgebungsvariable mit dem Passwort muss in dem Terminal gesetzt sein, das die GUI startet (`tools/easy-run.ps1 -Gui`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`.
Hilfsbefehle, aus dem Ordner `tools` ausführen:
- `python -m axoltek.dbpriv queries --engine postgres --sql` zeigt die genauen rein lesenden Abfragen, damit der Datenbankeigentümer sie zuerst prüfen kann.
- `python -m axoltek.dbpriv plan --engagement <engagement>` prüft `connections.json` und zeigt, wie jeder Client aufgerufen wird, ohne eine Verbindung herzustellen.
- `python -m axoltek.dbpriv report --engagement <engagement>` bewertet gespeicherte Rohausgaben neu.

**Wo die Ergebnisse landen:** Rohausgaben der Clients und Statusdateien in `dbpriv/raw/`; die bewertete Prüfung in `findings/db-runtime-privileges.json`; Tier-2-/Tier-3-Datensätze in `assets/tier23-validation-results.json`; der Bericht in `report/posture-report.html`.

**So prüfen Sie das Ergebnis:** Jede Rechteprüfung ist `pass`, `fail` oder `not_assessed`. Eine Aufgabe mit `NOT_EXECUTED` und einem Status wie `client_missing` oder `password_env_missing` in `dbpriv/raw/*.status` bedeutet, dass diese Datenbank **nicht bewertet** wurde. Sagen Sie dem Benutzer, welche und warum. Ein offener Port aus `T2-DB-HANDSHAKE-01` zeigt, dass der Port erreichbar ist, nicht, dass er Anmeldungen ohne Passwort akzeptiert.

Um Befunde ISO 27001, SOC 2, PCI DSS oder einem Datenschutzgesetz zuzuordnen, verwenden Sie „Rahmenwerke im Bericht“ (`wiz.fw_title`, Hilfe-ID `frameworks`) in der Karte „04 · Ergebnisse & Executive-Hub“ (`gui.card_deliverables`, Hilfe-ID `deliverables`). Für Prüfer erstellen Sie das „Nachweispaket für Prüfer“ (`wiz.pack_title`, Hilfe-ID `auditorpack`) oder führen Sie aus dem Ordner `tools` den Befehl `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` aus. Die Zuordnung ist eine Orientierungshilfe; beschreiben Sie sie niemals als Zertifizierung oder Konformität.

## GUI-Beschriftungen

Die folgende Tabelle zeigt die genauen Beschriftungen, die die Axoltek-Oberfläche auf Deutsch anzeigt.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels de (do not edit by hand) -->
| Key | English | Deutsch |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Ausführungsstufe & Governance |
| `help.tier.title` | 02 · Execution Tier | 02 · Ausführungsstufe |
| `gui.tier2_desc` | Controlled Active Validation | Kontrollierte aktive Validierung |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Stufe-2-Aufgaben, die Sie genehmigen (standardmäßig ist keine genehmigt) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aufgabenfreigabe für Stufe 2 / Stufe 3 |
| `gui.btn_run` | Run Security Assessment | Sicherheitsbewertung starten |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Starten, Notaus und Neu beginnen |
| `wiz.fw_title` | Frameworks in the report | Rahmenwerke im Bericht |
| `help.frameworks.title` | Frameworks in the report | Rahmenwerke im Bericht |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Ergebnisse & Executive-Hub |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Ergebnisse (Berichte) |
| `wiz.pack_title` | Findings pack for an auditor | Befundpaket für Prüfer |
| `help.auditorpack.title` | Auditor evidence pack | Nachweispaket für Prüfer |
<!-- labels:end -->
