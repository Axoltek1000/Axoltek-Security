---
name: database-and-data-posture
description: >-
  Use to conduct a read-only Database & Data Security Posture Management (DSPM)
  assessment across relational, NoSQL, analytical, and in-memory databases (SQL Server,
  PostgreSQL, MySQL, Oracle, MongoDB, Redis, Elasticsearch, Snowflake, BigQuery).
  Covers Tier-1 network exposure, authentication, encryption (TDE/TLS), privilege
  hygiene, Tier-2 configuration & default-credential validation, and Tier-3 audit
  telemetry verification.
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Database & Data Security Posture Management (DSPM)

Databases hold the crown jewels of the enterprise. A single unauthenticated Redis or Elasticsearch node, an internet-exposed SQL listener, or an over-privileged service account with `xp_cmdshell` enabled allows attackers to bypass application-layer controls and exfiltrate bulk customer and financial records directly.

**Preconditions:** `scope-and-authorization` passed and operating under `safety-ruleset`.

## Tier 1 — Autonomous Read-Only Discovery & Configuration Review
1. **Network Listener & Exposure Sweep:**
   - Identify reachable database ports across in-scope VLANs and cloud subnets: MSSQL (`:1433`, `:1434`), PostgreSQL (`:5432`), MySQL/MariaDB (`:3306`), Oracle TNS (`:1521`), MongoDB (`:27017`), Redis (`:6379`), Memcached (`:11211`), Elasticsearch/OpenSearch (`:9200/:9300`), Cassandra (`:9042`), CouchDB (`:5984`), and ClickHouse (`:8123/:9000`).
   - Flag any database listener reachable from untrusted segments (Guest/IoT VLANs, general user workstations, or public internet `0.0.0.0/0`) instead of strictly whitelisted application-tier subnets.
2. **Encryption at Rest & In Transit:**
   - Verify TLS 1.2/1.3 enforcement on client connections (`encrypt=true` / `sslmode=verify-full`).
   - Check Transparent Data Encryption (TDE) status on SQL Server (`sys.dm_database_encryption_keys`), RDS/Cloud SQL storage encryption, and ensure database backup files (`.bak`, `.sql`, `.dump`) are encrypted and isolated from standard file shares.
3. **Identity, Privilege & Dangerous Feature Hygiene:**
   - Audit for shared `sa`, `postgres`, `root`, or `admin` usage by application workloads.
   -On SQL Server, verify `xp_cmdshell`, `Ole Automation Procedures`, `Ad Hoc Distributed Queries`, and untrusted `CLR` assemblies are disabled, and audit `sysadmin` role membership and Linked Servers.
   - On Cloud Data Warehouses (Snowflake, BigQuery, Databricks, Redshift), verify MFA enforcement on human users, key-pair/OIDC authentication for service principals, and Row-Level Security (RLS) / Dynamic Data Masking on PII/PCI columns.

## Tier 2 — Operator-Approved Validation
Requires explicit operator approval in `approvals.json`:
1. **Unauthenticated & Default-Credential Handshake Check:**
   - Perform safe, single-attempt read-only protocol handshakes (e.g. Redis `INFO`, MongoDB `serverStatus`, Elasticsearch cluster metadata) to confirm whether unauthenticated access is permitted. Never extract, modify, or sample table rows.

## Tier 3 — Heavily Restricted Final Hardening & DAM Telemetry Review
Requires dual Admin + CISO sign-off, SOC notification, and change window:
1. **Database Activity Monitoring (DAM) & SIEM Alert Verification:**
   - Execute a benign canary query against a designated synthetichoneypot table or trigger an authorized failed privilege escalation (`EXECUTE AS`) to verify that Database Audit Logs / Defender for SQL / Guardium forward high-severity alerts to the SOC in real time.

## Framework References
- **CIS Benchmarks:** CIS Microsoft SQL Server, CIS PostgreSQL, CIS MongoDB, CIS AWS/Azure/GCP Database Services
- **CIS Controls v8:** Control 3 (Data Protection — 3.3, 3.6, 3.10, 3.11), Control 4 (Secure Configuration), Control 6 (Access Control Management)
- **NIST CSF 2.0:** `PR.DS-01` (Data-at-rest protection), `PR.DS-02` (Data-in-transit protection), `PR.AA-05` (Least privilege)
- **NZISM & ASD Essential Eight:** Database hardening, cryptographic protection, and restricted administrative privileges

## Run it with Axoltek

**Tier:**
- Tier 1 (automatic): the normal assessment finds open database ports through network
  discovery. It also lists database listeners on the computer running Axoltek and saves
  them in `assets/database-posture.json`.
- Tier 2 `T2-DB-HANDSHAKE-01`: checks from the scanner whether ports 1433, 5432 and 6379
  answer on the target. It does not log in.
- Tier 2 `T2-DB-RUNTIME-PRIV-01`: a **credentialed**, read-only review of dangerous
  runtime privileges (FILE/SUPER and `secure_file_priv`, `xp_cmdshell`, CLR, `sysadmin`,
  superuser, `pg_execute_server_program`, CREATE ANY DIRECTORY). It runs SELECT and SHOW
  queries only, through the installed `mysql`, `sqlcmd`, `psql` or `sqlplus` client.
- `T3-DB-CANARY-01` (Tier 3) only plans a honeytoken in `deception/` and stays
  `NOT_EXECUTED` until the operator records the SOC result.

TDE, warehouse MFA and row-level security checks are **methodology only**.

**Credentials (Tier 2):** the database owner provides a read-only account. Describe each
connection in `<engagement>/dbpriv/connections.json` (`name`, `engine` =
mysql/mssql/postgres/oracle, `host`, `port`, `user`, `passwordEnv`, optional `appUsers`).
The file holds only the **name** of an environment variable, never the password. The
operator sets that variable in their own terminal before starting the run, typing this
so the password never lands in the shell history:
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`.
The variable is cleared when that terminal closes. Never put the password in a script or
a PowerShell profile. Never ask
the user to type or share a password in this chat, and never put one in a file or on a
command line. Axoltek passes it to the client through the client's environment variable
(or stdin for sqlplus) and removes it from the saved output.

**GUI path:** In the card "02 · Execution Tier & Governance" (label key `gui.card_tier`, help id `tier`) choose "Controlled Active Validation" (`gui.tier2_desc`), then under "Tier-2 tasks you approve (none are approved by default)" (`gui.legend_t2`, help id `tier.tasks`) tick `T2-DB-HANDSHAKE-01` and/or `T2-DB-RUNTIME-PRIV-01`. Press "Run Security Assessment" (`gui.btn_run`, help id `run.controls`).
The password environment variable must be set in the terminal that starts the GUI
(`tools/easy-run.ps1 -Gui`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`.
Helpers, run from the `tools` folder:
- `python -m axoltek.dbpriv queries --engine postgres --sql` shows the exact read-only
  queries, so the database owner can review them first.
- `python -m axoltek.dbpriv plan --engagement <engagement>` checks `connections.json` and
  shows how each client will be called, without connecting.
- `python -m axoltek.dbpriv report --engagement <engagement>` re-scores saved raw output.

**Where results land:** raw client output and status files in `dbpriv/raw/`; the scored
review in `findings/db-runtime-privileges.json`; Tier 2/3 records in
`assets/tier23-validation-results.json`; the report in `report/posture-report.html`.

**How to check:** each privilege check is `pass`, `fail` or `not_assessed`. A
`NOT_EXECUTED` task with a status such as `client_missing` or `password_env_missing` in
`dbpriv/raw/*.status` means that database was **not assessed**. Tell the user which
one and why. An open port from `T2-DB-HANDSHAKE-01` shows the port is reachable, not
that it accepts logins without a password.

To map findings to ISO 27001, SOC 2, PCI DSS or a privacy law, use "Frameworks in the report" (`wiz.fw_title`, help id `frameworks`) in the card "04 · Deliverables & Executive Hub" (`gui.card_deliverables`, help id `deliverables`). For an auditor, build the "Auditor evidence pack" (`wiz.pack_title`, help id `auditorpack`) or run `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` from the `tools` folder. The mapping is guidance; never describe it as certification or compliance.

**Language.** If the user writes in another language, reply in that language. If `i18n/<lang>.md` exists next to this file, read it for approved wording and exact GUI labels; otherwise use the English GUI labels shown above. Commands, flags, file names and skill names stay in English.
