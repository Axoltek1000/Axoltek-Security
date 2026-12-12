<!-- translation: lang=fr source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Gestion de la posture de sécurité des bases de données et des données (DSPM)

Les bases de données détiennent les joyaux de la couronne de l'entreprise. Un seul nœud Redis ou
Elasticsearch non authentifié, un service SQL exposé sur Internet ou un compte de service doté
de trop de privilèges avec `xp_cmdshell` activé permet aux attaquants de contourner les mesures
de sécurité de la couche applicative et d'exfiltrer directement en masse des données clients et
financières.

**Prérequis :** `scope-and-authorization` validé et travail sous `safety-ruleset`.

## Tier 1 — Découverte autonome en lecture seule et revue de configuration

1. **Balayage des services à l'écoute et de l'exposition réseau :**
   - Repérez les ports de bases de données joignables dans les VLAN et sous-réseaux cloud du
     périmètre : MSSQL (`:1433`, `:1434`), PostgreSQL (`:5432`), MySQL/MariaDB (`:3306`), Oracle
     TNS (`:1521`), MongoDB (`:27017`), Redis (`:6379`), Memcached (`:11211`),
     Elasticsearch/OpenSearch (`:9200/:9300`), Cassandra (`:9042`), CouchDB (`:5984`) et
     ClickHouse (`:8123/:9000`).
   - Signalez tout service de base de données joignable depuis des segments non fiables (VLAN
     invités/IoT, postes utilisateurs ordinaires ou Internet public `0.0.0.0/0`) au lieu de
     sous-réseaux applicatifs strictement autorisés.
2. **Chiffrement au repos et en transit :**
   - Vérifiez que TLS 1.2/1.3 est imposé sur les connexions clientes (`encrypt=true` /
     `sslmode=verify-full`).
   - Vérifiez l'état du chiffrement transparent des données (TDE) sur SQL Server
     (`sys.dm_database_encryption_keys`), le chiffrement du stockage RDS/Cloud SQL, et assurez-vous
     que les fichiers de sauvegarde de bases de données (`.bak`, `.sql`, `.dump`) sont chiffrés et
     isolés des partages de fichiers ordinaires.
3. **Hygiène des identités, des privilèges et des fonctions dangereuses :**
   - Repérez l'usage partagé de `sa`, `postgres`, `root` ou `admin` par les charges de travail
     applicatives.
   - Sur SQL Server, vérifiez que `xp_cmdshell`, `Ole Automation Procedures`,
     `Ad Hoc Distributed Queries` et les assemblys `CLR` non fiables sont désactivés, et auditez
     les membres du rôle `sysadmin` et les serveurs liés.
   - Sur les entrepôts de données cloud (Snowflake, BigQuery, Databricks, Redshift), vérifiez que
     la MFA est imposée aux utilisateurs humains, l'authentification par paire de clés/OIDC pour
     les principaux de service, et la sécurité au niveau des lignes (RLS) / le masquage dynamique
     des données sur les colonnes contenant des données personnelles ou de cartes de paiement.

## Tier 2 — Validation approuvée par l'opérateur

Nécessite une approbation explicite de l'opérateur dans `approvals.json` :

1. **Vérification de l'accès sans authentification ou avec identifiants par défaut :**
   - Effectuez des échanges de protocole sûrs, en lecture seule et en une seule tentative (par
     exemple Redis `INFO`, MongoDB `serverStatus`, métadonnées du cluster Elasticsearch) pour
     confirmer si un accès non authentifié est possible. N'extrayez, ne modifiez et
     n'échantillonnez jamais de lignes de tables.

## Tier 3 — Revue très encadrée du durcissement final et de la télémétrie DAM

Nécessite une double validation Admin + RSSI (CISO), une notification au SOC et une fenêtre de
changement :

1. **Vérification de la surveillance de l'activité des bases de données (DAM) et des alertes
   SIEM :**
   - Exécutez une requête leurre inoffensive sur une table piège synthétique désignée, ou
     déclenchez une tentative autorisée et vouée à l'échec d'élévation de privilèges
     (`EXECUTE AS`), pour vérifier que les journaux d'audit de la base / Defender for SQL /
     Guardium transmettent des alertes de gravité élevée au SOC en temps réel.

## Références aux référentiels

- **CIS Benchmarks :** CIS Microsoft SQL Server, CIS PostgreSQL, CIS MongoDB, CIS AWS/Azure/GCP
  Database Services
- **CIS Controls v8 :** Control 3 (Data Protection — 3.3, 3.6, 3.10, 3.11), Control 4 (Secure
  Configuration), Control 6 (Access Control Management)
- **NIST CSF 2.0 :** `PR.DS-01` (protection des données au repos), `PR.DS-02` (protection des
  données en transit), `PR.AA-05` (moindre privilège)
- **NZISM et ASD Essential Eight :** durcissement des bases de données, protection
  cryptographique et restriction des privilèges d'administration

## L'exécuter avec Axoltek

**Tier :**

- Tier 1 (automatique) : l'évaluation normale trouve les ports de bases de données ouverts grâce
  à la découverte réseau. Elle liste aussi les services de bases de données à l'écoute sur
  l'ordinateur qui exécute Axoltek et les enregistre dans `assets/database-posture.json`.
- Tier 2 `T2-DB-HANDSHAKE-01` : vérifie depuis l'analyseur si les ports 1433, 5432 et 6379
  répondent sur la cible. Il ne se connecte pas.
- Tier 2 `T2-DB-RUNTIME-PRIV-01` : une revue **authentifiée**, en lecture seule, des privilèges
  d'exécution dangereux (FILE/SUPER et `secure_file_priv`, `xp_cmdshell`, CLR, `sysadmin`,
  superutilisateur, `pg_execute_server_program`, CREATE ANY DIRECTORY). Elle n'exécute que des
  requêtes SELECT et SHOW, via le client `mysql`, `sqlcmd`, `psql` ou `sqlplus` installé.
- `T3-DB-CANARY-01` (Tier 3) ne fait que planifier un honeytoken dans `deception/` et reste
  `NOT_EXECUTED` tant que l'opérateur n'a pas consigné le résultat du SOC.

Les vérifications TDE, MFA des entrepôts et sécurité au niveau des lignes **ne relèvent que de
la méthode**.

**Identifiants (Tier 2) :** le propriétaire de la base fournit un compte en lecture seule.
Décrivez chaque connexion dans `<engagement>/dbpriv/connections.json` (`name`, `engine` =
mysql/mssql/postgres/oracle, `host`, `port`, `user`, `passwordEnv`, `appUsers` facultatif). Le
fichier ne contient que le **nom** d'une variable d'environnement, jamais le mot de passe.
L'opérateur définit cette variable dans son propre terminal avant de lancer l'exécution, en
tapant ceci pour que le mot de passe n'arrive jamais dans l'historique du shell :
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`.
La variable est effacée à la fermeture de ce terminal. Ne mettez jamais le mot de passe dans un
script ni dans un profil PowerShell. Ne demandez jamais à l'utilisateur de taper ou de partager
un mot de passe dans cette conversation, et n'en mettez jamais dans un fichier ni sur une ligne
de commande. Axoltek le transmet au client via la variable d'environnement du client (ou via
l'entrée standard pour sqlplus) et le retire de la sortie enregistrée.

**Dans l'interface graphique :** dans la carte « 02 · Niveau d'exécution & gouvernance » (clé de
libellé `gui.card_tier`, help id `tier`), choisissez « Validation active contrôlée »
(`gui.tier2_desc`), puis, sous « Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) »
(`gui.legend_t2`, help id `tier.tasks`), cochez `T2-DB-HANDSHAKE-01` et/ou
`T2-DB-RUNTIME-PRIV-01`. Cliquez sur « Lancer l'évaluation de sécurité » (`gui.btn_run`, help id
`run.controls`). La variable d'environnement du mot de passe doit être définie dans le terminal
qui lance l'interface graphique (`tools/easy-run.ps1 -Gui`).

**En ligne de commande :**
`tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`.
Outils d'aide, à exécuter depuis le dossier `tools` :

- `python -m axoltek.dbpriv queries --engine postgres --sql` affiche les requêtes exactes en
  lecture seule, pour que le propriétaire de la base puisse d'abord les examiner.
- `python -m axoltek.dbpriv plan --engagement <engagement>` vérifie `connections.json` et montre
  comment chaque client sera appelé, sans se connecter.
- `python -m axoltek.dbpriv report --engagement <engagement>` recalcule les notes à partir de la
  sortie brute enregistrée.

**Où se trouvent les résultats :** la sortie brute des clients et les fichiers d'état dans
`dbpriv/raw/` ; la revue notée dans `findings/db-runtime-privileges.json` ; les enregistrements
Tier 2/3 dans `assets/tier23-validation-results.json` ; le rapport dans
`report/posture-report.html`.

**Comment vérifier :** chaque vérification de privilège vaut `pass`, `fail` ou `not_assessed`.
Une tâche `NOT_EXECUTED` avec un état comme `client_missing` ou `password_env_missing` dans
`dbpriv/raw/*.status` signifie que cette base n'a **pas été évaluée**. Dites à l'utilisateur
laquelle et pourquoi. Un port ouvert selon `T2-DB-HANDSHAKE-01` montre que le port est
joignable, pas qu'il accepte des connexions sans mot de passe.

Pour rattacher les constats à ISO 27001, SOC 2, PCI DSS ou à une loi sur la protection des
données, utilisez « Référentiels dans le rapport » (`wiz.fw_title`, help id `frameworks`) dans la
carte « 04 · Livrables & hub exécutif » (`gui.card_deliverables`, help id `deliverables`). Pour un
auditeur, constituez le « Dossier de preuves pour l'auditeur » (`wiz.pack_title`, help id
`auditorpack`) ou exécutez
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1`
depuis le dossier `tools`. Ce rattachement est indicatif ; ne le présentez jamais comme une
certification ou une conformité.

---

**Langue.** Répondez dans la langue de l'utilisateur. Les commandes, options, noms de fichiers
et noms de compétences restent en anglais. Le fichier `SKILL.md` en anglais fait foi.

## Libellés de l'interface graphique

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels fr (do not edit by hand) -->
| Key | English | Français |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Niveau d'exécution & gouvernance |
| `help.tier.title` | 02 · Execution Tier | 02 · Niveau d'exécution |
| `gui.tier2_desc` | Controlled Active Validation | Validation active contrôlée |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tâches Tier-2 que vous approuvez (aucune approuvée par défaut) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Approbation des tâches Tier 2 / Tier 3 |
| `gui.btn_run` | Run Security Assessment | Lancer l'évaluation de sécurité |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Lancer, Arrêt d'urgence et Recommencer |
| `wiz.fw_title` | Frameworks in the report | Référentiels dans le rapport |
| `help.frameworks.title` | Frameworks in the report | Référentiels dans le rapport |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Livrables & hub exécutif |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Livrables (rapports) |
| `wiz.pack_title` | Findings pack for an auditor | Dossier des constats pour l'auditeur |
| `help.auditorpack.title` | Auditor evidence pack | Dossier de preuves pour l'auditeur |
<!-- labels:end -->
