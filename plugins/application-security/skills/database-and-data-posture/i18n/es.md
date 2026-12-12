<!-- translation: lang=es source=plugins/application-security/skills/database-and-data-posture/SKILL.md source-sha256=6ed5ebf99dcc status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Gestión de la postura de seguridad de bases de datos y datos (DSPM)

> Traducción al español de `SKILL.md` (skill `database-and-data-posture`). La versión en inglés es la de referencia. Los comandos, opciones, rutas, nombres de archivo y nombres de skills se mantienen en inglés.

Las bases de datos guardan las joyas de la corona de la empresa. Un solo nodo de Redis o Elasticsearch sin autenticación, un servicio SQL expuesto a internet o una cuenta de servicio con demasiados privilegios y `xp_cmdshell` activado permiten a los atacantes saltarse los controles de la capa de aplicación y exfiltrar directamente registros masivos de clientes y financieros.

**Requisitos previos:** `scope-and-authorization` superado y trabajo bajo `safety-ruleset`.

## Nivel 1 — Descubrimiento autónomo de solo lectura y revisión de la configuración
1. **Barrido de servicios en escucha y exposición en la red:**
   - Identifique los puertos de bases de datos accesibles en las VLAN y subredes de nube dentro del alcance: MSSQL (`:1433`, `:1434`), PostgreSQL (`:5432`), MySQL/MariaDB (`:3306`), Oracle TNS (`:1521`), MongoDB (`:27017`), Redis (`:6379`), Memcached (`:11211`), Elasticsearch/OpenSearch (`:9200/:9300`), Cassandra (`:9042`), CouchDB (`:5984`) y ClickHouse (`:8123/:9000`).
   - Señale cualquier servicio de base de datos accesible desde segmentos no confiables (VLAN de invitados/IoT, equipos de usuarios en general o internet pública `0.0.0.0/0`) en lugar de solo desde subredes de la capa de aplicación incluidas expresamente en la lista de permitidos.
2. **Cifrado en reposo y en tránsito:**
   - Verifique que se exige TLS 1.2/1.3 en las conexiones de clientes (`encrypt=true` / `sslmode=verify-full`).
   - Compruebe el estado del cifrado transparente de datos (TDE) en SQL Server (`sys.dm_database_encryption_keys`) y el cifrado del almacenamiento de RDS/Cloud SQL, y asegúrese de que los archivos de copia de seguridad de bases de datos (`.bak`, `.sql`, `.dump`) están cifrados y separados de los recursos compartidos de archivos habituales.
3. **Higiene de identidades, privilegios y funciones peligrosas:**
   - Audite el uso compartido de `sa`, `postgres`, `root` o `admin` por parte de cargas de trabajo de aplicaciones.
   - En SQL Server, verifique que `xp_cmdshell`, `Ole Automation Procedures`, `Ad Hoc Distributed Queries` y los ensamblados `CLR` no confiables están desactivados, y audite la pertenencia al rol `sysadmin` y los servidores vinculados.
   - En los almacenes de datos en la nube (Snowflake, BigQuery, Databricks, Redshift), verifique que se exige MFA a los usuarios humanos, autenticación con par de claves/OIDC para las entidades de servicio y seguridad a nivel de fila (RLS) / enmascaramiento dinámico de datos en las columnas con datos personales o de tarjetas (PII/PCI).

## Nivel 2 — Validación aprobada por el operador
Requiere aprobación explícita del operador en `approvals.json`:
1. **Comprobación del protocolo sin autenticación y con credenciales predeterminadas:**
   - Realice negociaciones de protocolo seguras, de solo lectura y de un único intento (p. ej., Redis `INFO`, MongoDB `serverStatus`, metadatos del clúster de Elasticsearch) para confirmar si se permite el acceso sin autenticación. Nunca extraiga, modifique ni tome muestras de filas de tablas.

## Nivel 3 — Revisión final, muy restringida, del endurecimiento y de la telemetría DAM
Requiere la firma doble de Admin + CISO, aviso al SOC y una ventana de cambios:
1. **Verificación de la supervisión de actividad de bases de datos (DAM) y de las alertas del SIEM:**
   - Ejecute una consulta canario inofensiva contra una tabla trampa (honeypot) sintética designada, o provoque un intento fallido y autorizado de escalada de privilegios (`EXECUTE AS`), para verificar que los registros de auditoría de la base de datos / Defender for SQL / Guardium envían al SOC alertas de gravedad alta en tiempo real.

## Referencias de marcos
- **CIS Benchmarks:** CIS Microsoft SQL Server, CIS PostgreSQL, CIS MongoDB, CIS AWS/Azure/GCP Database Services
- **CIS Controls v8:** Control 3 (protección de datos — 3.3, 3.6, 3.10, 3.11), Control 4 (configuración segura), Control 6 (gestión del control de acceso)
- **NIST CSF 2.0:** `PR.DS-01` (protección de datos en reposo), `PR.DS-02` (protección de datos en tránsito), `PR.AA-05` (mínimo privilegio)
- **NZISM y ASD Essential Eight:** endurecimiento de bases de datos, protección criptográfica y privilegios administrativos restringidos

## Ejecútelo con Axoltek

**Nivel:**
- Nivel 1 (automático): la evaluación normal encuentra los puertos de bases de datos abiertos mediante el descubrimiento de red. También enumera los servicios de bases de datos en escucha en el equipo que ejecuta Axoltek y los guarda en `assets/database-posture.json`.
- Nivel 2 `T2-DB-HANDSHAKE-01`: comprueba desde el escáner si los puertos 1433, 5432 y 6379 responden en el objetivo. No inicia sesión.
- Nivel 2 `T2-DB-RUNTIME-PRIV-01`: una revisión **con credenciales** y de solo lectura de los privilegios peligrosos en tiempo de ejecución (FILE/SUPER y `secure_file_priv`, `xp_cmdshell`, CLR, `sysadmin`, superusuario, `pg_execute_server_program`, CREATE ANY DIRECTORY). Solo ejecuta consultas SELECT y SHOW, mediante el cliente `mysql`, `sqlcmd`, `psql` o `sqlplus` instalado.
- `T3-DB-CANARY-01` (Nivel 3) solo planifica un honeytoken en `deception/` y se queda en `NOT_EXECUTED` hasta que el operador registra el resultado del SOC.

Las comprobaciones de TDE, MFA en almacenes de datos y seguridad a nivel de fila son **solo metodología**.

**Credenciales (Nivel 2):** el propietario de la base de datos proporciona una cuenta de solo lectura. Describa cada conexión en `<engagement>/dbpriv/connections.json` (`name`, `engine` = mysql/mssql/postgres/oracle, `host`, `port`, `user`, `passwordEnv`, `appUsers` opcional). El archivo solo contiene el **nombre** de una variable de entorno, nunca la contraseña. El operador define esa variable en su propio terminal antes de iniciar la ejecución, escribiendo lo siguiente para que la contraseña nunca quede en el historial de la shell:
`$env:<passwordEnv name> = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'Database password')).Password`.
La variable se borra al cerrar ese terminal. Nunca ponga la contraseña en un script ni en un perfil de PowerShell. Nunca pida al usuario que escriba o comparta una contraseña en este chat, y nunca la ponga en un archivo ni en una línea de comandos. Axoltek se la pasa al cliente mediante la variable de entorno del cliente (o por stdin en el caso de sqlplus) y la elimina de la salida guardada.

**Ruta en la GUI:** en la tarjeta «02 · Nivel de ejecución y gobernanza» (clave de etiqueta `gui.card_tier`, ayuda `tier`) elija «Validación activa controlada» (`gui.tier2_desc`) y, en «Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada)» (`gui.legend_t2`, ayuda `tier.tasks`), marque `T2-DB-HANDSHAKE-01` y/o `T2-DB-RUNTIME-PRIV-01`. Pulse «Ejecutar evaluación de seguridad» (`gui.btn_run`, ayuda `run.controls`). La variable de entorno con la contraseña debe estar definida en el terminal que inicia la GUI (`tools/easy-run.ps1 -Gui`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-DB-RUNTIME-PRIV-01"`.
Utilidades, que se ejecutan desde la carpeta `tools`:
- `python -m axoltek.dbpriv queries --engine postgres --sql` muestra las consultas exactas de solo lectura, para que el propietario de la base de datos pueda revisarlas antes.
- `python -m axoltek.dbpriv plan --engagement <engagement>` comprueba `connections.json` y muestra cómo se llamará a cada cliente, sin conectarse.
- `python -m axoltek.dbpriv report --engagement <engagement>` vuelve a puntuar la salida sin procesar guardada.

**Dónde quedan los resultados:** la salida sin procesar del cliente y los archivos de estado en `dbpriv/raw/`; la revisión puntuada en `findings/db-runtime-privileges.json`; los registros de Nivel 2/3 en `assets/tier23-validation-results.json`; el informe en `report/posture-report.html`.

**Cómo comprobarlo:** cada comprobación de privilegios es `pass`, `fail` o `not_assessed`. Una tarea `NOT_EXECUTED` con un estado como `client_missing` o `password_env_missing` en `dbpriv/raw/*.status` significa que esa base de datos **no se evaluó**. Indique al usuario cuál y por qué. Un puerto abierto según `T2-DB-HANDSHAKE-01` demuestra que el puerto es accesible, no que acepte inicios de sesión sin contraseña.

Para relacionar los hallazgos con ISO 27001, SOC 2, PCI DSS o una ley de privacidad, use «Marcos en el informe» (`wiz.fw_title`, ayuda `frameworks`) en la tarjeta «04 · Entregables y centro ejecutivo» (`gui.card_deliverables`, ayuda `deliverables`). Para un auditor, genere el «Paquete de evidencias para auditores» (`wiz.pack_title`, ayuda `auditorpack`) o ejecute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` desde la carpeta `tools`. La correspondencia es orientativa; nunca la describa como certificación ni como cumplimiento normativo.

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `gui.tier2_desc` | Controlled Active Validation | Validación activa controlada |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprobación de tareas de Nivel 2 / Nivel 3 |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
