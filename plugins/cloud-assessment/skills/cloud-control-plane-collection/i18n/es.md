<!-- translation: lang=es source=plugins/cloud-assessment/skills/cloud-control-plane-collection/SKILL.md source-sha256=d420f20f504e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Recopilación del plano de control de la nube

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Las direcciones en la nube cambian constantemente y están detrás de NAT, así que analizar rangos de IP de nube es lento y deja fuera la mayor parte del panorama. En su lugar, Axoltek pregunta a la propia API de administración del proveedor de nube, con una identidad **de solo lectura**, qué está configurado. Esta skill maneja esos recolectores. `cloud-posture-review` es el método general (qué buscar y cómo valorarlo); esta skill es su complemento sobre «cómo ejecutar la herramienta y leer su salida».

**Requisitos previos:** alcance superado, las cuentas o suscripciones de nube listadas en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. La recopilación es una comprobación con credenciales de **Nivel 2**: solo lee, pero inicia sesión en la nube del cliente, así que la aprueba una persona. Nunca crea, cambia ni elimina nada. Explotar un hallazgo o cambiar un recurso queda fuera del alcance de esta skill.

## Qué leen los recolectores

Cada comando pasa por una lista de permitidos de solo lectura antes de ejecutarse (solo los verbos `get`, `list`, `describe`, `show`, `query`); se rechaza todo lo que parezca una escritura.

| Proveedor | Fuentes de solo lectura | Se convierte en |
|---|---|---|
| AWS | `sts get-caller-identity`, hallazgos activos de Security Hub, hallazgos activos de Inspector2, reglas no conformes de Config, instancias EC2 y grupos de seguridad, detalles de autorización de IAM, el último informe de credenciales de IAM (la herramienta nunca lo genera), trails de CloudTrail y selectores de eventos | `findings/F-CPOST-NN.md`, activos de nube, comprobaciones de telemetría |
| AWS | `iam get-account-summary` | `findings/F-CLOUD-NN.md` (MFA de root, claves de acceso de root, usuarios IAM sin MFA) |
| Azure (marque «Microsoft Entra / Azure») | `account show`, evaluaciones de Defender for Cloud, Resource Graph (recursos, NSG, aplicaciones web, cuentas de almacenamiento), configuración de diagnóstico de la suscripción | `findings/F-CPOST-NN.md`, activos de nube, comprobaciones de telemetría |
| Entra ID, Google Cloud | una sonda de inicio de sesión cada uno | solo confirma el acceso; la sonda por sí sola no genera hallazgos |

Reglas del plano de control que se aplican a esos datos:

- Azure App Service con credenciales de publicación básicas de SCM/Kudu o FTP permitidas.
- Azure Storage sin desactivar el acceso con clave compartida.
- Directivas IAM de AWS que permiten `iam:PassRole` sin una condición `iam:PassedToService`.
- Claves de acceso de AWS con más de 90 días y cualquier clave de acceso de root.
- Grupos de seguridad / NSG abiertos a `0.0.0.0/0` en puertos de administración o de bases de datos (SSH, RDP, SMB, SQL y similares), mostrados como hallazgo y también en el activo.

Requisitos previos de telemetría (escritos como comprobaciones, `pass` / `fail` / `not_assessed`): `D0-AWS-CLOUDTRAIL-MULTIREGION`, `D0-AWS-CLOUDTRAIL-DATA-EVENTS`, `D0-AZ-ACTIVITY-LOG-DIAG` y `D0-ENTRA-DIAG-SETTINGS` (siempre `not_assessed`, porque los verbos de lectura permitidos no pueden leerlo).

## Credenciales: tratamiento seguro

- **Nunca pida al usuario que escriba o pegue en este chat una clave, un secreto de cliente o una contraseña.** Nunca ponga ninguno en una línea de comandos, un script, `scope.json` ni ningún archivo del repositorio. Si el usuario ofrece uno en el chat, dígale que no lo haga y sugiérale que lo rote.
- Pida una identidad dedicada de solo lectura: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure `Reader` + `Security Reader`, Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset Viewer`. Nunca una identidad de propietario o administrador.
- En la GUI, los campos de credenciales se rellenan en el momento de la ejecución, se pasan a la ejecución como variables de entorno estándar del proveedor, nunca se guardan y se borran cuando termina la ejecución.
- `scope.json` solo guarda *qué* proveedores están autorizados (`credentialedScope.cloudTenants`), nunca un secreto.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. **01 · Alcance y encargo** (`gui.card_scope`, ayuda `scope`): elija el encargo.
2. **02 · Nivel de ejecución y gobernanza** (`gui.card_tier`, ayuda `tier`): elija el Nivel 2. Por debajo del Nivel 2, los recolectores se omiten solos.
3. **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`, ayuda `cred.wizard`): el panel **Entorno de nube / híbrido detectado** (`gui.env_cloud_detected`, ayuda `cloud.cloud`) muestra las nubes detectadas. Si falta la suya, abra **Mi entorno también incluye…** (`gui.env_more_summary`, ayuda `cloud.manual`) y marque **AWS**, **Microsoft Entra / Azure** o **Google Cloud**.
4. Marque **Autorizar el descubrimiento de solo lectura de {provider}** (`js.cloud_authorize`). Esto registra la autorización en `scope.json`. Rellene los campos de credenciales de solo lectura que aparecen (ID de clave, secreto y región opcional de AWS; ID de cliente, ID de inquilino y secreto de Azure; o la ruta a un archivo de clave de cuenta de servicio de GCP).
5. Pulse **Ejecutar evaluación de seguridad** (`gui.btn_run`).
6. Revise en **04 · Entregables y centro ejecutivo** (`gui.card_deliverables`, ayuda `deliverables`); relacione los hallazgos con marcos mediante **Marcos en el informe** (`wiz.fw_title`, ayuda `frameworks`) y entregue las evidencias con **Paquete de evidencias para auditores** (`wiz.pack_title`, ayuda `auditorpack`).

**CLI.** Ejecute desde la carpeta `tools`. Primero añada la autorización a `scope.json`, por ejemplo `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}` (proveedores: `aws`; `azure` o `entra`, que ejecutan ambos el recolector de Azure Defender/Resource Graph, y `entra` ejecuta además la sonda de inicio de sesión de Entra; `gcp`. La casilla de la GUI «Microsoft Entra / Azure» escribe `entra`). Defina las variables de entorno estándar del proveedor en su propia sesión de terminal (no en un archivo ni en el chat). Para Azure, inicie también sesión en la CLI `az` con la identidad de solo lectura, porque los comandos de Azure usan la propia sesión de la CLI.

| Tarea | Comando |
|---|---|
| Ejecución guiada completa | `./easy-run.ps1 -Tier 2` |
| Solo los recolectores, en un encargo existente | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marcado de demostración (uso de desarrollo; aun así inicia sesión en la nube real con credenciales reales, y los resultados F-CPOST marcados se filtran de los informes reales) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Registrar que la cuenta de nube es suya | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Regenerar el informe | `python -m axoltek.report.cli render <engagement>` |
| Pistas de portales olvidados a partir de una exportación de Certificate Transparency que usted guardó (sin conexión; solo dominios verificados) | `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>` |

Los recolectores de nube no tienen modo de datos de ejemplo sin conexión; `--demo-mode` no impide las llamadas reales a la API. Para el registro de propiedad, la carpeta del encargo se toma de `--scope`; el prefijo de proveedor de `--cloud-target` debe ser `aws`, `azure` o `gcp` (use `azure` con el ID de inquilino para un inquilino de Entra), `--recorded-by` no puede estar vacío y el comando debería mostrar `PASS`.

El runner llama al mismo módulo en su fase de correlación, solo en una ejecución real de Nivel 2 o superior y solo cuando hay una variable de credenciales de nube.

**Dónde queda la salida** (dentro de la carpeta del encargo):

- `findings/F-CLOUD-NN.md` y `findings/F-CPOST-NN.md`: hallazgos con el esquema del informe, con los identificadores de cuentas y recursos enmascarados.
- `assets/cloud-tenant-posture.json`: por proveedor, la cuenta (enmascarada), los recuentos y los `errors`.
- `assets/inventory.json`: recursos de nube incorporados a la lista de activos.
- `findings/telemetry-prereqs.json`: las comprobaciones de telemetría D-0, combinadas con las comprobaciones de hosts que escriben otras fases (cada productor solo sustituye sus propios ID de comprobación).
- `assets/cloud-posture.json`: una comprobación de Nivel 1 aparte y más antigua que solo mira las sesiones de CLI de nube ya iniciadas en este equipo para los ID indicados en `cloudScope` de `scope.json`. No confunda ambas.

**Cómo verificarlo.**

1. La ejecución muestra `cloud IAM posture: ...` y `cloud control-plane posture: N finding(s), M asset(s) (...)`. Una nota como `needs Tier 2+; skipped`, `no authorized AWS/Azure tenants in scope; skipped` o `skipped (no creds)` le indica exactamente qué condición no se cumplió.
2. Abra `assets/cloud-tenant-posture.json`. Cualquier entrada en `errors` (CLI no instalada, fallo de inicio de sesión, tiempo de espera agotado, salida ilegible) significa que esa fuente **no se evaluó**. Notifíquelo como una carencia de cobertura, nunca como «sin hallazgos».
3. Los hallazgos de nube se escriben con estado `candidate` y confianza `confirmed (credentialed read-only)`: la API del proveedor informó de la condición, pero una persona todavía tiene que confirmarla en la clasificación antes de que cuente como hallazgo confirmado. Todo lo que deduzca más allá de los datos también se queda en `candidate` hasta que lo confirme una persona.
4. Los hallazgos o activos marcados como `synthetic` proceden de `--demo-mode` y nunca deben aparecer en un informe real. Tenga en cuenta que `--demo-mode` solo marca los hallazgos, activos y comprobaciones de telemetría F-CPOST; los hallazgos F-CLOUD no los marca `--demo-mode`, y cada ejecución (de demostración o no) consulta la cuenta de nube real.

## Descubrimiento de portales mediante transparencia de certificados (esbozo controlado)

`axoltek.cloud.ct_portals` convierte registros de Certificate Transparency en una lista de pistas sobre portales olvidados. Nunca contacta por sí mismo con un registro CT: no tiene cliente de red ni botón en la GUI. Ejecútelo con `python -m axoltek.cloud.ct_portals <engagement> --ct-export <file>`, donde el archivo es una lista JSON de registros CT que usted guardó antes (por ejemplo, una exportación de un sitio web de búsqueda CT guardada a mano), cada uno con `hostname`, `common_name`, `name_value` y, opcionalmente, `first_seen` e `issuer`. Solo funciona con dominios que tienen una prueba de propiedad válida (de menos de 30 días, hecha con el token actual del engagement), descarta cualquier nombre de host fuera del dominio verificado y escribe `assets/ct-portal-candidates.json` con estado `assessed` o `not_assessed`. Sin `--ct-export` o sin prueba, todos los dominios quedan `not_assessed`. Los candidatos son pistas que una persona revisa y añade al alcance a propósito; nada los escanea. Conseguir la exportación es el descubrimiento CT manual descrito en `external-exposure-and-ddos-resilience`.

## Límites honestos

- Los ejecutores de CLI predeterminados no se validaron contra una cuenta de nube real. Las reglas tienen pruebas unitarias con respuestas grabadas de los proveedores.
- AWS necesita variables de entorno con claves; un perfil o un inicio de sesión SSO por sí solos no superan el control de credenciales.
- Google Cloud y Entra solo reciben una sonda de inicio de sesión. Para profundizar, use los servicios de postura nativos (Security Command Center, Entra ID Protection) y `entra-m365-review`.
- Los resultados tienen un límite (200 hallazgos de Security Hub, 100 de Inspector, 500 recursos, 40 aplicaciones web, 10 trails). Los entornos grandes también necesitan la consola nativa.

## Salvaguardas

- Siempre solo lectura. Nunca sugiera un comando de escritura para «demostrar» un hallazgo.
- Credenciales solo mediante los campos de la GUI o la propia sesión de terminal del usuario, nunca mediante este chat; registre las cuentas consultadas en `activity-log.md`.
- Respete la política de pruebas de penetración de cada proveedor.
- Pase las reglas abiertas a internet a `external-exposure-and-ddos-resilience`, la profundidad de identidad a `entra-m365-review` y `non-human-identity-and-oauth-review`, puntúe con `risk-scoring` e informe del progreso a `engagement-orchestrator`.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `help.cred.wizard.title` | Look inside your computers | Revisar el interior de sus equipos |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Entorno de nube / híbrido detectado |
| `help.cloud.cloud.title` | Cloud accounts | Cuentas en la nube |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Mi entorno también incluye… (revelar manualmente si no se detecta automáticamente) |
| `help.cloud.manual.title` | My environment also includes... | Mi entorno también incluye... |
| `js.cloud_authorize` | Authorize read-only discovery of {provider} | Autorizar el descubrimiento de solo lectura de {provider} |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
