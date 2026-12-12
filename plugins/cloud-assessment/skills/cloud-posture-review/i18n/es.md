<!-- translation: lang=es source=plugins/cloud-assessment/skills/cloud-posture-review/SKILL.md source-sha256=abddcf3f1576 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revisión de la postura en la nube

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

La mayoría de las brechas en la nube se deben a la configuración, no a un exploit ingenioso: un bucket abierto, un rol demasiado permisivo, una base de datos pública, el registro desactivado. Esta skill revisa el *plano de control y la configuración* de las suscripciones/cuentas/proyectos propios de la organización para encontrar esas carencias antes que nadie. Es una revisión de solo lectura frente a referencias, no un ataque.

**Requisitos previos:** alcance superado, las cuentas/suscripciones/proyectos dentro del alcance listados en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. La revisión de solo lectura de la configuración/API mediante un rol de auditoría de mínimo privilegio (p. ej., AWS `SecurityAudit`/`ViewOnlyAccess`, Azure `Reader`/`Security Reader`, GCP `roles/viewer` + `securityReviewer`) es de Nivel 1 y autónoma. Cualquier cambio en un recurso, o explotar un hallazgo, es de Nivel 2 (aprobación humana). La denegación de servicio, las acciones destructivas y la exfiltración de datos están Prohibidas en todos los niveles. Siga la política de pruebas de penetración del propio proveedor: AWS, Azure y GCP publican sus reglas de pruebas y algunas pruebas requieren aviso previo; la revisión pasiva de la configuración en general no lo requiere, pero confírmelo antes de cualquier paso activo.

## Revisar el plano de control

1. **Identidad y acceso (mínimo privilegio).** Enumere IAM/RBAC: roles demasiado permisivos, acciones/recursos comodín (`*`), claves de acceso sin uso o de larga duración, entidades obsoletas, confianza entre cuentas y rutas de escalada de privilegios. Confirme la MFA en root/cuentas de emergencia y en todas las identidades privilegiadas; señale los administradores permanentes que deberían ser justo a tiempo.
2. **Exposición pública.** Almacenamiento abierto (buckets S3 / contenedores blob de Azure / buckets GCS públicos), instantáneas de disco/AMI/imágenes públicas, grupos de seguridad / NSG / reglas de cortafuegos abiertos a `0.0.0.0/0`, y bases de datos o puertos de administración accesibles desde internet.
3. **Cifrado y gestión de claves.** Cifrado en reposo del almacenamiento/volúmenes/bases de datos y en tránsito; claves administradas por el cliente frente a administradas por el proveedor, rotación de claves y directiva de acceso a los almacenes de claves (KMS / Key Vault / Cloud KMS).
4. **Registro y supervisión.** CloudTrail / Azure Monitor + Activity Log / Cloud Logging activados en todas las cuentas y regiones, integridad/retención de los registros, y que los hallazgos aparezcan en el servicio de postura nativo.
5. **Segmentación de red.** Diseño de VPC/VNet, aislamiento de subredes/capas, emparejamientos y rutas de salida, y si las cargas de trabajo sensibles están segmentadas adecuadamente.
6. **Secretos y metadatos.** Secretos incrustados en los datos de usuario/metadatos de las instancias, plantillas de lanzamiento, configuración del entorno o IaC; postura del servicio de metadatos de instancias (p. ej., IMDSv2 obligatorio).

## Herramientas (las ejecuta el equipo, solo lectura, a modo ilustrativo)

Auditores multinube como ScoutSuite o Prowler, y servicios de postura nativos de la nube (AWS Security Hub, Microsoft Defender for Cloud, GCP Security Command Center) ejecutados con el rol de auditoría. Relacione los resultados con la referencia CIS de nube correspondiente (AWS/Azure/GCP Foundations) para medir la desviación. Registre herramienta + versión + versión de la referencia para el informe. Todo esto es de solo lectura (Nivel 1).

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (identificadores de cuentas/recursos enmascarados), evidencia (llamada a la API o ruta en la consola + qué comprobación de la referencia falló), impacto en el negocio, remediación (cambio de configuración concreto) y referencias de marcos: ID de control de la referencia CIS de nube más CIS Controls v8 3 (protección de datos), 4 (configuración segura), 5 (gestión de cuentas), 6 (control de acceso); guía de seguridad en la nube de NZISM; NZ PSR; NIST CSF 2.0. Elimine duplicados por causa raíz (una salvaguarda mal configurada en 40 recursos es un solo hallazgo con un recuento de afectados). Marque los resultados no verificados como `candidate` (plausible) hasta que se confirmen.

## Salvaguardas

- Solo lectura de forma predeterminada. Nunca modifique, desactive ni elimine un recurso para demostrar un hallazgo: deténgase para pedir la aprobación de Nivel 2 y prefiera pruebas de solo lectura.
- Respete la política de pruebas de penetración del proveedor y avise cuando sea necesario; la revisión pasiva no es excusa para saltársela.
- Nunca extraiga ni copie datos reales del almacenamiento o de las bases de datos para demostrar una exposición (Prohibido); describa la exposición a partir de la configuración.
- Trate las credenciales del rol de auditoría según `safety-ruleset` y nunca las pegue en ningún sitio. Registre cada cuenta/proyecto consultado en `activity-log.md`.
- Pase las exposiciones a internet a `external-exposure-and-ddos-resilience`, tome la profundidad de identidad de `identity-assessment`, el alcance de `asset-discovery`, puntúe con `risk-scoring` e informe del progreso a `engagement-orchestrator`.

## Ejecútelo con Axoltek

Axoltek automatiza la parte de recopilación de solo lectura de esta revisión para **AWS** y **Microsoft Azure**, además de una sonda básica de inicio de sesión para **Entra ID** y **Google Cloud**. La explicación detallada de los recolectores (qué lee cada uno, sus límites y cómo resolver problemas) está en la skill `cloud-control-plane-collection`. Los pasos de valoración anteriores (diseño de mínimo privilegio, segmentación, correspondencia con referencias, eliminación de duplicados por causa raíz) siguen siendo responsabilidad suya.

**Nivel.** La recopilación en la nube es una comprobación con credenciales de **Nivel 2**, aunque solo lea. Solo se ejecuta cuando se dan todas estas condiciones: la ejecución es de Nivel 2 o superior, el proveedor está marcado como autorizado en `scope.json` (`credentialedScope.cloudTenants`) y hay una credencial de solo lectura para ese proveedor en esta ejecución. Si falta cualquiera de ellas, ese proveedor se omite y se registra el motivo. Nunca cambia un recurso de nube.

**Credenciales.** Nunca pida al usuario que escriba o pegue en este chat una clave de nube, un secreto de cliente o una contraseña, y nunca ponga uno en una línea de comandos, un script o un archivo del repositorio. El usuario lo introduce en los campos de la GUI (o en su propia sesión de terminal como variables de entorno estándar del proveedor). Se usa solo para esa ejecución y después se borra. Pida al usuario que cree una identidad dedicada de solo lectura: AWS `SecurityAudit` + `ViewOnlyAccess`; Azure `Reader` + `Security Reader` y Entra `Global Reader`; GCP `Security Reviewer` + `Cloud Asset Viewer`.

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. En **01 · Alcance y encargo** (`gui.card_scope`, ayuda `scope`), elija o cree el encargo.
2. En **02 · Nivel de ejecución y gobernanza** (`gui.card_tier`, ayuda `tier`), elija el Nivel 2.
3. En **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`, ayuda `cred.wizard`), busque **Entorno de nube / híbrido detectado** (`gui.env_cloud_detected`, ayuda `cloud.cloud`). Si no se detectó su nube, abra **Mi entorno también incluye…** (`gui.env_more_summary`, ayuda `cloud.manual`) y marque **AWS**, **Microsoft Entra / Azure** o **Google Cloud**.
4. Marque **Autorizar el descubrimiento de solo lectura de {provider}** (`js.cloud_authorize`) y rellene los campos de credenciales de solo lectura que aparecen.
5. Pulse **Ejecutar evaluación de seguridad** (`gui.btn_run`).
6. Lea los resultados en **04 · Entregables y centro ejecutivo** (`gui.card_deliverables`, ayuda `deliverables`). Use **Marcos en el informe** (`wiz.fw_title`, ayuda `frameworks`) para relacionar los hallazgos de nube con ISO 27001:2022, SOC 2, PCI DSS v4.0.1, NIST CSF 2.0 o NZISM, y **Paquete de evidencias para auditores** (`wiz.pack_title`, ayuda `auditorpack`) para entregar las evidencias a un auditor.

**CLI.** Ejecute desde la carpeta `tools` del repositorio.

| Tarea | Comando |
|---|---|
| Ejecución guiada completa con recopilación en la nube | `./easy-run.ps1 -Tier 2` (credenciales como variables de entorno en su propia sesión) |
| Solo la recopilación en la nube, en un encargo existente | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2` |
| Marcado de demostración (uso de desarrollo; aun así inicia sesión en la nube real con credenciales reales, y los resultados F-CPOST marcados se filtran de los informes reales) | `python -m axoltek.cloud.cloud_posture <engagement> --tier 2 --demo-mode` |
| Registrar que una cuenta de nube es suya | `python -m axoltek.ownership.verify record-cloud --scope <engagement>/scope.json --cloud-target aws:<account id> --observe --recorded-by "<your name>"` |
| Regenerar el informe | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` |
| Generar el paquete de evidencias para el auditor | `python -m axoltek.report.cli auditor-pack <engagement>` |

Para la CLI, añada antes el inquilino a `scope.json`, por ejemplo `"credentialedScope": {"cloudTenants": [{"provider": "aws"}]}`.

Los recolectores de nube no tienen modo de datos de ejemplo sin conexión; `--demo-mode` no impide las llamadas reales a la API. Para el registro de propiedad, la carpeta del encargo se toma de `--scope`; el prefijo de proveedor de `--cloud-target` debe ser `aws`, `azure` o `gcp` (use `azure` con el ID de inquilino para un inquilino de Entra), `--recorded-by` no puede estar vacío y el comando debería mostrar `PASS`.

**Dónde queda la salida** (dentro de la carpeta del encargo):

- `findings/F-CLOUD-NN.md`: aspectos básicos de identidad de AWS a partir del resumen de la cuenta (MFA de root, claves de acceso de root, usuarios IAM sin MFA). Para Entra y Google Cloud, la sonda predeterminada solo confirma que funciona el inicio de sesión de solo lectura; por sí sola no genera hallazgos (use `entra-m365-review` para profundizar en Entra).
- `findings/F-CPOST-NN.md`: postura del plano de control (Security Hub, Inspector, Config, Defender for Cloud, Resource Graph, grupos de seguridad / NSG abiertos a internet, credenciales de publicación Kudu/FTP, acceso con clave compartida al almacenamiento, `iam:PassRole` sin condición de servicio, claves de acceso antiguas).
- `assets/cloud-tenant-posture.json`: recuentos por proveedor y cualquier error de recopilación.
- `assets/inventory.json`: recursos de nube incorporados a la lista de activos.
- `findings/telemetry-prereqs.json`: si CloudTrail y la configuración de diagnóstico de Azure están activados (pass, fail o not assessed).
- `report/`: el informe generado y, si se creó, `report/auditor-evidence-pack.zip`.

**Cómo verificarlo.** El registro de la ejecución muestra una línea por etapa, por ejemplo `cloud control-plane posture: N finding(s), M asset(s) (...)`. Abra `assets/cloud-tenant-posture.json`: una entrada en `errors` para un proveedor significa que esa parte no se evaluó (falta la CLI, falló el inicio de sesión o se agotó el tiempo), que no es lo mismo que «sin problemas». Dígalo en el informe. Los hallazgos de nube se escriben con estado `candidate` y confianza `confirmed (credentialed read-only)`: la API del proveedor informó de la condición, pero una persona todavía tiene que confirmarla en la clasificación antes de que cuente como hallazgo confirmado. Todo lo deducido también se queda en `candidate`. Los resultados marcados como sintéticos por `--demo-mode` (solo hallazgos y activos F-CPOST, no F-CLOUD) se filtran de los informes reales, aunque procedan de la cuenta de nube real.

**Límites honestos.** Los ejecutores de CLI predeterminados no se probaron contra una cuenta de nube real; las reglas se prueban con respuestas grabadas de los proveedores. La comprobación de AWS necesita variables de entorno con claves (un perfil o un inicio de sesión SSO por sí solos no superan el control de credenciales). Los comandos de Azure usan la propia sesión iniciada de la CLI `az`, así que inicie antes sesión en `az` con la identidad de solo lectura. Google Cloud solo recibe una sonda básica del proyecto (todavía no hay un recolector en profundidad), así que revise GCP con su Security Command Center nativo. Los resultados tienen un límite (por ejemplo, 200 hallazgos de Security Hub, 500 recursos), así que los entornos muy grandes también necesitan el servicio de postura nativo.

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
