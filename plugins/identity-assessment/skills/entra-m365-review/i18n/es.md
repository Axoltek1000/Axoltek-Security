<!-- translation: lang=es source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revisión de Entra ID / M365

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

La identidad en la nube es la joya de la corona de un inquilino (tenant) moderno: Entra ID gestiona el acceso a los buzones, los archivos y todas las aplicaciones SaaS detrás del inicio de sesión único. Un solo Global Admin permanente, una vía de autenticación heredada sin proteger o una concesión OAuth ilícita pueden hacerse en silencio con el inquilino. Esta revisión encuentra esas carencias de forma defensiva y empareja cada una con su corrección.

**Requisitos previos:** alcance superado, los inquilinos objetivo están en `engagement/scope.md` y usted trabaja bajo `safety-ruleset`. La revisión de solo lectura mediante Microsoft Graph y los portales de administración con un rol de lector de mínimo privilegio es de Nivel 1 (autónoma). Cualquier cambio de directiva, activación de rol o prueba de credenciales/MFA es de Nivel 2 (aprobación humana explícita, sin riesgo de bloqueo, preferiblemente con pruebas de solo lectura). Las acciones destructivas, la denegación de servicio o la exfiltración de datos están Prohibidas en todos los niveles. Los inquilinos híbridos interactúan con el entorno local: combínela con `active-directory-review`.

## Roles privilegiados y acceso condicional

- Revise las asignaciones de roles privilegiados: cuente los Global Admins (objetivo: un grupo pequeño y con nombre) y compruebe si los roles son **permanentes** o **aptos** mediante PIM con aprobación y límites de activación. Corrección: pasar los administradores permanentes a aptos/JIT, exigir MFA al activar y mantener entre dos y cuatro Global Admins.
- Evalúe la cobertura del acceso condicional en busca de huecos: MFA exigida en todas partes (no solo en algunas aplicaciones), autenticación heredada bloqueada, requisitos de cumplimiento del dispositivo / dispositivo administrado, directivas de inicio de sesión basadas en el riesgo y ninguna exclusión accidental de «todos los usuarios». Corrección: cerrar las directivas en modo de solo informe o sin asignar; verificar que no hay huecos de cobertura.
- Confirme si se usan los valores predeterminados de seguridad o un acceso condicional personalizado: un inquilino sin ninguno de los dos está expuesto. Corrección: si no se usa acceso condicional personalizado, activar los valores predeterminados de seguridad.

## Métodos de autenticación, cuentas de emergencia y autenticación heredada

- Revise los métodos de MFA/sin contraseña registrados; oriente hacia los resistentes al phishing (FIDO2/claves de acceso, Windows Hello, basados en certificados) y aleje de SMS/voz. Corrección: configurar la directiva de métodos de autenticación para preferir factores resistentes al phishing.
- Verifique que existen cuentas de emergencia («break-glass»), que están excluidas del acceso condicional que podría bloquearlas, que usan credenciales largas y únicas, y que están supervisadas. Corrección: dos cuentas de emergencia solo en la nube, con alerta cuando se usen.
- Detecte los protocolos de autenticación heredada (IMAP/POP/SMTP AUTH, versiones antiguas de Office). Estos eluden la MFA. Corrección: bloquear la autenticación heredada mediante acceso condicional y desactivar los protocolos.

## Invitados, aplicaciones, consentimiento y sincronización híbrida

- Revise el acceso de invitados/externos (B2B) y la configuración entre inquilinos: derechos de invitación demasiado amplios e invitados obsoletos. Corrección: restringir quién puede invitar, revisar la configuración de colaboración externa y hacer caducar a los invitados obsoletos.
- Revise los registros de aplicaciones y las entidades de servicio, y las concesiones de consentimiento OAuth, en busca de riesgo de consentimiento ilícito (aplicaciones con demasiados permisos o sin verificar, con permisos delegados/de aplicación). Corrección: exigir el consentimiento de un administrador para los ámbitos arriesgados y restringir el consentimiento de los usuarios.
- Revise la exposición de Entra Connect / la sincronización en la nube: el servidor de sincronización es un activo de nivel 0; compruebe si se usa sincronización de hash de contraseñas o autenticación de paso a través, y que un administrador local no pueda saltar a la nube. Corrección: endurecer el host de sincronización y protegerlo como nivel 0.

Herramientas ilustrativas de solo lectura que el equipo ejecuta con autorización: Microsoft Secure Score, Maester, ScubaGear (líneas base CISA SCuBA) y consultas de solo lectura a Graph. Registre herramienta + versión. Activar realmente un rol o probar una credencial es de Nivel 2.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (identificadores de cuentas/aplicaciones enmascarados), evidencia (salida del portal/Graph o ID de la herramienta, más su nota), impacto en el negocio, remediación (ajuste concreto) y referencias de marcos (Essential Eight «Multi-factor authentication» y «Restrict administrative privileges», CIS Controls 5 y 6, NZISM, NZ PSR, NIST CSF 2.0 Protect/Detect). Los organismos de Nueva Zelanda también deberían alinearse con las líneas base de endurecimiento de M365 pertinentes. Trate cualquier credencial descubierta según `safety-ruleset`: enmascárela y nunca la pegue.

## Ejecútelo con Axoltek

Sea honesto con el usuario sobre la cobertura: **hoy la mayor parte de esta revisión es solo metodología.** Axoltek todavía no lee el acceso condicional, PIM, los métodos de autenticación, los invitados, las concesiones de consentimiento OAuth, los inicios de sesión con autenticación heredada, las cuentas de emergencia ni la configuración de Entra Connect. Haga esas comprobaciones a mano con las herramientas de solo lectura mencionadas arriba y regístrelas usted mismo como hallazgos.

**Qué automatiza Axoltek (Nivel 2, solo lectura).** El recolector de nube (`axoltek.cloud.cloud_posture`) se ejecuta en la fase 5 de una ejecución de Nivel 2 cuando Microsoft Entra / Azure está autorizado en el alcance del encargo y se han proporcionado los datos del lector. Este recolector:

- ejecuta una sonda de solo lectura para confirmar que el acceso de lector funciona y aplica dos reglas iniciales (sin valores predeterminados de seguridad ni MFA por acceso condicional; más de cinco Global Administrators) solo cuando esas señales están disponibles;
- lee los recursos de la suscripción de Azure mediante Resource Graph y Defender for Cloud (por ejemplo, acceso con clave compartida al almacenamiento, credenciales de publicación básicas de aplicaciones web, puertos de administración abiertos);
- registra «Entra ID sign-in and audit logs exported by a diagnostic setting» (`D0-ENTRA-DIAG-SETTINGS`) como **no evaluado**, porque la lista de permitidos de solo lectura no puede leerlo. Compruébelo en el centro de administración de Entra.

El recolector usa la CLI de Azure (`az`). Asegúrese de que `az` está instalada y de que el operador ha iniciado sesión, en su propio terminal, en el inquilino autorizado y solo con un rol de lector.

**Las credenciales se quedan fuera del chat.** El secreto de cliente del registro de aplicación se escribe únicamente en la GUI. Se pasa a la ejecución solo para esa ejecución y nunca se guarda. **Nunca pida al usuario que escriba un secreto, una contraseña o un token en el chat**, y nunca ponga uno en una línea de comandos. Si el usuario empieza a compartir uno, deténgalo e indíquele el campo de la GUI.

**Ruta en la GUI** (`python tools/gui_server.py`, o `easy-gui.bat` / `easy-gui.sh`):

1. Tarjeta `gui.card_scope` («01 · Alcance y encargo», ayuda `scope`): configure y autorice el encargo (`gui.btn_apply_auth`, ayuda `scope.authorize`).
2. Tarjeta `wiz.cw_title` («Revisar el interior de sus equipos (comprobaciones con credenciales)», ayuda `cred.wizard`): si no aparece `gui.env_cloud_detected` («Entorno de nube / híbrido detectado», ayuda `cloud.cloud`), abra `gui.env_more_summary` (ayuda `cloud.manual`) y marque `gui.env_opt_entra` («Microsoft Entra / Azure»). Marque «Autorizar el descubrimiento de solo lectura de Microsoft Entra / Azure» y rellene Azure Client ID, Azure Tenant ID y Azure Client Secret de un registro de aplicación **solo de lectura**.
3. Tarjeta `gui.card_tier` («02 · Nivel de ejecución y gobernanza», ayuda `tier`): elija el Nivel 2.
4. Pulse `gui.btn_run` («Ejecutar evaluación de seguridad») y lea la tarjeta `gui.card_deliverables` (ayuda `deliverables`).

En los inquilinos híbridos, ejecute también `active-directory-review`; el servidor de Entra Connect es un activo de nivel 0.

**CLI** (desde la carpeta `tools`, porque los módulos de Python no están instalados como paquete, así que la carpeta del encargo queda un nivel más arriba; solo se ejecuta con Nivel 2 o superior, cuando el inquilino está autorizado en `scope.json` bajo `credentialedScope.cloudTenants` y los datos del lector están en el entorno del proceso, que la GUI define para una sola ejecución):

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

Si no hay datos del lector, el módulo muestra una nota «skipped» (omitido) y no escribe nada. Es seguro y es lo esperado.

**Dónde queda la salida** (dentro de la carpeta del encargo):

| Archivo | Qué contiene |
|---|---|
| `assets/cloud-tenant-posture.json` | Resultados normalizados del plano de control, con sello de procedencia |
| `findings/F-CLOUD-*.md` | Reglas iniciales de identidad (MFA básica, número de Global Admins) cuando existen las señales |
| `findings/F-CPOST-*.md` | Hallazgos del plano de control de Azure |
| `findings/telemetry-prereqs.json` | Requisitos previos de registro, incluida la configuración de diagnóstico de Entra no evaluada |
| `report/posture-report.html` | El informe, con vistas de carencias por marco |

**Confirmado frente a potencial.** Un ajuste leído del inquilino es un hecho confirmado. Una comprobación que el recolector no pudo leer es «no evaluada», nunca «superada». Los hallazgos manuales que añada deben indicar qué herramienta y versión produjeron la evidencia.

**Marcos y evidencias.** Elija los marcos en `wiz.fw_title` («Marcos en el informe», ayuda `frameworks`). Prepare la entrega al auditor en `wiz.pack_title` («Paquete de evidencias para auditores», ayuda `auditorpack`) o, desde la carpeta `tools`, con `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Cómo comprobar el resultado.** Abra `assets/cloud-tenant-posture.json` y confirme que el inquilino de Entra/Azure aparece sin ninguna nota de error. Si el registro de la ejecución dice «no authorized cloud tenants in scope» o «no credentials in environment», corrija la autorización o los datos del lector y vuelva a ejecutar.

## Salvaguardas

- Por defecto, revisión de solo lectura con un lector de mínimo privilegio; nunca cambie directivas de acceso condicional, roles ni la configuración del inquilino durante la revisión.
- Nada de pruebas de credenciales o MFA, ni de rociado de contraseñas, sin aprobación de Nivel 2 y un plan sin riesgo de bloqueo (respete Smart Lockout; limite la velocidad).
- Nunca exfiltre datos ni tokens del inquilino. Registre cada acción en `activity-log.md`; escale los pasos dudosos mediante `engagement-orchestrator`.

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `gui.btn_apply_auth` | Apply Authorization | Aplicar autorización |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | Entorno de nube / híbrido detectado |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | Mi entorno también incluye… (revelar manualmente si no se detecta automáticamente) |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
<!-- labels:end -->
