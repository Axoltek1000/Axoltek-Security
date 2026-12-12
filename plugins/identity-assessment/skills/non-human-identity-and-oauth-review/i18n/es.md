<!-- translation: lang=es source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revisión de la postura de identidades no humanas (NHI) y del consentimiento OAuth

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

En las grandes empresas y en las medianas actuales, las identidades no humanas (cuentas de servicio, registros de aplicaciones de Entra, roles IAM de AWS, cuentas de servicio de Kubernetes, tokens de CI/CD e integraciones OAuth) superan a los empleados humanos entre 10 y 50 veces. Como las NHI no pueden usar MFA interactiva y rara vez rotan sus credenciales, son el principal vector de persistencia y de escalada de privilegios en las brechas de nube e híbridas (como las campañas de Midnight Blizzard y Scattered Spider).

**Requisitos previos:** `scope-and-authorization` superado y trabajo bajo `safety-ruleset`.

## Nivel 1 — Inventario autónomo de solo lectura de NHI y OAuth
1. **Concesiones de consentimiento de aplicaciones OAuth en Entra ID / M365 y Google Workspace:**
   - Enumere todas las aplicaciones empresariales (`ServicePrincipal`) y las `OAuth2PermissionGrants`.
   - Señale los permisos delegados o de aplicación de alto riesgo concedidos a editores no verificados o de terceros: `Mail.ReadWrite`, `Mail.Send`, `Files.ReadWrite.All`, `Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory` y `AppRoleAssignment.ReadWrite.All`.
   - Confirme si el **consentimiento de los usuarios** está desactivado o restringido a editores verificados con un flujo de aprobación de administrador (`CIS M365 5.1.5`).
2. **Higiene de credenciales de entidades de servicio y registros de aplicaciones:**
   - Identifique los registros de aplicaciones y las entidades de servicio que tienen credenciales de contraseña activas (secretos de cliente) o certificados con caducidad superior a 365 días, o varios secretos superpuestos que nunca se rotan.
   - Señale cualquier entidad de servicio con roles de directorio de nivel 0 asignados (`Global Administrator`, `Application Administrator`, `Cloud Application Administrator`, `Privileged Role Administrator`).
3. **Cuentas de servicio de AD local:**
   - Identifique las cuentas de usuario interactivas que se usan como cuentas de servicio (`servicePrincipalName` con valor + `DONT_EXPIRE_PASSWORD`). Recomiende migrar a **cuentas de servicio administradas de grupo (gMSA)** o **cuentas de servicio administradas delegadas (dMSA)**.
4. **Federación de identidades de carga de trabajo en la nube (AWS / Azure / GCP):**
   - Audite las claves de acceso estáticas de usuarios IAM (`AKIA...`), las claves JSON de cuentas de servicio de GCP y las claves de cuentas de almacenamiento de Azure. Recomiende sustituir los secretos estáticos por **federación de identidades de carga de trabajo OIDC** de corta duración para GitHub Actions, GitLab CI y pods de AKS/EKS/GKE.

## Nivel 2 — Validación de tokens y ámbitos aprobada por el operador
Requiere aprobación explícita del operador en `approvals.json`:
1. **Verificación de NHI inactivas y con demasiados privilegios:**
   - Correlacione los registros de inicio de sesión y de actividad (inicios de sesión de entidades de servicio de Entra, AWS IAM Access Advisor, GCP Policy Analyzer) con los permisos concedidos para identificar concesiones de privilegios altos que no se usan y que se pueden revocar.

## Nivel 3 — Verificación, muy restringida, de la detección de amenazas a la identidad (ITDR)
Requiere la firma doble de Admin + CISO, aviso al SOC y una ventana de cambios:
1. **Verificación de alertas de consentimiento OAuth y de reutilización de tokens:**
   - Registre una aplicación de prueba inofensiva en un inquilino canario/no productivo, o simule una solicitud anómala de token de una entidad de servicio desde un ASN inesperado, para verificar que Microsoft Defender for Cloud Apps / el SIEM disparan de inmediato una alerta de gravedad alta (`MITRE T1528`, `T1098.001`).

## Referencias de marcos
- **MITRE ATT&CK:** `T1528` (Steal Application Access Token), `T1550.001` (Use Alternate Authentication Material: Application Access Token), `T1098.001` (Additional Cloud Credentials)
- **OWASP Non-Human Identities Top 10 (2025):** NHI1 (baja inadecuada), NHI2 (filtración de secretos), NHI3 (NHI de terceros vulnerables), NHI5 (NHI con demasiados privilegios)
- **CIS Controls v8 y CISA SCuBA:** Control 5.2, 5.3, 6.8; CISA MS.AAD.5.1v1

## Ejecútelo con Axoltek

Sea honesto con el usuario sobre la cobertura. Hoy Axoltek solo automatiza la parte local de esta revisión. **Las entidades de servicio, los registros de aplicaciones, los secretos de cliente, las concesiones de consentimiento OAuth, Google Workspace, las claves de acceso a la nube y la federación de cargas de trabajo son solo metodología**: revíselos a mano con herramientas de solo lectura y registre usted mismo los hallazgos.

**Qué está automatizado.**

- **Nivel 1, solo lectura:** la fase 3b de cada ejecución completa (`tools/Invoke-ExpandedDiscovery.ps1`, módulo 2) cuenta las cuentas de usuario que tienen SPN (cuentas de servicio que deberían pasar a gMSA o dMSA) y cuenta las gMSA. Necesita que el PC de evaluación esté unido al dominio y que el dominio figure en `engagement/scope.json` bajo `identityScope.adDomains`. Consulte `active-directory-review`.
- **Nivel 2, `T2-NHI-OAUTH-01`:** reutiliza esa evidencia del directorio. No envía nada nuevo. `GAP_CONFIRMED` significa que existen cuentas de usuario con SPN; `CONTROL_VERIFIED` significa que no se encontró ninguna **solo para esa comprobación**. Su resumen indica que no se evaluaron las entidades de servicio ni las concesiones de consentimiento OAuth; repítalo en el informe.
- **Nivel 3, `T3-NHI-CANARY-01`:** solo un plan, registrado como `NOT_EXECUTED`; no se envía nada. El operador realiza el inicio de sesión canario de la identidad de carga de trabajo en una ventana de cambios aprobada y después registra lo que hizo el SIEM (vea la CLI más abajo).
- **Secretos en código y configuración:** consulte `secrets-and-exposure-scanning` para las claves y los secretos de cliente filtrados en repositorios.

**Los secretos se quedan fuera del chat.** Nunca pida al usuario que escriba en el chat un secreto de cliente, una clave de acceso, un token o una contraseña, y nunca ponga uno en una línea de comandos. Registre solo el ID, el propietario y la fecha de caducidad del secreto, enmascarados según `safety-ruleset`.

**Ruta en la GUI** (`python tools/gui_server.py`, o `easy-gui.bat` / `easy-gui.sh`):

1. Tarjeta `gui.card_scope` («01 · Alcance y encargo», ayuda `scope`): configure y autorice el encargo (`gui.btn_apply_auth`, ayuda `scope.authorize`).
2. Tarjeta `gui.card_tier` («02 · Nivel de ejecución y gobernanza», ayuda `tier`): elija el Nivel 2 y, en `gui.legend_t2` (ayuda `tier.tasks`), marque `T2-NHI-OAUTH-01`. Para el Nivel 3, la doble aprobación está en `gui.tier3_heading` (ayuda `tier.tier3`), donde se puede marcar `T3-NHI-CANARY-01`.
3. Pulse `gui.btn_run` («Ejecutar evaluación de seguridad») y lea la tarjeta `gui.card_deliverables` (ayuda `deliverables`).

**CLI** (desde la raíz del repositorio):

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

Los módulos de Python se ejecutan desde la carpeta `tools` (no están instalados como paquete), así que la carpeta del encargo queda un nivel más arriba:

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

La atestación se rechaza a menos que antes se haya ejecutado la tarea de Nivel 3, y una atestación existente nunca se sobrescribe en silencio.

**Dónde queda la salida** (dentro de la carpeta del encargo):

| Archivo | Qué contiene |
|---|---|
| `assets/ad-identity-posture.json` | Cuentas de usuario con SPN y número de gMSA |
| `assets/tier23-validation-results.json` | Resultados y atestaciones de `T2-NHI-OAUTH-01` y `T3-NHI-CANARY-01` |
| `findings/F-*.md` | «Service accounts use SPN-bearing user accounts instead of gMSA» y hallazgos de identidad relacionados |
| `report/posture-report.html` | El informe |

**Confirmado frente a potencial.** Un SPN en una cuenta de usuario es un hecho confirmado; no se sabe si su contraseña es débil a menos que una prueba aprobada lo haya demostrado. `TELEMETRY_VERIFIED` solo procede de una atestación del operador, nunca de una sonda por sí sola.

**Marcos y evidencias.** Elija los marcos en `wiz.fw_title` («Marcos en el informe», ayuda `frameworks`) y prepare la entrega al auditor en `wiz.pack_title` («Paquete de evidencias para auditores», ayuda `auditorpack`) o, desde la carpeta `tools`, con `python -m axoltek.report.cli auditor-pack ../engagement`.

**Cómo comprobar el resultado.** En `assets/tier23-validation-results.json`, busque `T2-NHI-OAUTH-01`. Si su resultado es `NOT_EXECUTED`, no se leyó el directorio: corrija `identityScope.adDomains` y vuelva a ejecutar. Asegúrese de que el informe dice con claridad qué áreas de NHI se revisaron a mano y cuáles no se revisaron en absoluto.

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `gui.btn_apply_auth` | Apply Authorization | Aplicar autorización |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Gobernanza de doble aprobación de Nivel 3 & registro de auditoría |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
<!-- labels:end -->
