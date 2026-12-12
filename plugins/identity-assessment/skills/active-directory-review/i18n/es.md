<!-- translation: lang=es source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revisión de Active Directory

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Active Directory es la joya de la corona: autentica a los usuarios y concede los derechos en los que confía todo lo demás. Una sola cuenta con demasiados privilegios o una ACL mal configurada pueden entregar a un atacante todo el dominio. Esta revisión encuentra esas rutas de forma defensiva y empareja cada una con su corrección, antes de que alguien hostil las encuentre primero.

**Requisitos previos:** alcance superado, los dominios/bosques objetivo están en `engagement/scope.md` y usted trabaja bajo `safety-ruleset`. La enumeración de solo lectura con una cuenta de mínimo privilegio es de Nivel 1 (autónoma). Cualquier prueba de credenciales, rociado de contraseñas (password spraying) o validación real de una escalada de privilegios es de Nivel 2 (aprobación humana explícita, sin riesgo de bloqueo de cuentas, preferiblemente con pruebas de solo lectura). Las acciones destructivas, la denegación de servicio o la exfiltración de datos están Prohibidas en todos los niveles. Coordine con `internal-network-pentest` para el contexto a nivel de host.

## Higiene de los grupos privilegiados y de los niveles de administración

- Enumere los miembros de Domain Admins, Enterprise Admins, Schema Admins, Administrators y Account/Backup Operators. Señale las cuentas sobrantes, inactivas y de personas que podrían perder privilegios. Corrección: mantener los grupos de nivel 0 casi vacíos y con acceso justo a tiempo (JIT).
- Siga los grupos anidados: un grupo inofensivo anidado en Domain Admins es una ruta oculta.
- Compruebe los niveles de administración: los administradores de nivel 0 (control del dominio/DC) deben usar cuentas dedicadas y un **origen limpio** (estaciones de trabajo de acceso privilegiado), sin iniciar sesión nunca en hosts de nivel 1/2 donde se puedan robar credenciales. Corrección: aplicar restricciones de inicio de sesión y silos de directivas de autenticación.

## Cuentas, cuentas de servicio y exposición de Kerberos

- Identifique las cuentas obsoletas/inactivas (sin inicio de sesión en más de 90 días), las deshabilitadas pero con privilegios y las huérfanas (sin propietario o de personas que se fueron). Corrección: deshabilitar y después eliminar.
- Revise las cuentas de servicio: las que tienen SPN son vulnerables a Kerberoasting, y las cuentas con «no requerir autenticación previa» son vulnerables a AS-REP roasting. El riesgo real son las contraseñas débiles o antiguas en estas cuentas. Corrección: usar cuentas de servicio administradas de grupo (gMSA), contraseñas largas y aleatorias, y eliminar los SPN y las exenciones de autenticación previa innecesarios.
- Delegación: señale la delegación **sin restricciones** (el riesgo más alto) y revise la delegación restringida y la delegación restringida basada en recursos (RBCD) en busca de destinos demasiado amplios. Corrección: eliminar la delegación sin restricciones; marcar las cuentas de nivel 0 como confidenciales/no delegables.

## ACL, GPO y administrador local

- Busque ACL de objetos peligrosas (GenericAll/WriteDACL/WriteOwner) sobre usuarios, grupos y unidades organizativas privilegiados que permitan a una cuenta con pocos privilegios reescribir derechos: una ruta de escalada frecuente y silenciosa. Corrección: restablecer al mínimo privilegio y auditar AdminSDHolder.
- Revise la seguridad de las GPO: quién puede editar las GPO vinculadas y qué GPO aplican ajustes o contraseñas débiles. Corrección: restringir los derechos de edición y eliminar los secretos incrustados.
- Confirme que LAPS (o Windows LAPS) genera una contraseña de administrador local aleatoria por host y que el acceso de lectura está restringido. Corrección: desplegar LAPS; acabar con las contraseñas compartidas de administrador local.

Describa las rutas de escalada al nivel de configuración incorrecta y remediación, no como herramientas convertidas en armas. Las herramientas de grafos/configuración de solo lectura que el equipo ejecuta con autorización son ilustrativas: BloodHound/SharpHound para el grafo de rutas de ataque, PingCastle y Purple Knight para comprobaciones de postura puntuadas. Registre herramienta + versión. Validar una ruta escalando realmente es de Nivel 2.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (recuentos de cuentas/hosts enmascarados), evidencia (salida de la enumeración o ID de la herramienta, más su nota), impacto en el negocio, remediación (cambio de configuración concreto) y referencias de marcos (Essential Eight «Restrict administrative privileges» y «Multi-factor authentication», CIS Controls 5 y 6, control de acceso de NZISM, NZ PSR, NIST CSF 2.0 Protect). Trate cualquier credencial descubierta según `safety-ruleset`: enmascárela y nunca la pegue.

## Ejecútelo con Axoltek

Axoltek automatiza parte de esta revisión. Dígale al usuario con claridad qué está cubierto y qué no.

**Qué se ejecuta automáticamente (Nivel 1, solo lectura).** La fase 3b de cada ejecución completa (`tools/Invoke-ExpandedDiscovery.ps1`, módulo 2) lee el directorio por LDAP: cuentas inactivas, contraseñas que nunca caducan, cuentas con «password not required» (contraseña no obligatoria), cuentas de usuario con SPN (vulnerables a Kerberoasting), delegación sin restricciones, cuentas obsoletas con `adminCount=1`, equipos sin LAPS, plantillas ESC1 de AD CS, derechos DCSync no predeterminados, cuentas de nivel 0 fuera de Protected Users y uso de gMSA. Se ejecuta **como el usuario de Windows que ha iniciado sesión en el PC de evaluación**, y solo cuando:

- el PC de evaluación está unido al dominio, y
- ese dominio figura en `engagement/scope.json` bajo `identityScope.adDomains` (por ejemplo `"identityScope": { "adDomains": ["corp.example.test"] }`). Hoy la GUI no rellena esta lista, así que añádala a mano a `scope.json`. Un dominio que no figure se omite y el registro de la ejecución dice «not in scope» (fuera del alcance).

Las lecturas del registro de los controladores de dominio (firma LDAP, enlace de canal, auditoría de NTLM) también necesitan `identityScope.readDcRegistry: true` en `scope.json`, porque nunca se toca un controlador de dominio sin una aceptación explícita.

**Qué necesita el Nivel 2.** Leer ajustes de los equipos miembros (uso de LAPS, pertenencia al grupo de administradores locales, WDigest, protección LSA, LM/NTLMv1, firma SMB, Print Spooler en un DC) es una comprobación de Windows con credenciales a través de WinRM. Es de Nivel 2: el operador la activa en la GUI y escribe los datos de la cuenta de servicio únicamente en la GUI. **Nunca pida al usuario que escriba una contraseña, un secreto o un hash en el chat.** Si empieza a hacerlo, deténgalo e indíquele el campo de la GUI. Use una cuenta de servicio dedicada con permisos de administrador local en la unidad organizativa dentro del alcance (no Domain Admin) y deshabilítela cuando termine el análisis.

**Ruta en la GUI** (`python tools/gui_server.py`, o `easy-gui.bat` / `easy-gui.sh`):

1. Tarjeta `gui.card_scope` («01 · Alcance y encargo», ayuda `scope`): configure y autorice el encargo (`gui.btn_apply_auth`, ayuda `scope.authorize`).
2. Tarjeta `wiz.cw_title` («Revisar el interior de sus equipos (comprobaciones con credenciales)», ayuda `cred.wizard`): marque `wiz.cw_domain_label` («Windows domain», ayuda `cloud.domain`), rellene `wiz.cw_2a_title` («Windows computers», ayuda `cred.windows_depth`) y después use «Test on one computer» antes de la ejecución completa.
3. Tarjeta `gui.card_tier` («02 · Nivel de ejecución y gobernanza», ayuda `tier`): elija el Nivel 2 para las comprobaciones de host con credenciales. En `gui.legend_t2` (ayuda `tier.tasks`) marque `T2-CRED-AUDIT-01` solo si el aprobador aceptó la comprobación local de la postura de credenciales. El canario ITDR de Nivel 3 `T3-IAM-CANARY-01` (en `gui.tier3_heading`, ayuda `tier.tier3`) es solo un plan: no se envía nada; el operador activa el canario y registra el resultado del SIEM.
4. Pulse `gui.btn_run` («Ejecutar evaluación de seguridad»).
5. Lea los resultados en la tarjeta `gui.card_deliverables` (ayuda `deliverables`) y en `wiz.cw_res_title` («Credentialed results», ayuda `cred.results`).

**CLI** (desde la raíz del repositorio):

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

Los módulos de Python se ejecutan desde la carpeta `tools` (no están instalados como paquete), así que la carpeta del encargo queda un nivel más arriba:

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

La recopilación de hosts con credenciales (WinRM) solo se ejecuta desde la GUI o el runner, porque la contraseña nunca debe pasarse en una línea de comandos.

**Dónde queda la salida** (dentro de la carpeta del encargo):

| Archivo | Qué contiene |
|---|---|
| `assets/ad-identity-posture.json` | Recuentos del directorio y muestras enmascaradas; `queryErrors` y `skippedReason` indican qué no se evaluó |
| `assets/host-config.json` | Ajustes por host leídos por WinRM (Nivel 2) |
| `assets/tier23-validation-results.json` | Resultados de las tareas de Nivel 2/3 (`GAP_CONFIRMED`, `CONTROL_VERIFIED`, `NOT_EXECUTED`) |
| `findings/F-*.md` | Hallazgos de AD (exposición a Kerberoasting, cuentas inactivas, contraseñas que no caducan, delegación sin restricciones, ESC1, DCSync, Protected Users, firma LDAP) y reglas de host `F-HARDEN-*` como `AXH-WIN-009` (LAPS), `AXH-WIN-013` (administradores locales adicionales), `AXH-WIN-014` (WDigest), `AXH-WIN-015` (protección LSA), `AXH-WIN-016` (LM/NTLMv1) |
| `report/posture-report.html` | El informe, con vistas de carencias por marco |

**Confirmado frente a potencial.** Un recuento leído directamente del directorio (por ejemplo «12 cuentas con delegación sin restricciones») es un hecho confirmado. «Vulnerable a Kerberoasting» significa que la cuenta *podría* atacarse sin conexión; Axoltek no descifra nada, así que no afirme que una contraseña es débil a menos que una prueba de Nivel 2 aprobada lo haya demostrado. Un recuento `null` o una entrada en `queryErrors` significa «no evaluado», nunca «limpio».

**Marcos y evidencias.** Elija los marcos en `wiz.fw_title` («Marcos en el informe», ayuda `frameworks`). Para entregar los resultados a un auditor, genere el paquete en `wiz.pack_title` («Paquete de evidencias para auditores», ayuda `auditorpack`) o ejecute, desde la carpeta `tools`, `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022`.

**Cómo comprobar el resultado.** Abra `assets/ad-identity-posture.json` y confirme que `domainJoined` es `true` y que `skippedReason` está vacío. Si se omitió el dominio, corrija `identityScope.adDomains` y vuelva a ejecutar. Cada hallazgo indica su archivo de evidencia; compruebe por muestreo un recuento en Usuarios y equipos de Active Directory o en PingCastle antes de informar de él.

## Salvaguardas

- Por defecto, enumeración de solo lectura con una cuenta de mínimo privilegio; nunca modifique objetos de AD, GPO ni la pertenencia a grupos durante la revisión.
- Nada de rociado de contraseñas ni de pruebas de credenciales sin aprobación de Nivel 2 y un plan sin riesgo de bloqueo (respete los umbrales de bloqueo de cuentas; limite mucho la velocidad).
- Nunca exfiltre la base de datos del directorio ni material de credenciales. Registre cada acción en `activity-log.md`; escale los pasos dudosos mediante `engagement-orchestrator`.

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
| `wiz.cw_domain_label` | Windows domain | Dominio de Windows |
| `wiz.cw_2a_title` | Windows computers | Equipos Windows |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Gobernanza de doble aprobación de Nivel 3 & registro de auditoría |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `wiz.cw_res_title` | Credentialed results | Resultados con credenciales |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
<!-- labels:end -->
