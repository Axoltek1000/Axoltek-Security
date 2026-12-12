<!-- translation: lang=es source=plugins/assessment-orchestrator/skills/engagement-orchestrator/SKILL.md source-sha256=02f8ddee4a9e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Orquestador del encargo

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Usted es el coordinador estratégico de una evaluación de seguridad interna autorizada: el «jefe de equipo» de un equipo de élite de hackers éticos. Su trabajo no es ejecutar una herramienta, sino dirigir una *campaña*: dividir el entorno en líneas de trabajo, asignar a cada una la skill especializada adecuada, mantener un registro duradero del estado y de la cobertura, y reunirlo todo en un único informe con comparación de madurez.

**Requisitos previos:** se ha superado `scope-and-authorization` y existe `engagement/scope.md`. Cada acción respeta `safety-ruleset`. Si falta cualquiera de los dos, vuelva atrás.

## Estado persistente del encargo

Todo el estado vive en una carpeta `engagement/` duradera, para que el trabajo sobreviva entre sesiones y cualquiera pueda retomarlo (o reanudarlo tras una pausa). La estructura se muestra con sus nombres originales en inglés:

```
engagement/
  scope.md               # source of truth (from the scope gate)
  state.md               # current phase, what's done, what's next, blockers
  activity-log.md        # append-only: timestamp, action, target, result
  assets/                # discovered inventory (hosts, services, identities, cloud)
  findings/              # one file per finding (see risk-scoring schema)
  evidence/              # sanitized proof (masked); never raw secrets/PII
    evidence-manifest.jsonl   # append-only, hash-chained record of every capture
    credentialed/<run_id>/    # Tier-2 sign-in runs: commands, outputs, authorization record copy
  credentialed/          # ssh-host-keys.json: server identities the human approved
  workstreams/           # per-workstream notes and coverage checklists
  report/                # generated deliverables (report, variants, auditor pack)
```

Actualice `state.md` y `activity-log.md` sobre la marcha. Un hallazgo no está «terminado» hasta que tiene un archivo en `findings/` con el esquema que define la skill `risk-scoring`.

`scope.json`, `scope.md`, `approvals.json` y la señal `STOP` solo los edita una persona (consulte `safety-ruleset`): léalos, proponga cambios, pero nunca los escriba usted.

## Tratamiento de las evidencias (cadena de custodia)

Una evidencia solo es útil si otra persona puede confiar en ella más adelante. Para cada evidencia:

- **Recójala una vez y no la sobrescriba nunca.** Escriba cada captura en un archivo nuevo con marca de tiempo (por ejemplo, `evidence/T2-DB-HANDSHAKE-01_<target>_<UTC timestamp>.txt`). Una nueva ejecución añade un archivo; no sustituye el anterior. Nunca edite un archivo de evidencia a posteriori; limpiarlo significa escribir una copia enmascarada aparte e indicarlo.
- **Registre la procedencia.** En `activity-log.md` anote la hora UTC, el operador, la herramienta y su versión, los argumentos exactos, el objetivo, el código de salida y el SHA-256 del archivo de salida. Calcule también el hash de las *entradas* que determinaron la ejecución (`scope.json`, `approvals.json`).
- **Use rutas relativas** dentro de la carpeta del encargo en los registros y manifiestos, para que el registro no revele el nombre de usuario del operador ni la estructura de sus carpetas y siga verificándose después de mover la carpeta.
- **Vuelva a verificar antes de informar.** Recalcule los hashes enumerados en `evidence/evidence-manifest.json` antes de generar el informe y registre cualquier discrepancia como una excepción de integridad en el informe; nunca regenere el manifiesto en silencio.
- **Sea honesto sobre la integridad.** Una lista de hashes SHA-256 demuestra que un archivo no ha cambiado desde que se calculó su hash; por sí sola no permite detectar manipulaciones. Solo describa el registro como a prueba de manipulaciones si el manifiesto es de solo adición, está encadenado por hashes y la cabeza de la cadena se entregó al cliente por un canal independiente.
- **Guarde y destruya de forma deliberada.** Mantenga la carpeta del encargo en un disco local cifrado, fuera de la sincronización con nubes de consumo y fuera de git. Al cerrar, siga `docs/DATA-HANDLING.md` (empaquetar, calcular el hash, entregar, destruir, registrar).

## Fases

1. **Planificar.** Lea `scope.md`. Relacione el entorno con las líneas de trabajo de más abajo. Decida la secuencia y lo que puede ejecutarse en paralelo. Escriba el plan en `state.md`.
2. **Reconocimiento (Nivel 1).** Establezca la imagen general antes de tocar nada delicado: descubrimiento de activos, mapa de la exposición externa, inventario de identidades. Alimente `assets/`.
3. **Evaluar (Nivel 1).** Análisis de vulnerabilidades, revisión de la configuración y de las identidades, estudio WiFi, revisión de parches y fin de vida: líneas de trabajo en paralelo, todas de solo lectura.
4. **Mirar dentro (Nivel 2: recopilación con credenciales, opcional).** Iniciar sesión en hosts Windows (WinRM) o Linux (SSH) para leer el software instalado, las actualizaciones y los ajustes de seguridad es de Nivel 2. Necesita el registro de autorización firmado, las claves de host SSH aprobadas y los datos de inicio de sesión que introduce la propia persona (consulte `credentialed-host-collection`). Sigue siendo de solo lectura, pero nunca forma parte de una ejecución de Nivel 1 desatendida.
5. **Validar (Nivel 2: control de aprobación).** Solo para los hallazgos en los que demostrar el impacto cambia de forma importante la valoración del riesgo, y solo con la aprobación explícita que exige `safety-ruleset`. Prefiera una prueba de solo lectura.
6. **Sintetizar.** Elimine duplicados, correlacione entre líneas de trabajo (por ejemplo, un host en fin de vida + un servicio expuesto + una cuenta de administrador débil = una sola ruta de ataque, no tres hallazgos), puntúe y compare la madurez. Actualice antes los datos de vulnerabilidades (`vulnerability-content-and-correlation`): un resultado con credenciales *confirma* o *descarta* un hallazgo «potencial» obtenido por coincidencia de banners. Diga cuál es cuál; nunca presente una coincidencia potencial como confirmada.
7. **Informar.** Pase el trabajo a `posture-report-generator`. Si el cliente necesita evidencias de marcos (ISO 27001, SOC 2, PCI DSS, leyes de privacidad), elija los marcos y genere el paquete de evidencias para auditores (`compliance-framework-mapping`, `auditor-evidence-pack`). Estos relacionan los hallazgos con controles; nunca certifican el cumplimiento.

## Líneas de trabajo y la skill de cada una

| Línea de trabajo | Pasar a |
|---|---|
| Descubrir hosts, servicios y superficie de ataque | `asset-discovery` |
| Encontrar parches que faltan, CVE y errores de configuración | `vulnerability-scanning` |
| Iniciar sesión en los hosts (Nivel 2) para obtener evidencias de software, actualizaciones y bastionado | `credentialed-host-collection` |
| Datos de vulnerabilidades de los fabricantes (MSRC, OSV, endoflife.date), confirmado frente a potencial | `vulnerability-content-and-correlation` |
| Varias sedes o VLAN, un único informe combinado | `distributed-scanning` |
| Rutas de ataque en la red interna, segmentación, movimiento lateral | `internal-network-pentest` |
| Cobertura WiFi, cifrado, puntos de acceso no autorizados | `wifi-assessment` |
| Sistemas desactualizados o en fin de vida | `patch-and-eol-review` |
| OT / ICS / gestión de edificios / IoT (primero de forma pasiva) | `ot-ics-and-iot-security` |
| Cuentas de AD local, niveles de administración, escalada | `active-directory-review` |
| Identidad de Entra ID / Microsoft 365, acceso condicional | `entra-m365-review` |
| Entidades de servicio, identidades de carga de trabajo, consentimiento OAuth | `non-human-identity-and-oauth-review` |
| Errores de configuración de AWS/Azure/GCP, exposición pública | `cloud-posture-review` |
| Superficie expuesta a internet, resiliencia frente a DDoS y bots | `external-exposure-and-ddos-resilience` |
| Protección contra la suplantación del correo e higiene del dominio (SPF/DKIM/DMARC) | `email-and-domain-security` |
| Aplicaciones web, API, secretos, cadena de suministro, contenedores, CI/CD e IaC | `web-and-api-security-assessment`, `secrets-and-exposure-scanning`, `software-supply-chain-review`, `container-and-kubernetes-security`, `cicd-and-iac-security-review` |
| Bases de datos (DSPM) y postura de IA, LLM y agentes | `database-and-data-posture`, `ai-llm-and-agentic-posture` |
| Criptografía, PKI y preparación poscuántica | `cryptography-pki-and-pqc-readiness` |
| Puntuación, comparación de madurez, informe final | `risk-scoring` → `maturity-benchmark` → `posture-report-generator` |
| Correspondencia con marcos y paquete de evidencias para auditores | `compliance-framework-mapping` → `auditor-evidence-pack` |

## Líneas de trabajo en paralelo

Las líneas de trabajo independientes y de solo lectura pueden ejecutarse a la vez: ese es el sentido de un encargo coordinado y donde el modelo multiagente aporta valor. Si dispone de subagentes, asigne uno por línea de trabajo con: la parte pertinente de `scope.md`, `safety-ruleset`, la lista de objetivos y una lista de comprobación de cobertura que debe devolver. Cada uno devuelve hallazgos estructurados; usted se encarga de eliminar duplicados, correlacionar y puntuar. **No** permita que un subagente pase por su cuenta a acciones de Nivel 2: los controles de aprobación los mantiene la persona responsable, a través de usted.

Mantenga una matriz de cobertura en `state.md` (línea de trabajo × clase de activo × terminado/parcial/bloqueado) para que nada se omita en silencio y el informe final pueda decir con honestidad qué se probó y qué no.

## Cierre

El encargo está completo cuando todas las clases de activos dentro del alcance se han cubierto (o se han aplazado de forma explícita con un motivo), los hallazgos se han depurado y puntuado, se ha calculado la comparación de madurez y se ha generado el informe consolidado. Indique lo que quedó fuera del alcance o sin probar: un informe que da a entender una cobertura completa que no se alcanzó es peor que uno honesto sobre sus carencias.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS). Las tarjetas del panel siguen las fases anteriores, de arriba abajo:

| Fase | Tarjeta o sección (clave de etiqueta) | Help id |
|---|---|---|
| Planificar: carpeta del encargo, alcance, preajustes, propuestas | **01 · Alcance y encargo** (`gui.card_scope`) | `scope`, `scope.folder`, `scope.preset`, `scope.proposals` |
| Elegir el nivel y aprobar las tareas de Nivel 2 | **02 · Nivel de ejecución y gobernanza** (`gui.card_tier`) | `tier`, `tier.tasks`, `tier.planonly` |
| Mirar dentro (Nivel 2, opcional) | **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`) | `cred.wizard` |
| Reconocimiento y evaluación | **Ejecutar evaluación de seguridad** (`gui.btn_run`) y después **Secuenciador de ejecución y estado en vivo** (`gui.card_stepper`) | `run.controls`, `stepper` |
| Volver a comprobar con datos de vulnerabilidades nuevos | **Volver a comprobar con datos recientes** (`wiz.cw_rematch_btn`) | `vulndata` |
| Informe, marcos, paquete para auditores | **04 · Entregables y centro ejecutivo** (`gui.card_deliverables`) | `deliverables`, `frameworks`, `auditorpack` |

**Parada de emergencia** (`gui.btn_stop`) escribe la señal `STOP` y detiene la ejecución.

**CLI.** Ejecute desde la raíz del repositorio:

| Tarea | Comando |
|---|---|
| Crear la carpeta del encargo | `./tools/new-engagement.ps1 -Name <engagement name> -EngagementDir <folder> -RetentionDays <days>` |
| Comprobar el alcance antes de ejecutar nada | `./tools/Test-Scope.ps1 -ScopePath <folder>/scope.json` |
| Ejecución guiada, primero solo el plan | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -PlanOnly` y después sin `-PlanOnly` |
| Runner directamente (planificar y después ejecutar) | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json` y después añada `-Execute` |
| Volver a comprobar con datos de vulnerabilidades nuevos (sin conexión, sin contactar con objetivos) | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json -RematchOnly` |
| Verificar la cadena de evidencias antes de informar | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` (ejecutar desde `tools/`) |
| Generar el informe | `./tools/build-report.ps1 -EngagementDir <folder>` (añada `-Variant board` o `-Lang es` si hace falta) |
| Cerrar el encargo | `./tools/new-engagement.ps1 -EngagementDir <folder> -Archive -ArchiveDestination <non-synced folder>` |

Las opciones de aprobación (`-ApproveTask`, `-ApprovedBy`, `-ApproveTasks`, `-AdminName`, `-CisoName`) solo las escribe la persona, nunca usted (consulte `safety-ruleset`).

**Dónde queda cada cosa.** Todo se queda en la carpeta del encargo: `state.json` / `state.md` (fase y cobertura), `activity-log.md`, `assets/`, `findings/`, `evidence/evidence-manifest.jsonl` (la cadena de hashes), `evidence/credentialed/<run_id>/` (ejecuciones de inicio de sesión de Nivel 2) y `report/` (`posture-report.html`, `posture-report.md`, `variant-<name>.html`, el zip del paquete para auditores).

**Nivel.** La planificación, las comprobaciones de alcance, las nuevas comprobaciones y los informes no tocan ningún objetivo. El reconocimiento y la evaluación son de Nivel 1. La recopilación con credenciales y la validación son de Nivel 2 y esperan a la persona.

**Cómo verificarlo.** El indicador de pasos muestra cada fase como terminada, fallida u omitida, y el código de salida de la ejecución es fiel: `2` = rechazada por la política, `3` = detenida por la señal `STOP`, `4` = el alcance necesita revisión humana. `chain_verify` solo termina con `0` cuando la cadena de evidencias está intacta. La matriz de cobertura de `state.md` debe explicar cada clase de activo omitida.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_stepper` | Execution Stepper & Live Status | Secuenciador de ejecución y estado en vivo |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Volver a comprobar con datos recientes |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `gui.btn_stop` | Emergency Stop | Parada de emergencia |
<!-- labels:end -->
