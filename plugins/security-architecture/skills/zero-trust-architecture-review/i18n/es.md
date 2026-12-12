<!-- translation: lang=es source=plugins/security-architecture/skills/zero-trust-architecture-review/SKILL.md source-sha256=60d6c23a98e3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisión de arquitectura Zero Trust (`zero-trust-architecture-review`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Zero Trust sustituye la confianza implícita en la red por una verificación continua en cada
petición. Esta revisión contrasta la arquitectura real del organismo con los pilares de Zero Trust,
asigna a cada uno un nivel de madurez y muestra dónde una confianza amplia o implícita sigue
permitiendo que un atacante se mueva libremente una vez dentro. Es una evaluación de arquitectura,
no un inventario de controles: lo que importa es la cobertura.

**Requisitos previos:** el alcance está aprobado; la arquitectura y la documentación dentro del
alcance constan en `engagement/scope.md`, y usted trabaja bajo `safety-ruleset` (la revisión de
diseño y configuración es Tier 1; cualquier prueba en vivo se realiza bajo su propia skill).

## Asigne los controles a los pilares

Evalúe cada pilar de CISA ZTMM v2 (identidad, dispositivos, redes, aplicaciones y cargas de
trabajo, datos) y las capacidades transversales de visibilidad y analítica, automatización y
orquestación, y gobernanza. Tome la evidencia de base de `active-directory-review`,
`entra-m365-review`, `internal-network-pentest` y `cloud-posture-review` en lugar de volver a
obtenerla.

- **Reconozca con honestidad los controles compensatorios.** El organismo ya utiliza cortafuegos y
  un intermediario de acceso Zero Trust de Zscaler. Reconózcalos donde realmente imponen el acceso
  por petición, pero evalúe la cobertura real (qué usuarios, aplicaciones y ubicaciones están
  detrás) en lugar de suponer que la herramienta equivale a un Zero Trust completo.

## Encuentre las carencias de confianza implícita

- Redes internas planas en las que llegar a un segmento implica confiar en él.
- Acceso amplio de tipo VPN que concede a un dispositivo la red en lugar de una aplicación.
- Dispositivos no gestionados o no certificados que llegan a recursos sensibles.
- Aplicaciones y datos sin autorización propia una vez cruzado el perímetro.

## Califique la madurez de cada pilar

Asigne a cada pilar un nivel de la escala ZTMM v2 (Traditional, Initial, Advanced, Optimal) con una
justificación de una línea y el siguiente paso de mayor efecto. Use NIST SP 800-207 como modelo del
estado objetivo.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (pilar
y ámbito afectado, enmascarado), evidencia (observación de configuración o diseño y la skill de
origen), impacto en el negocio, remediación (el control específico del pilar que se debe añadir o
endurecer) y referencias de marcos (corresponde a NIST SP 800-207, CISA Zero Trust Maturity Model
v2, NZISM, NIST CSF). Envíe los niveles por pilar a `maturity-benchmark`; puntúe con
`risk-scoring`; ordene con `engagement-orchestrator`.

## Salvaguardas

- Es una revisión de diseño y configuración (Tier 1); no ejercita, elude ni prueba la aplicación de
  ningún control. Cuando se afirme que un control se aplica pero no esté demostrado, regístrelo como
  `candidate` (plausible), no como confirmado.
- No suponga que una herramienta desplegada implica la cobertura completa del pilar: evalúe la
  diferencia entre la capacidad licenciada y la aplicación real.
- Trate según `safety-ruleset` los detalles de arquitectura que ayudarían a un atacante y registre
  la revisión en `activity-log.md`.

## Ejecútelo con Axoltek

Axoltek no tiene una calculadora de madurez Zero Trust: la calificación por pilar es su criterio y
se escribe a mano. Axoltek aporta evidencia para varios pilares.

| Pilar | Evidencia que Axoltek puede producir |
|---|---|
| Redes | Tarea Tier 2 `T2-VLAN-ISOLATION-01` (¿se puede llegar a SMB/RDP a través de un segmento?) y `T2-EGRESS-POSTURE-01` (¿pueden los servidores llegar a categorías de webhooks, túneles, sitios de pegado o API de IA? Usa los nombres canario propios de la organización y solo resuelve DNS salvo que se active HTTPS). |
| Dispositivos | Reglas de refuerzo con credenciales (cortafuegos, cifrado de disco, LAPS, firma SMB, configuración SSH); vea `host-hardening-benchmark`. |
| Identidad | Evidencia de identidad de `active-directory-review` y `entra-m365-review`. |
| Visibilidad | Requisitos previos de telemetría (directiva de auditoría, registro de PowerShell, Sysmon, tamaño de registros, sincronización horaria) de una ejecución normal. |

Los resultados de una tarea de alcanzabilidad son honestos sobre sus límites: «INCONCLUSIVE»
significa que la prueba no pudo distinguir un puerto bloqueado de un host apagado. No dé por buena
la segmentación a partir de un resultado no concluyente.

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS). En
**«02 · Nivel de ejecución y gobernanza»** (`gui.card_tier`, ayuda `tier`) elija Tier 2 y marque
`T2-VLAN-ISOLATION-01` en **«Tareas de Nivel 2 que usted aprueba»** (`gui.legend_t2`, ayuda
`tier.tasks`); después pulse **«Ejecutar evaluación de seguridad»** (`gui.btn_run`, ayuda
`run.controls`). Consulte los resultados en **«04 · Entregables y centro ejecutivo»**
(`gui.card_deliverables`, ayuda `deliverables`).

**CLI.** Ejecute desde la raíz del repositorio. Antes de los comandos `python -m axoltek...`,
defina `$env:PYTHONPATH='tools'` en PowerShell o `PYTHONPATH=tools` en bash.

| Tarea | Comando |
|---|---|
| Ejecución Tier 2 con la tarea de segmentación aprobada | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-VLAN-ISOLATION-01` |
| Tarea de salida dentro de una ejecución (solo línea de comandos; avise antes al SOC) | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -Execute -ApproveTask T2-EGRESS-POSTURE-01 -ApprovedBy "<approver name>" -SocDeconflictionTicket <ticket id>` |
| Prueba de postura de salida por separado (necesita `<eng>/egress/egress-config.json` con nombres canario propiedad de la organización dentro del alcance) | `python -m axoltek.egress --engagement <eng>`; añada `--https` para abrir además una conexión TCP al canario HTTPS propio de la organización (no se envían datos) |
| Regenerar el informe | `python -m axoltek.report.cli render <eng> --frameworks NIST-CSF-2.0` |

La tarea de salida todavía no se ofrece en la GUI, porque necesita un ticket de coordinación con el
SOC que el panel no recoge. La ejecución la rechaza si no lo tiene.

**Dónde se guardan los resultados.** Registros de las tareas Tier 2:
`<eng>/assets/tier23-validation-results.json`. Resultado de salida:
`<eng>/findings/egress-posture.json`. Comprobaciones de telemetría:
`<eng>/findings/telemetry-prereqs.json`. Refuerzo: `<eng>/findings/f-harden-*.md`. Sus
calificaciones por pilar y hallazgos: `<eng>/findings/`. Informe: `<eng>/report/`.

**Nivel.** La revisión de arquitectura en sí es Tier 1. Las tareas de alcanzabilidad y de salida y
la recopilación con credenciales son Tier 2.

**Cómo verificar.** Cada registro de tarea tiene un `outcome`: `CONTROL_VERIFIED`,
`GAP_CONFIRMED`, `INCONCLUSIVE` o `NOT_EXECUTED`. Solo `CONTROL_VERIFIED` permite dar por bueno un
control. Mantenga las calificaciones por pilar coherentes con esos resultados.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprobación de tareas de Nivel 2 / Nivel 3 |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
<!-- labels:end -->
