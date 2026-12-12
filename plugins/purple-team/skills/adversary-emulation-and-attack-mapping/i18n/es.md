<!-- translation: lang=es source=plugins/purple-team/skills/adversary-emulation-and-attack-mapping/SKILL.md source-sha256=245ab53f66c5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Emulación de adversarios y mapeo de ataques (`adversary-emulation-and-attack-mapping`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Un control vale lo que vale su comportamiento frente a una técnica real. Esta skill de purple team
ejecuta emulaciones acordadas y no destructivas de comportamientos conocidos de adversarios para
que el equipo azul pueda demostrar, técnica por técnica, que la telemetría se captura y que las
detecciones se disparan. Además, da a todo el encargo un lenguaje común al mapear los hallazgos a
MITRE ATT&CK.

**Requisitos previos:** el alcance está aprobado; la lista de técnicas acordada, los hosts o
segmentos dentro del alcance y un punto de contacto del equipo azul constan en
`engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. Mapear hallazgos a ATT&CK desde el
escritorio es Tier 1. **Cada ejecución de emulación es Tier 2**: aprobación humana explícita por
ejecución, una lista de técnicas acordada, el equipo azul informado, ejecución en un laboratorio o
en un objetivo con alcance cuidadosamente delimitado, solo pruebas atómicas no destructivas y
limpieza posterior. El ransomware, los wipers, el impacto real sobre los datos, la exfiltración de
credenciales y la persistencia que se deja instalada están Prohibidos en todos los niveles: esto
es una validación de la detección y la respuesta, nunca un ataque real.

## Planifique la emulación

- Seleccione técnicas a partir de un perfil basado en amenazas (lo que realmente ataca al sector
  público de NZ), no de toda la matriz. Acuerde primero por escrito cada técnica de ATT&CK.
- Confirme el radio de impacto: prefiera un laboratorio o un objetivo fuera de producción con un
  alcance explícito; defina la reversión y la limpieza de cada paso antes de ejecutar nada.
- Informe al equipo azul del alcance (debe saber que se está realizando un ejercicio autorizado,
  incluso en un ejercicio de «probar su respuesta» en el que las alertas concretas no se anuncian).

## Realice emulaciones controladas y no destructivas

- Herramientas ilustrativas gestionadas por el equipo: MITRE CALDERA (emulación orquestada y
  registrada) y Atomic Red Team mediante Invoke-Atomic (pruebas atómicas pequeñas, revisables y por
  técnica). Registre la herramienta, la versión y los ID exactos de las técnicas ejecutadas.
- Ejecute solo pruebas atómicas no destructivas; lea cada una antes de ejecutarla y omita las que
  dañen datos, degraden el servicio o dejen persistencia.
- Nota: los kits ofensivos antiguos como PowerSploit están archivados y sin mantenimiento; prefiera
  marcos de emulación mantenidos y controlados que incluyan rutinas de limpieza.
- Limpie los artefactos después de cada ejecución y confirme que el objetivo vuelve a su línea base.

## Valide la detección y mapee los resultados

- Para cada técnica, trabaje con `detection-and-logging-coverage` para confirmar que la fuente de
  registros la capturó y que la detección se disparó y se clasificó; ese es el objetivo real.
- Mapee tanto los resultados de la emulación como todos los demás hallazgos del encargo a tácticas
  y técnicas de ATT&CK, para que las carencias se expresen como un mapa de calor de cobertura y no
  como texto.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué técnica,
dónde (host o segmento enmascarado, ID de ATT&CK), evidencia (¿se registró?, ¿generó alerta?,
tiempo de detección), impacto en el negocio, remediación (añadir telemetría, ajustar la detección,
reforzar el control) y referencias de marcos (MITRE ATT&CK, NIST CSF 2.0 Detect y Respond,
metodología PTES / OSSTMM). Trate cualquier secreto capturado según `safety-ruleset`.

## Ejecútelo con Axoltek

Axoltek no ejecuta CALDERA ni Atomic Red Team por usted. Le ofrece dos pequeñas comprobaciones de
detección Tier 3 integradas, un plan de reproducción de acciones inofensivas claramente
etiquetadas y un grafo de ataque mapeado a ATT&CK en el informe. Axoltek trata estas
comprobaciones integradas como **Tier 3** (dos aprobadores distintos, un ticket de cambio y un plan
de reversión), lo que es más estricto que el Tier 2 que esta skill exige para una emulación
gestionada por el equipo.

**Ruta en la GUI (inicie el panel con `tools/easy-run.ps1 -Gui`):**

1. Tarjeta **«02 · Nivel de ejecución y gobernanza»** (etiqueta `gui.card_tier`, ayuda `tier`):
   elija Tier 3.
2. **«Tareas de Nivel 3 que usted aprueba (ninguna se aprueba de forma predeterminada)»** (etiqueta
   `gui.legend_t3`; la ayuda de ambas listas de tareas es `tier.tasks`): marque solo lo acordado:
   - `T3-PURPLE-TELEMETRY-01`: un comando de descubrimiento inofensivo (`whoami /groups`) en el
     equipo que ejecuta Axoltek, más una comprobación de que el registro local y Defender/Sysmon
     están en funcionamiento. Muestra un ID de correlación para el SOC.
   - `T3-TELEMETRY-REPLAY-01`: solo escribe un **plan** de reproducción. No se ejecuta nada por
     usted.
3. **«Gobernanza de doble aprobación de Nivel 3 & registro de auditoría»** (etiqueta
   `gui.tier3_heading`, ayuda `tier.tier3`): dos aprobadores distintos, el ticket de cambio y el
   plan de reversión. Antes también hay que editar a mano `tier3Governance` en `scope.json`.
4. La tarjeta **«Herramientas de seguridad»** (etiqueta `gui.card_tools`, ayuda `tools`) puede
   instalar MITRE CALDERA y Atomic Red Team. Se ofrecen con una advertencia de uso autorizado;
   ejecutarlos sigue siendo un paso del equipo bajo las reglas Tier 2 de esta skill.
5. Tarjeta **«04 · Entregables y centro ejecutivo»** (etiqueta `gui.card_deliverables`, ayuda
   `deliverables`): el panel HTML muestra el grafo de ataque y los ID de ATT&CK de cada hallazgo.

**CLI:**

```powershell
# Tier 3 run of the built-in checks (all approval values explicit; 'ALL' is refused)
./tools/easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "<ticket>" -AdminName "<approver 1>" `
  -CisoName "<approver 2>" -RollbackPlan "<how you stop and undo>" `
  -ApproveTier3Tasks "T3-PURPLE-TELEMETRY-01,T3-TELEMETRY-REPLAY-01"

# Replay plan helper (reads <engagement>/replay/replay-config.json if present)
python -m axoltek.replay --engagement ./engagement plan
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action test_account --by "<analyst>" --alert-id <SIEM-id>
python -m axoltek.replay --engagement ./engagement record-alert --run <run-id> --action dns_canary --by "<analyst>" --no-alert
python -m axoltek.replay --engagement ./engagement verify-cleanup --run <run-id> --output "NOT FOUND" --by "<analyst>"
python -m axoltek.replay --engagement ./engagement overdue

# Record what the SOC saw for a Tier 3 canary (re-runs nothing, sends no traffic)
./tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-PURPLE-TELEMETRY-01 -Tier 3 -EngagementDir ./engagement `
  -SiemAlertId <SIEM-id> -SiemAnalyst "<analyst>" -SiemObservedUtc <ISO-8601 UTC> -CorrelationId <id-from-run>
#   ...or -SiemNoAlert instead of -SiemAlertId when nothing fired (records a detection gap)

# Rebuild the report, attack graph and ATT&CK mapping
./tools/build-report.ps1 -EngagementDir ./engagement
```

Los comentarios del bloque, en español: la primera orden es la ejecución Tier 3 de las
comprobaciones integradas (todos los valores de aprobación explícitos; `ALL` se rechaza); el
asistente `axoltek.replay` lee `<engagement>/replay/replay-config.json` si existe;
`Invoke-Tier2And3Validation.ps1` registra lo que vio el SOC para un canario Tier 3 (no vuelve a
ejecutar nada ni envía tráfico); use `-SiemNoAlert` en lugar de `-SiemAlertId` cuando no se disparó
nada (registra una carencia de detección); y `build-report.ps1` regenera el informe, el grafo de
ataque y el mapeo a ATT&CK.

Las acciones de reproducción son `test_account` (cuenta etiquetada con caducidad estricta de 4 horas
como máximo, nunca añadida a un grupo), `dns_canary` y `owned_endpoint` (solo nombres propiedad de
la organización en `scope.inScopeDomains`) y `caller_identity` (20 llamadas como máximo, con al
menos 3 segundos entre ellas). En `verify-cleanup`, `--output` es el texto exacto que mostró la
comprobación posterior del plan; solo se acepta cuando ese texto es `NOT FOUND`.

**Dónde se guardan los resultados (carpeta del encargo):**

- `replay/replay-plan-<run>.md` y `.json`: el plan que se ejecuta a mano durante la ventana.
- `replay/replay-results.json`: los ID de alerta por acción y la comprobación de limpieza.
- `assets/tier23-validation-results.json`: los registros de las tareas Tier 3 y las atestaciones.
- `assets/attack-graph.json`: el grafo de ataque generado con el informe.
- `report/`: los informes generados.

**Cómo comprobar el resultado (sea honesto sobre lo que queda demostrado):**

- Un registro de canario indica `CANARY_EXECUTED_AWAITING_CONFIRMATION` hasta que se registra el
  resultado del SOC. Solo una atestación lo convierte en `TELEMETRY_VERIFIED` (la alerta se
  disparó) o en `GAP_CONFIRMED` (`-SiemNoAlert`). Que un sensor local esté en funcionamiento **no**
  demuestra que el SIEM haya alertado.
- La tarea de reproducción siempre registra `NOT_EXECUTED`, porque la ejecuta el operador.
- Ejecute `overdue` después de cada reproducción. Cualquier ejecución que aparezca ahí tiene una
  cuenta de prueba caducada sin eliminación verificada: límpiela antes de cerrar la ventana.

## Salvaguardas

- Ninguna emulación sin aprobación Tier 2 por ejecución, una lista de técnicas acordada y un plan
  de limpieza probado. Deténgase y vuelva a confirmar si la ejecución se desvía de la lista
  aprobada.
- Nunca ejecute técnicas destructivas, ransomware o wipers reales, exfiltración de datos ni
  persistencia que sobreviva al ejercicio: demostrar una carencia no requiere causar impacto.
- Manténgase en los objetivos del alcance; no pivote para demostrar alcance. Registre cada
  ejecución en `activity-log.md`; escale los pasos dudosos a través de `engagement-orchestrator`.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `gui.legend_t3` | Tier-3 tasks you approve (none are approved by default) | Tareas de Nivel 3 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Gobernanza de doble aprobación de Nivel 3 & registro de auditoría |
| `gui.card_tools` | Security Tools | Herramientas de seguridad |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
<!-- labels:end -->
