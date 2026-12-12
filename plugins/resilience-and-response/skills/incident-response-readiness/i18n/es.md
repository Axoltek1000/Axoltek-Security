<!-- translation: lang=es source=plugins/resilience-and-response/skills/incident-response-readiness/SKILL.md source-sha256=42b12bfbb9c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Preparación para la respuesta a incidentes (`incident-response-readiness`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Un incidente no es el momento de descubrir que el plan está desactualizado y que nadie sabe a quién
llamar. Esta skill evalúa si el organismo podría gestionar de verdad un incidente de principio a
fin (detectarlo, decidir, contenerlo, recuperarse y aprender) según el ciclo de vida de NIST SP
800-61: preparación; detección y análisis; contención, erradicación y recuperación; y actividad
posterior al incidente.

**Requisitos previos:** el alcance está aprobado; la documentación de respuesta a incidentes, los
contratos de SOC/MDR y las herramientas de gestión de casos y DFIR dentro del alcance constan en
`engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. Revisar planes, playbooks, contratos
y registros de ejercicios es Tier 1 (solo lectura, autónomo). Cualquier búsqueda de amenazas en vivo
o recogida DFIR en producción es intrusiva, se coordina con el equipo azul y corresponde a Tier 2
(aprobación humana explícita). Nunca se desactivan controles, nunca se destruye evidencia y nunca se
simula un incidente real ni una acción destructiva (Prohibido en todos los niveles).

## Evalúe la preparación

- **Plan y playbooks.** Confirme que existe un plan de respuesta a incidentes, que está vigente
  (revisado en un plazo razonable) y que lo respaldan playbooks por escenario: ransomware,
  compromiso del correo empresarial, brecha de datos, compromiso de cuentas en la nube. Un plan que
  no indica pasos concretos es una aspiración, no algo operativo.
- **Funciones y escalado.** ¿Quién dirige el incidente? ¿Están definidos y localizables los turnos
  de guardia, las vías de escalado, los contactos por canales alternativos y la autoridad para
  decidir (aislar, desconectar sistemas, notificar)? Compruebe que están integrados los avisos a
  los equipos jurídico, de comunicación, de privacidad y a la dirección, incluidas las obligaciones
  de notificación de brechas y de información de NZ.
- **Acuerdos de SOC/MDR.** Si la supervisión es interna, gestionada o híbrida; horario de
  cobertura; acuerdos de nivel de servicio de respuesta y el traspaso entre el proveedor y el
  organismo. Confirme que el contrato permite las acciones que suponen los playbooks.

## Evalúe la detección, el análisis y la preparación forense

- Confirme que funciona el recorrido de la alerta al incidente clasificado; aquí esta skill se
  apoya en `detection-and-logging-coverage` para saber si existe siquiera la señal que permitiría
  detectar el incidente.
- **Preparación forense.** ¿Están disponibles, antes de un incidente, las fuentes de registros, la
  retención y el acceso necesarios para investigar? ¿Existe un proceso documentado y sólido de
  manejo de evidencias y cadena de custodia para que los hallazgos resistan un examen?
- Herramientas ilustrativas gestionadas por el equipo: Velociraptor (DFIR y búsqueda en endpoints),
  TheHive con Cortex (gestión de casos y análisis de observables; tenga en cuenta que TheHive 5 es
  comercial y Cortex es de código abierto), Wazuh (SIEM/XDR abierto para telemetría de referencia).
  Registre la herramienta y la versión; sirven de apoyo a la revisión y a búsquedas coordinadas, no
  atacan ni simulan un incidente.

## Evalúe la recuperación y el aprendizaje posterior al incidente

- La recuperación se integra con `backup-and-ransomware-resilience`: el plan debe remitir a
  procedimientos de restauración probados, no limitarse a suponer que las copias funcionan.
- **Frecuencia de los ejercicios de mesa.** ¿Se realizan ejercicios con regularidad, participan
  quienes toman decisiones además de quienes responden y se hace seguimiento de las lecciones hasta
  cerrarlas?
- Confirme que existe un paso real posterior al incidente (lecciones aprendidas) que traslada las
  correcciones a las detecciones, los playbooks y los controles: el ciclo que convierte un incidente
  en menos incidentes futuros.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde
(referencia enmascarada al sistema, equipo o contrato), evidencia (extracto del plan, registro del
ejercicio o nota de una búsqueda coordinada; nunca la salida de un incidente simulado), impacto en
el negocio (detección más lenta, recuperación fallida, obligaciones incumplidas), remediación y
referencias de marcos: fase del ciclo de vida de NIST SP 800-61; NIST CSF 2.0 Respond y Recover; CIS
Control 17 (Incident Response Management); NZISM; NZ PSR. Elimine duplicados por causa raíz y marque
los elementos no verificados como `candidate` (plausible).

## Salvaguardas

- Revisión de forma predeterminada. Aquí nada simula un incidente real, despliega ransomware real
  ni realiza acciones destructivas (Prohibido en todos los niveles): la preparación se juzga a
  partir de la documentación, los procesos y la revisión coordinada.
- Cualquier búsqueda en vivo o recogida DFIR en producción es Tier 2, coordinada con el equipo azul
  y registrada en `activity-log.md`; trate cualquier secreto o dato personal capturado según
  `safety-ruleset` (enmascárelo, nunca lo pegue).
- Combínela con `detection-and-logging-coverage` para la parte de detección y con
  `backup-and-ransomware-resilience` para la recuperación; puntúe con `risk-scoring`, compare con
  `maturity-benchmark` e informe a `engagement-orchestrator`.

## Ejecútelo con Axoltek

La revisión de preparación (plan, funciones, contrato de SOC/MDR, registros de ejercicios de mesa)
es **solo metodología**: lea los documentos y registre los hallazgos. Axoltek añade cuatro
asistentes que convierten el plan en papel en algo que se puede probar. Cada uno tiene su propia
skill con los detalles: `containment-and-dfir`, `compromise-assessment`,
`deception-and-canary-tokens` y `alerting-and-approved-auto-response`.

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

- **«Alertas y aprobaciones»** (`dev28.alert_title`, ayuda `rf.alerting`), un panel dentro de la
  tarjeta **«Herramientas de Wi-Fi, red y radio»** (`dev28.card_title`, ayuda `rf.v28`). Pulse
  **«Actualizar»** para ver si el servicio de alertas está en marcha, cuántos aprobadores hay
  configurados y qué solicitudes de contención esperan a dos aprobadores. La falta de un segundo
  aprobador es por sí misma un hallazgo de preparación.
- **«04 · Entregables y centro ejecutivo»** (`gui.card_deliverables`, ayuda `deliverables`): en
  **Frameworks in the report** (`wiz.fw_title`, ayuda `frameworks`) elija NIST CSF 2.0, CIS
  Controls v8 o NZISM para mapear los hallazgos de respuesta a incidentes, y genere el **Auditor
  evidence pack** (`wiz.pack_title`, ayuda `auditorpack`) con la evidencia del plan y de los
  ejercicios. Es solo un mapeo, nunca un dictamen de cumplimiento.

Todavía no hay una tarjeta específica de respuesta a incidentes; para lo demás use la CLI.

**CLI.** Ejecute desde la carpeta `tools` (la carpeta del encargo está a su lado):

| Tarea | Comando |
|---|---|
| Paquete de preparación forense y lista de retención de registros | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Qué runbooks de contención existen (¿los cubre el plan?) | `python -m axoltek.response runbooks` |
| Plazos de notificación de brechas para un ejercicio de mesa | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |
| ¿Están configuradas las alertas de forma segura? | `python -m axoltek.alerting status --engagement ../engagement` |
| ¿Está intacto el registro de auditoría de alertas? | `python -m axoltek.alerting verify --engagement ../engagement` |

`facts.json` contiene solo las fechas que usted facilita, por ejemplo
`{"aware_at": "2026-01-10T09:00:00Z"}`. La salida de los temporizadores es una ayuda de
planificación con la indicación «verify with legal counsel» (verifíquelo con asesoría jurídica); no
es asesoramiento jurídico y no decide si una brecha es notificable. Las plantillas de cada régimen
están en `docs/templates/`.

**Dónde se guardan los resultados.** `engagement/response/dfir-triage-pack.json` y `.md` (la lista
de artefactos de Velociraptor y el orden de recogida empezando por lo más volátil),
`engagement/response/log-retention-assessment.json` (comprobaciones de retención por responder),
sus hallazgos en `engagement/findings/` y el informe en `engagement/report/`.

**Nivel.** Revisar documentos y generar el paquete DFIR, la lista de runbooks y los temporizadores
es Tier 1: solo escriben archivos en la carpeta del encargo y no tocan ningún sistema. Ejecutar una
búsqueda en vivo o una recogida de Velociraptor en producción es Tier 2, coordinado con el equipo
azul. Cualquier acción de contención es Tier 3 con dos aprobadores humanos identificados (vea
`containment-and-dfir`). Nunca pida al usuario contraseñas de SOC, EDR o SIEM en el chat; la
recopilación con credenciales usa solo el asistente de la GUI (`credentialed-host-collection`).

**Cómo verificar.** Abra `dfir-triage-pack.md` y contraste con él el plan del cliente: ¿pueden
recoger realmente cada artefacto y las respuestas sobre retención cubren lo que necesita una
investigación? Una comprobación de retención que no pudo confirmar sigue siendo `candidate`, no
confirmada. `alerting verify` debe indicar `"ok": true`.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | Alertas y aprobaciones |
| `help.rf.alerting.title` | Alerts and approvals | Alertas y aprobaciones |
| `dev28.card_title` | Wi-Fi, network & radio tools | Herramientas de Wi-Fi, red y radio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Herramientas de Wi-Fi, red y radio |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
