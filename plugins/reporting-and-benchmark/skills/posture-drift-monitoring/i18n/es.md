<!-- translation: lang=es source=plugins/reporting-and-benchmark/skills/posture-drift-monitoring/SKILL.md source-sha256=970aca4fa0c6 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Supervisión de la evolución de la postura (`posture-drift-monitoring`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Una evaluación es una instantánea. La dirección quiere una tendencia: ¿estamos mejorando?,
¿funcionaron las correcciones?, ¿ha aparecido algo nuevo? Esta skill compara un encargo de
**línea base** con uno **actual** y expone la diferencia con honestidad.

## Las reglas de honestidad para «corregido»

- Los hallazgos se emparejan por `check_id` + `asset_key`, no por título.
- **Corregido y verificado** solo cuando la *misma comprobación* se volvió a ejecutar sobre el
  *mismo activo* en la ejecución actual y fue superada. Un hallazgo que simplemente no vuelve a
  aparecer está **sin volver a probar**: puede que la comprobación no se ejecutara, que el host
  estuviera apagado o que la comprobación fallara. Nunca lo presente como corregido.
- Las decisiones del analista (`false_positive`, `risk_accepted`) se listan aparte y nunca cuentan
  como abiertas ni como corregidas.
- Los datos de demostración nunca se comparan con datos reales.
- Un hallazgo potencial descartado por una comprobación con credenciales lo cierra el sistema como
  falso positivo (motivo `credentialed-check`). Si vuelve a aparecer más adelante, se reabre
  automáticamente. La decisión propia de un analista siempre prevalece sobre la del sistema.

## Qué muestra la comparación

- Estados de los hallazgos: corregido y verificado, sin volver a probar, nuevo, persistente.
- Cambios en la superficie: puertos nuevos o cerrados, nuevos puntos de acceso externos, cambios en
  el grafo de ataque.
- Ciclo de vida de los hallazgos (salvo con `-NoTriage`): estados, tiempo medio de corrección,
  cumplimiento de los SLA y elementos vencidos, a partir de `lifecycle/triage.json` (SLA por
  defecto: Crítico 7 días, Alto 30, Medio 90, Bajo 180; KEV 14).
- Tendencia de madurez: vea la limitación conocida más abajo.

El enmascaramiento también se aplica aquí: salvo que `reporting.credentialDisclosure` sea `full`,
los nombres de cuenta y de host se sustituyen por tokens.

## Reevaluación programada

Axoltek puede **generar** (nunca instalar) una programación que vuelva a ejecutar la evaluación sin
interfaz con `tools/easy-run.ps1 -NonInteractive -ScanProfile Standard`: un XML del Programador de
tareas de Windows, un temporizador y un servicio de systemd en Linux, una línea de crontab o un
plist de launchd en macOS, con frecuencia `daily`, `weekly` o `monthly`, un retraso aleatorio y un
límite de tiempo. La ejecución sin interfaz se niega a empezar hasta que se haya aceptado una vez
la política de uso aceptable, se ejecuta en Nivel 1 (el valor por defecto de `easy-run.ps1`) y no
sale del alcance del encargo: una programación nunca amplía los permisos. Un disparador puntual
aparte vuelve a ejecutar solo el descubrimiento de Nivel 1 (perfil Quick, `-Delta`) en los activos
afectados por CVE añadidas recientemente a la lista KEV de CISA; los activos que nunca deben tocarse
automáticamente se listan para que los revise una persona. El trabajo de Nivel 2 y Nivel 3 sigue
necesitando una aprobación nominativa.

Antes de instalar una programación, confirme con el usuario que la autorización por escrito cubre
pruebas repetidas en esas fechas y horas.

## Ejecútelo con Axoltek

- **GUI:** la tarjeta `gui.card_deliverables` («04 · Entregables y centro ejecutivo»; ayuda
  `deliverables`) incluye `gui.deliv_baseline` «Comparación de línea base y validación». Por ahora
  muestra el comando que hay que ejecutar (abajo); no ejecuta la comparación por sí misma. La
  generación de programaciones todavía no tiene botón en la GUI (el servidor local de la GUI tiene
  un punto de acceso `/api/schedule/generate`).
- **CLI** (PowerShell, desde la raíz del repositorio):

  ```powershell
  # Compare two engagement folders (writes into the CURRENT folder's report/)
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4
  # Same, without touching lifecycle/triage.json
  ./tools/Compare-Engagement.ps1 -BaselineDir ./engagements/2026-Q3 -CurrentDir ./engagements/2026-Q4 -NoTriage
  # Lifecycle only (after $env:PYTHONPATH = 'tools')
  python -m axoltek.lifecycle.store update ./engagements/2026-Q4 --baseline ./engagements/2026-Q3
  python -m axoltek.lifecycle.store metrics ./engagements/2026-Q4
  ```

  Para generar, a fin de revisarla, una definición de programación semanal de Windows (no se
  registra nada):

  ```powershell
  python -c "from axoltek.drift.scheduler import generate_task_scheduler_xml; open('axoltek-reassess.xml', 'w', encoding='utf-16').write(generate_task_scheduler_xml(cadence='weekly', start_time='02:00:00'))"
  ```

  El archivo se escribe en UTF-16 porque el XML declara esa codificación.

  Otros generadores de `axoltek.drift.scheduler`: `generate_systemd_timer`, `generate_crontab`,
  `generate_launchd_plist` y `generate_kev_delta_rescan_trigger` para la vía rápida de KEV.
- **Dónde quedan los resultados:** `report/posture-delta.md`, `report/posture-delta.html` y
  `report/posture-delta.json` en el encargo actual, además de `lifecycle/triage.json`. Un archivo
  de programación queda donde usted lo redirija; revíselo antes de registrarlo con `schtasks`,
  `systemctl` o `launchctl`.
- **Nivel:** la comparación en sí no necesita ninguno (lee dos carpetas). Una reejecución
  programada es una evaluación de Nivel 1. Las nuevas comprobaciones con credenciales son de
  Nivel 2 y las ejecuta una persona desde la GUI, con claves de host aprobadas y un inicio de sesión
  que el usuario introduce allí, nunca en el chat.
- **Cómo comprobarlo:** la consola muestra un resumen de una línea (`Fixed`, `NotRetested`, `New`,
  `Persistent`). Cada elemento «corregido» tiene una nueva prueba superada en
  `assets/correlation-coverage.json` de la ejecución actual; la sección de notas lista cualquier
  entrada que no se pudo leer.
- **Limitación conocida:** la tendencia de madurez lee `report/maturity.json`, que el generador de
  informes actual no escribe, así que el lado actual muestra «n/a» y la consola indica «maturity not
  compared». En su lugar, cite la madurez del `report/report-model.json` (`maturity_scorecard`) de
  cada encargo y diga que la línea de tendencia todavía no está automatizada.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `gui.deliv_baseline` | Baseline Diff & Validation | Comparación de línea base y validación |
<!-- labels:end -->
