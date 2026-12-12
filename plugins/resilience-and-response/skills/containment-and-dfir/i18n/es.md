<!-- translation: lang=es source=plugins/resilience-and-response/skills/containment-and-dfir/SKILL.md source-sha256=5a39401bfd43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Contención y DFIR (`containment-and-dfir`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Cuando algo va mal, la gente actúa deprisa y rompe cosas: aísla el controlador de dominio, borra la
evidencia o incumple un plazo legal. Esta skill proporciona a quienes responden pasos revisados y
parametrizados, un plan de recogida forense y los plazos de notificación, y deja constancia de quién
decidió qué. Prepara y documenta; los pasos los ejecutan personas.

**Requisitos previos:** el alcance está aprobado; el incidente o el ejercicio consta en
`engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. Generar planes, paquetes de triaje,
registros de custodia y temporizadores es Tier 1 (solo archivos en la carpeta del encargo). Ejecutar
una recogida de Velociraptor en producción es Tier 2, coordinada con el equipo azul. Ejecutar
cualquier paso de contención es Tier 3.

## Runbooks de contención y sus controles

Los runbooks cubren: desactivar una cuenta de AD, desactivar una cuenta de Entra, revocar sesiones
de Entra, desactivar una clave de acceso de AWS, aislar un dispositivo en Defender, CrowdStrike o
SentinelOne y bloquear una categoría de salida. Una solicitud de contención es un pequeño archivo
JSON escrito **por una persona**. Se comprueba frente a estos controles, en el código:

1. **Nunca se activa por la salida de una IA.** El origen de la solicitud debe ser `human` u
   `operator`. Usted, el asistente, es una IA: puede explicar el formato o mostrar el ejemplo, pero
   es la persona quien rellena el objetivo, las señales, el ticket y las aprobaciones y guarda el
   archivo. Nunca escriba `"origin": "human"` en su nombre y nunca invente nombres de aprobadores.
2. **Los activos intocables se rechazan**, digan lo que digan las aprobaciones: controladores de
   dominio, servidores de copias de seguridad, hipervisores, OT y todo lo que figure en
   `scope.neverTouchAssets`. Aislarlos puede causar más daño que el atacante.
3. **Evidencia:** al menos dos señales independientes de detectores distintos, o un desencadenante
   humano identificado.
4. **Gobernanza Tier 3:** `scope.tier3Governance` activado, SOC avisado y un ticket de cambio real.
5. **Regla de dos personas:** dos aprobadores identificados y distintos, cada aprobación con 4
   horas de antigüedad como máximo.
6. **Petición explícita:** sin `--execute`, el resultado siempre es una simulación.

Aunque se superen todos los controles, Axoltek solo escribe un paquete de ejecución vinculado a un
SHA-256. Nunca ejecuta un comando ni llama a una API; lo lanza una persona.

## Triaje DFIR y cadena de custodia

- El paquete de triaje enumera los artefactos de Velociraptor por sistema operativo según el orden
  de RFC 3227, primero lo más volátil (memoria y estado de red antes que el disco). El operador los
  ejecuta en su propio servidor Velociraptor; Axoltek no recopila nada. Los nombres de los
  artefactos siguen la referencia de Velociraptor; compruébelos con la versión de su servidor.
- La lista de comprobación de retención de registros pregunta si los registros que necesita una
  investigación existen, se conservan el tiempo suficiente y no pueden alterarse.
- Cada entrega de evidencia es un evento de custodia (de quién, a quién, finalidad, hora UTC,
  almacenamiento, SHA-256 opcional) que se añade al manifiesto de evidencias encadenado por hashes.

## Plazos de notificación de brechas

A partir de las fechas que facilita el usuario (`aware_at`, `suspected_at`, `believed_at` y lo que
ya se ha notificado), Axoltek calcula plazos de planificación para la Privacy Act 2020 de NZ (s 114,
tan pronto como sea posible; se muestra un objetivo interno de 72 h como orientación), el régimen
australiano NDB (evaluación en 30 días y después tan pronto como sea posible) y el RGPD (72 h ante
la autoridad). Cada resultado lleva la indicación «verify with legal counsel» (verifíquelo con
asesoría jurídica). No decide si una brecha es notificable. Las plantillas están en
`docs/templates/`.

## Registre los hallazgos

Las carencias encontradas durante la preparación (runbook sin responsable, sin segundo aprobador,
registros no conservados, sin proceso de custodia) se registran en `engagement/findings/` con el
esquema de `risk-scoring`, con la fase de NIST SP 800-61 y referencias a NIST CSF 2.0
Respond/Recover, CIS Control 17 y NZISM. Una carencia que confirmó probando el proceso está
confirmada; una obtenida solo de una entrevista es `candidate`.

## Salvaguardas

- Nunca ejecute un paso de contención desde esta skill y nunca use `--execute` salvo que el usuario
  pida un paquete de ejecución y las aprobaciones sean suyas.
- Nunca toque la clase de activos intocables. Nunca destruya ni altere evidencias.
- Nunca pida en el chat contraseñas de EDR, SIEM, nube o directorio. Los nombres de los
  aprobadores y los números de ticket los introduce el usuario.
- Trate los plazos de notificación como ayudas de planificación; indique al usuario que los
  confirme con asesoría jurídica.
- Combínela con `incident-response-readiness`, `compromise-assessment` y
  `alerting-and-approved-auto-response` (enlaces de aprobación para los mismos paquetes).

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS). El
panel **«Alertas y aprobaciones»** (`dev28.alert_title`, ayuda `rf.alerting`) de la tarjeta
**«Herramientas de Wi-Fi, red y radio»** (`dev28.card_title`, ayuda `rf.v28`) muestra las
solicitudes de contención que esperan a dos aprobadores. Los enlaces de aprobación solo llegan al
teléfono de cada aprobador y nunca se muestran en la GUI. Por diseño, no hay ningún botón en la GUI
que inicie una contención. Los runbooks, los paquetes DFIR, la custodia y los temporizadores usan
la CLI.

**CLI.** Ejecute desde la carpeta `tools` (la carpeta del encargo está a su lado):

| Tarea | Comando |
|---|---|
| Listar los runbooks y sus parámetros | `python -m axoltek.response runbooks` |
| Comprobar una solicitud escrita por una persona (simulación) | `python -m axoltek.response contain --engagement ../engagement --request request.json` |
| Pedir un paquete de ejecución (deben superarse todos los controles) | añada `--execute` |
| Generar el paquete de triaje DFIR | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |
| Añadir datos de retención que ya conoce | añada `--retention retention-facts.json` |
| Registrar una entrega en custodia | `python -m axoltek.response custody --engagement ../engagement --path evidence/disk-01.e01 --from "<collector full name>" --to "<receiver full name>" --purpose "Forensic analysis" --storage "Locked evidence safe" --sha256 <hash>` |
| Plazos de notificación de brechas | `python -m axoltek.response timers --facts facts.json --regimes nz,au,gdpr` |

Hay una solicitud de ejemplo con valores inventados en
`tools/axoltek/tests/fixtures/respond/containment-request.sample.json`. La custodia necesita
personas reales e identificadas (se rechazan los marcadores de posición). `--path` es siempre una
ruta relativa a la carpeta del encargo y dentro de ella (para evidencias guardadas en otro lugar,
use una ruta simbólica como `evidence/offsite/disk-01.e01` que la identifique). Cuando el archivo
no está en la carpeta, indique `--sha256` como 64 caracteres hexadecimales en minúsculas. El código
de salida 3 significa que la solicitud o el registro de custodia se rechazó; la salida JSON explica
el motivo.

**Dónde se guardan los resultados.** `engagement/response/runbooks/<runbook>-<time>.md` (los pasos
generados), `engagement/response/decisions/decision-<time>.json` (cada decisión, rechazada o no),
`engagement/response/approved/<runbook>-<time>.json` (solo cuando se superaron todos los
controles), `engagement/response/dfir-triage-pack.json` y `.md`,
`engagement/response/log-retention-assessment.json`, `engagement/response/custody-log.jsonl` y las
entradas de custodia en `engagement/evidence/evidence-manifest.jsonl`. Los temporizadores solo se
muestran en pantalla.

**Nivel.** Tier 1 para generar y registrar. Tier 2 para ejecutar una recogida de Velociraptor.
Tier 3, con dos aprobadores identificados, para ejecutar cualquier paso de contención.

**Cómo verificar.** Lea el campo `decision`: `DRY_RUN`, `REFUSED` o `EXECUTION_PACKAGE_APPROVED`,
con `gate_failures` y `hard_refusals` enumerando todos los motivos. Una solicitud contra un activo
intocable debe devolver `REFUSED`. Abra el runbook generado y revise sus pasos de comprobación
previa, reversión y comprobación posterior antes de que nadie lo use.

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
<!-- labels:end -->
