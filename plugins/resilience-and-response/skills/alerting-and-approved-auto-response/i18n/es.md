<!-- translation: lang=es source=plugins/resilience-and-response/skills/alerting-and-approved-auto-response/SKILL.md source-sha256=1cf5dd0ef97b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Alertas y respuesta automática aprobada (`alerting-and-approved-auto-response`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Una alerta que nadie ve se desperdicia, y un bloqueo automático que tumba la pasarela de la oficina
es peor que el ataque. Esta skill configura un pequeño servicio de alertas que avisa rápidamente a
las personas adecuadas, permite que dos de ellas aprueben una respuesta desde el móvil y solo actúa
por su cuenta en un caso concreto, limitado y reversible, que una persona identificada activó.

**Requisitos previos:** el alcance está aprobado, la carpeta del encargo existe y usted trabaja
bajo `safety-ruleset`. Leer el estado, verificar el registro de auditoría y enviar una notificación
de prueba es Tier 1. Ejecutar el servicio para que reciba alertas es Tier 2 (escucha en la red y
envía mensajes). Cualquier contención de un activo real es Tier 3 y pasa por
`containment-and-dfir`.

## Cómo funciona

- **Entrada.** Las fuentes SIEM y canario firman cada petición (HMAC con marca de tiempo y nonce);
  el dispositivo portátil firma con su propia clave de dispositivo. Se rechazan las peticiones sin
  firmar, repetidas, demasiado grandes o mal formadas. Se aplican límites de tasa.
- **Las notificaciones** llevan exactamente cinco campos: identificador corto del encargo,
  gravedad, clase de evento, identificador del paquete y un enlace. Los nombres de host, nombres de
  usuario, direcciones IP y valores de señuelos nunca pueden llegar a un canal de terceros. SMTP
  siempre usa STARTTLS.
- **Aprobaciones.** Una propuesta de contención se convierte en un paquete con un SHA-256. Cada
  aprobador recibe su propio enlace de un solo uso (2 horas de forma predeterminada, nunca más que
  las 4 horas del paquete). Abrir el enlace solo muestra una página de confirmación; para aprobar
  hay que escribir el nombre del aprobador y un motivo, y tres intentos erróneos invalidan el enlace.
  Dos personas identificadas y distintas dejan el paquete en APPROVED; después deciden los controles
  de contención y, como máximo, se escribe un paquete de ejecución para que una persona lo lance.
- **Regla de dos personas al arrancar.** El servicio se niega a arrancar si los aprobadores no son
  dos personas reales distintas o si comparten un canal.
- **Respuesta automática ante señuelos (desactivada de forma predeterminada).** Solo cuando una
  persona identificada la activó, con su nombre y la fecha, en `scope.json` o `alerting.json`. Solo
  puede hacer dos cosas: desactivar el objeto señuelo indicado en el registro de engaño (nunca una
  cuenta o un host mencionados en la alerta) y bloquear una dirección de origen externa durante 1
  hora, renovable una vez y nunca más de 2 horas. Nunca se bloquean pasarelas, servidores DNS,
  controladores de dominio, hosts marcados como intocables, redes de los aprobadores ni direcciones
  privadas o de loopback. Los bloqueos caducados se eliminan y se comprueba la eliminación; una
  eliminación no verificada genera una alerta urgente hasta que una persona la confirma.
- **Auditoría.** Cada evento se guarda en un registro encadenado por hashes cuya cabeza se ancla en
  el manifiesto de evidencias, de modo que se detectan modificaciones o borrados.

## Registre los hallazgos

Registre las carencias de preparación en `engagement/findings/` (esquema de `risk-scoring`):
alertas sin ruta hacia una persona, un solo aprobador, aprobadores que comparten teléfono o canal,
ninguna notificación de prueba en el último ejercicio. Referencias de marcos: NIST CSF 2.0 DE.AE /
RS.CO, CIS Control 17. Una notificación que usted vio llegar está confirmada; una que se supone que
funciona es `candidate`.

## Salvaguardas

- Nunca active usted mismo la ejecución real (`execution.live`) ni la respuesta automática ante
  señuelos. Ambas requieren la decisión de una persona identificada, registrada con su nombre y la
  fecha.
- Nunca invente nombres de aprobadores y nunca permita que una misma persona ocupe los dos puestos
  de aprobador.
- Los secretos (secretos HMAC del SIEM, tokens de ntfy, URL de webhooks, la clave del dispositivo)
  se guardan en variables de entorno indicadas por las claves `*Env` o en la carpeta del encargo
  excluida de git. Nunca pida al usuario que los pegue en el chat y nunca repita una clave de
  dispositivo que haya mostrado la herramienta.
- Escuche solo en loopback salvo que el usuario necesite expresamente escuchar en la LAN y haya
  puesto `service.allowNonLoopbackBind` a true.
- Combínela con `deception-and-canary-tokens` (qué son los señuelos) y `containment-and-dfir` (qué
  hace un paquete aprobado).

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS) y abra
el panel **«Alertas y aprobaciones»** (`dev28.alert_title`, ayuda `rf.alerting`) en la tarjeta
**«Herramientas de Wi-Fi, red y radio»** (`dev28.card_title`, ayuda `rf.v28`).

1. Pulse **«Actualizar»** (`dev28.refresh`). El panel muestra si el servicio está en marcha, su
   dirección, los dispositivos enlazados, los aprobadores y si está en simulación o en real.
2. La plataforma nunca arranca el servicio por usted. Copie el comando de arranque que muestra el
   panel (**«Copiar»**, `dev28.copy`) y ejecútelo en una terminal.
3. Con el dispositivo portátil emparejado por USB, **«Enlazar el dispositivo con el servicio de
   alertas»** (`dev28.alert_link`) crea la clave del dispositivo y se la entrega por el cable.
   **«Enviar evento de prueba»** (`dev28.alert_test`) comprueba el recorrido de extremo a extremo.
4. **«Peticiones de contención a la espera de dos aprobadores»** (`dev28.alert_pending`) muestra
   los paquetes abiertos. Los enlaces de aprobación nunca se muestran aquí; solo llegan al teléfono
   de cada aprobador.
5. **«Respuesta automática cuando alguien toca un señuelo»** (`dev28.alert_decoy`) es de solo
   lectura.

**CLI.** Primero copie `data/alerting/alerting.template.json` en `engagement/alerting.json` y
sustituya cada valor `REPLACE` por nombres reales y temas largos y aleatorios. Después, desde la
carpeta `tools`:

| Tarea | Comando |
|---|---|
| Comprobar configuración, activaciones, bloqueos y paquetes | `python -m axoltek.alerting status --engagement ../engagement` |
| Enviar una notificación de prueba a todos los canales (o a uno) | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| Arrancar el servicio (loopback de forma predeterminada) | `python -m axoltek.alerting serve --engagement ../engagement` |
| Escuchar en la LAN (también requiere la activación en la configuración) | añada `--bind <address> --port 8711` |
| Eliminar ya los bloqueos caducados | `python -m axoltek.alerting sweep --engagement ../engagement` |
| Verificar el registro de auditoría | `python -m axoltek.alerting verify --engagement ../engagement` |
| Una persona confirma la eliminación no verificada de un bloqueo | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| Crear una clave de dispositivo sin la GUI | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device` muestra la clave una sola vez. Es preferible el botón de la GUI, que entrega la
clave directamente al dispositivo. Si usa el comando, el usuario pasa la clave al dispositivo por
el enlace serie emparejado; no debe pegarse en el chat ni guardarse en ningún otro sitio.

**Dónde se guardan los resultados.** `engagement/alerting.json` (configuración y claves de
dispositivo, excluido de git), `engagement/alerts/packages/<PKG-ID>.json`,
`engagement/alerts/approvals/tokens.json` (solo hashes de los enlaces),
`engagement/alerts/state/blocks.json`, `engagement/alerts/audit.jsonl` y los anclajes de auditoría
en `engagement/evidence/evidence-manifest.jsonl`.

**Nivel.** Tier 1 para `status`, `verify` y `test-notify`. Tier 2 para ejecutar el servicio. Tier
3, con dos aprobadores identificados, para cualquier cosa que contenga un activo real. La
respuesta automática ante señuelos es la única acción automática, y solo después de la activación
por una persona identificada.

**Cómo verificar.** `status` muestra `execution_live: false` y `decoy_auto_response: false` salvo
que alguien los haya cambiado deliberadamente, con los motivos indicados. `serve` termina con el
código 2 y explica el motivo si se incumple la regla de dos personas. `verify` devuelve
`"ok": true`. `test-notify` devuelve `ok` para cada canal y los aprobadores confirman que el
mensaje llegó.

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
| `dev28.refresh` | Refresh | Actualizar |
| `dev28.copy` | Copy | Copiar |
| `dev28.alert_link` | Link device to alert service | Enlazar el dispositivo con el servicio de alertas |
| `dev28.alert_test` | Send test event | Enviar evento de prueba |
| `dev28.alert_pending` | Containment requests waiting for two approvers | Peticiones de contención a la espera de dos aprobadores |
| `dev28.alert_decoy` | Automatic response when a decoy is touched | Respuesta automática cuando alguien toca un señuelo |
<!-- labels:end -->
