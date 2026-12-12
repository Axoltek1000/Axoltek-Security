<!-- translation: lang=es source=plugins/resilience-and-response/skills/deception-and-canary-tokens/SKILL.md source-sha256=ab34fa08c965 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Engaño y tokens canario (`deception-and-canary-tokens`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Un señuelo que nadie legítimo usa nunca es una de las alarmas más baratas y fiables que existen:
si alguien lo toca, algo va mal. Los señuelos también son fáciles de olvidar, y una cuenta de
administrador falsa olvidada es un riesgo real. Esta skill mantiene cada señuelo bajo control:
planificado con un responsable, aprobado, verificado para que alerte y retirado a tiempo con
prueba.

**Requisitos previos:** el alcance está aprobado; las ubicaciones de los señuelos constan en
`engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. Planificar, leer el registro y
revisar las caducidades es Tier 1 (solo archivos). Desplegar un señuelo en un directorio, cuenta de
nube, base de datos o recurso compartido real cambia el entorno, por lo que es Tier 3:
`scope.tier3Governance` activado y una aprobación con doble firma (dos personas identificadas y
distintas) para la tarea.

## Tipos de token

| Tipo | Qué es | Alerta que debería ver |
|---|---|---|
| `canary_cloud_key` | una clave de acceso con un límite que lo deniega todo (AWS o Azure) | cualquier uso de la clave en CloudTrail o en los registros de inicio de sesión |
| `honey_spn` | una cuenta de servicio con un SPN que nadie usa | una solicitud de ticket Kerberos para ella (evento 4769) |
| `decoy_tier0_account` | una cuenta falsa de aspecto privilegiado a la que se deniega cualquier tipo de inicio de sesión | cualquier consulta o intento de inicio de sesión |
| `canary_file` | un archivo tentador que solo contiene un marcador | un evento de auditoría de lectura (4663 en Windows) |
| `canary_db_row` | un registro falso en una tabla real | cualquier consulta que lo devuelva |
| `decoy_url` | una ruta a la que nada enlaza | cualquier petición a ella |

Los parámetros se comprueban frente a patrones estrictos antes de incluirlos en un plan, para que
un valor hostil no pueda colar comandos adicionales. Se rechazan las ubicaciones en alojamiento
público (repositorios públicos, sitios de pegado, índices de paquetes).

## Ciclo de vida

1. **Planificar:** tipo, parámetros, responsable, aprobador, ruta de alerta y duración (90 días de
   forma predeterminada, límite estricto de 180 días). Axoltek escribe un plan con los pasos de
   despliegue, supervisión, verificación, retirada y verificación de la retirada para que una
   persona lo revise.
2. **Desplegar (Tier 3):** una persona ejecuta los pasos de despliegue y después lo registra. El
   registro se rechaza sin gobernanza Tier 3 y sin una aprobación válida con doble firma.
3. **Verificar:** active el señuelo de forma segura, como describe el plan, y registre la alerta
   como evidencia. Un señuelo que no alertó es un hallazgo sobre la detección, no un éxito.
4. **Revisar caducidades:** todo lo que haya pasado su fecha de caducidad se marca `expired` con
   avisos destacados. La caducidad nunca se puede ampliar sobre la marcha; los señuelos caducados
   no pueden volver a desplegarse ni verificarse.
5. **Retirar:** una persona ejecuta los pasos de retirada y después confirma con evidencia que el
   objeto ya no existe.

Los secretos (material de las claves canario, contraseñas de los honey-SPN) se crean en el propio
equipo del operador cuando ejecuta el plan y nunca se escriben en el plan ni en el registro. Nunca
pida al usuario que los pegue en el chat.

## Registre los hallazgos

Registre en `engagement/findings/` (esquema de `risk-scoring`): señuelos que no alertaron (carencia
de detección), señuelos caducados que siguen presentes y señuelos sin responsable. Referencias de
marcos: técnicas de señuelo de MITRE D3FEND, NIST CSF 2.0 DE.CM, CIS Control 13. Una alerta que
usted vio dispararse está confirmada; «el SIEM debería detectarlo» es `candidate`.

## Salvaguardas

- Nunca despliegue un señuelo sin la aprobación Tier 3 ni en una ubicación que el alcance no
  cubra. Nunca use la cuenta de una persona real como señuelo.
- Cada señuelo tiene caducidad, responsable y paso de retirada. Revise las caducidades en cada
  punto de control.
- Los señuelos no deben conceder acceso real. Una clave canario lleva un límite que lo deniega
  todo; a una cuenta señuelo se le deniega todo tipo de inicio de sesión mediante la directiva de
  grupo de Tier-0.
- La respuesta automática cuando se toca un señuelo está desactivada salvo que una persona
  identificada la haya activado (vea `alerting-and-approved-auto-response`).
- Combínela con `detection-and-logging-coverage` (¿llega la alerta a una persona?) y
  `incident-response-readiness`.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

- Las tareas canario Tier 3 (por ejemplo, los canarios de identidad, nube, base de datos y web) se
  eligen en **«02 · Nivel de ejecución y gobernanza»** (`gui.card_tier`, ayuda `tier.tier3`),
  que pide la aprobación de dos personas. Cuando se ejecuta una de esas tareas, Axoltek solo
  planifica el honeytoken correspondiente; nunca lo despliega.
- El panel **«Trampa de red LAN (canario de red)»** (`dev28.trip_title`, ayuda `rf.tripwire`) de
  la tarjeta **«Herramientas de Wi-Fi, red y radio»** (`dev28.card_title`, ayuda `rf.v28`) activa
  puertos señuelo en el dispositivo portátil Axoltek emparejado. Solo escucha y registra quién se
  conecta.
- **«Respuesta automática cuando alguien toca un señuelo»** se muestra en solo lectura en el panel
  **«Alertas y aprobaciones»** (`dev28.alert_title`, ayuda `rf.alerting`).

Todavía no hay una tarjeta para el registro; use la CLI.

**CLI.** Ejecute desde la carpeta `tools`. Tenga en cuenta que `--engagement` va **antes** del
comando:

| Tarea | Comando |
|---|---|
| Planificar un token | `python -m axoltek.deception --engagement ../engagement plan --type canary_file --params "{\"os\": \"linux\", \"path\": \"/srv/finance/old-credentials.txt\"}" --owner "<owner full name>" --approver "<approver full name>" --alert-route "siem:soc" --days 60` |
| Registrar que una persona lo desplegó (Tier 3) | `python -m axoltek.deception --engagement ../engagement deployed --id DC-XXXXXXXX --by "<name>" --task T3-IAM-CANARY-01` |
| Registrar que la alerta se disparó | `python -m axoltek.deception --engagement ../engagement verify --id DC-XXXXXXXX --evidence alert-evidence.json --by "<name>"` |
| Buscar tokens caducados | `python -m axoltek.deception --engagement ../engagement sweep` |
| Iniciar la retirada y después confirmar que ya no existe | `... retire --id DC-XXXXXXXX --by "<name>"` y después `... confirm-retired --id DC-XXXXXXXX --evidence gone-evidence.json --by "<name>"` |
| Mostrar el registro | `python -m axoltek.deception --engagement ../engagement status` |
| Resumir el token asociado a una tarea Tier 3 | `python -m axoltek.deception --engagement ../engagement task-hook --task T3-CLOUD-CANARY-01` |

Tipos: `canary_cloud_key`, `honey_spn`, `decoy_tier0_account`, `canary_file`, `canary_db_row`,
`decoy_url`. En `--params`, las rutas de Windows necesitan barras invertidas dobles dentro del
JSON. Los archivos de evidencia son pequeños objetos JSON que usted escribe (qué hizo, cuándo, qué
vio). El código de salida 3 significa que se rechazó un paso del ciclo de vida; el motivo aparece en
la salida.

**Dónde se guardan los resultados.** `engagement/deception/deception-register.json` (cada token y
su historial), `engagement/deception/plans/<id>.md` y `.json` (los pasos revisados) y
`engagement/deception/engagement-canary.json` (el valor canario propio del encargo).

**Nivel.** Tier 1 para planificar, revisar caducidades y leer. Tier 3, con aprobación de doble
firma, para desplegar.

**Cómo verificar.** `status` muestra cada token como `planned`, `deployed`, `verified`,
`verification_failed`, `expired`, `retire_pending` o `retired`. Al final del encargo, todos los
tokens deben estar en `retired` y `sweep` no debe mostrar avisos.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.tier3.title` | Tier 3 dual approval | Doble aprobación de Nivel 3 |
| `dev28.trip_title` | LAN Tripwire (network canary) | Trampa de red LAN (canario de red) |
| `help.rf.tripwire.title` | Network tripwire | Trampa de red |
| `dev28.card_title` | Wi-Fi, network & radio tools | Herramientas de Wi-Fi, red y radio |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Herramientas de Wi-Fi, red y radio |
| `dev28.alert_title` | Alerts and approvals | Alertas y aprobaciones |
| `help.rf.alerting.title` | Alerts and approvals | Alertas y aprobaciones |
<!-- labels:end -->
