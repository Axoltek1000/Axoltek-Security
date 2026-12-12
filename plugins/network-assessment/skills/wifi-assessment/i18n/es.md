<!-- translation: lang=es source=plugins/network-assessment/skills/wifi-assessment/SKILL.md source-sha256=6eb95f26e225 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Evaluación de redes WiFi

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

La red inalámbrica extiende la red más allá de las paredes del edificio y a menudo es la parte del entorno peor gobernada. Un SSID débil, una red de invitados plana o un punto de acceso no autorizado pueden dar a un atacante sentado en el aparcamiento el mismo alcance que a alguien en un escritorio. Esta skill comprueba tanto la postura de seguridad como si la cobertura es realmente adecuada.

**Requisitos previos:** alcance superado, los SSID, sedes y bandas de frecuencia dentro del alcance están listados en `engagement/scope.md`, y trabaja bajo `safety-ruleset` (el estudio pasivo y la revisión de configuración son de Nivel 1; cualquier ataque activo de radiofrecuencia es de Nivel 2).

## Estudio del emplazamiento: cobertura y radiofrecuencia

- **Mapee la señal y la cobertura.** Recorra las sedes y anote la intensidad de la señal, las zonas muertas y la propagación excesiva más allá del perímetro del edificio. Los huecos son un problema de disponibilidad y de seguridad física; las fugas son un problema de exposición.
- **Anote el estado de la radiofrecuencia.** El solapamiento de canales, las interferencias y la contención en el mismo canal afectan tanto a la fiabilidad como a la viabilidad de los ataques.

## Revisión del cifrado y la autenticación

- **Estándar de cifrado.** Se prefiere WPA3; WPA2 es aceptable con salvedades; WEP/WPA o los SSID corporativos abiertos son hallazgos en sí mismos. Señale los modos de transición que degradan en silencio a la opción más débil.
- **Modelo de autenticación.** 802.1X/EAP con identidad por usuario es mejor que una PSK compartida; una PSK compartida que nunca se rota y que conoce todo el mundo es una debilidad sistémica. Compruebe el método EAP y la validación de certificados donde se use 802.1X.
- **Protección de tramas de gestión (802.11w).** Verifique que está activada: sin ella, los ataques de desautenticación y de gemelo malvado (evil twin) son mucho más fáciles.

## Puntos de acceso no autorizados, gemelo malvado y segmentación

- **Exposición a puntos de acceso no autorizados y gemelos malvados.** Detecte puntos de acceso no autorizados conectados a la red cableada corporativa y SSID que suplantan la red corporativa. Evalúe si el WIDS/WIPS los detectaría y alertaría de verdad.
- **Segmentación de SSID.** Invitados, red corporativa, OT e IoT deben ser redes aisladas, no solo SSID distintos que comparten una VLAN. Verifique el aislamiento de invitados (bloqueo entre clientes, sin ruta hacia la red interna) y que OT/IoT no pueda llegar a la red corporativa.

## Registre los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (sede/SSID, enmascarado según exija el alcance), evidencia (lecturas del estudio, exportación de la configuración, resultados de detección), impacto en el negocio, remediación (migrar a WPA3/802.1X, activar 802.11w, aislar los SSID, ajustar el WIPS) y referencias de marcos (corresponde a redes inalámbricas de NZISM, CIS Control 12 «Network Infrastructure Management» y controles afines de Essential Eight). Pase los fallos de segmentación a `internal-network-pentest`; puntúe con `risk-scoring`; coordine la secuencia mediante `engagement-orchestrator`.

## Salvaguardas

- La desautenticación, la captura de handshakes y la simulación de gemelo malvado o de punto de acceso no autorizado son de Nivel 2: perturban a usuarios reales y necesitan aprobación explícita, un límite de tiempo y cuidado para no afectar a vecinos ni a SSID fuera del alcance.
- Legislación de radio: realice pruebas de desautenticación o de gemelo malvado solo en un entorno apantallado o aislado, o donde no puedan verse afectadas estaciones de terceros, y confirme antes las normas de radio locales (NZ: Radiocommunications Act 1989 y las General User Radio Licences; consulte `docs/LEGAL.md`). Prefiera las comprobaciones pasivas (por ejemplo, verificar que las Protected Management Frames son obligatorias) a enviar tramas de desautenticación.
- Cualquier material capturado (por ejemplo, un handshake de PSK) se trata solo en condiciones autorizadas, sin conexión y dentro del alcance; el descifrado se hace en sistemas aislados aprobados y el material se destruye al terminar el encargo. No apunte nunca a redes fuera del alcance.
- Ninguna interferencia intencionada (jamming) ni denegación de servicio en ningún nivel. Registre cada acción activa de radiofrecuencia en `activity-log.md` con la hora, el lugar y el SSID.

## Ejecútelo con Axoltek

Sin un dispositivo Axoltek, esta skill es **solo metodología, sin automatización integrada**: realice el estudio y la revisión de configuración a mano y escriba los hallazgos con el esquema de `risk-scoring`.

Con un dispositivo Axoltek emparejado con este equipo, la pestaña de la GUI **02 · Seguridad inalámbrica y física (dispositivo Axoltek, dominio 13)** (clave de etiqueta `gui.tab_wireless`) ayuda con las partes pasivas:

1. **Dispositivo Axoltek · emparejamiento y modo autónomo** (`gui.rf_card_device`, ayuda `rf.device`): empareje el dispositivo y compruebe que está conectado.
2. **¿Qué tipo de lugar estás revisando?** (`gui.facility_q`, ayuda `rf.guided`) y la **On-device field walk checklist** (`gui.rf_fieldwalk_hdr`, ayuda `rf.fieldwalk`) guían el recorrido por el emplazamiento.
3. **Análisis de capturas y hallazgos** (`dev29.an_title`, ayuda `rf.analyses`) solo recibe. Convierte lo que el dispositivo ha escuchado en hallazgos que usted revisa antes de guardarlos.

La configuración del dispositivo, las normas de radio y todo lo que transmite se tratan en la skill `axoltek-device-and-rf-assessment`; léala antes de cualquier paso activo de radiofrecuencia.

**CLI.** No hay recopilador inalámbrico por línea de comandos. Use la GUI.

**Dónde queda la salida (carpeta del encargo).** Los hallazgos inalámbricos se escriben como `findings/DOM13-*.md` y aparecen en la sección inalámbrica y física del informe. La puntuación inalámbrica indica «Not evaluated» hasta que se haya ejecutado una comprobación real: nunca la presente como aprobada.

**Nivel.** El estudio pasivo, la escucha y la revisión de configuración son de Nivel 1. La desautenticación, la captura de handshakes y las pruebas de gemelo malvado son de Nivel 2, necesitan un entorno apantallado o aislado y deben seguir la nota sobre legislación de radio anterior y `docs/LEGAL.md`. Nunca pida al usuario que escriba en el chat una frase de contraseña de Wi-Fi ni ninguna otra contraseña.

**Cómo verificarlo.** Abra los hallazgos `DOM13-*` y compruebe que cada uno nombra la sede o el SSID (enmascarado según exija el alcance) y la evidencia. Confirme que `activity-log.md` enumera cada acción activa de radiofrecuencia con la hora, el lugar y el SSID.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.tab_wireless` | 02 · Wireless & physical security (Axoltek device, domain 13) | 02 · Seguridad inalámbrica y física (dispositivo Axoltek, dominio 13) |
| `gui.rf_card_device` | Axoltek device · pairing & standalone mode | Dispositivo Axoltek · emparejamiento y modo autónomo |
| `help.rf.device.title` | Axoltek handheld device | Dispositivo portátil Axoltek |
| `gui.facility_q` | What kind of place are you checking? | ¿Qué tipo de lugar está revisando? |
| `help.rf.guided.title` | Guided walkthrough | Recorrido guiado |
| `gui.rf_fieldwalk_hdr` | ON-DEVICE FIELD WALK CHECKLIST (5 CHECKPOINTS) | LISTA DE RECORRIDO EN CAMPO DEL DISPOSITIVO (5 PUNTOS DE CONTROL) |
| `help.rf.fieldwalk.title` | Walk-around checklist | Lista de comprobación del recorrido |
| `dev29.an_title` | Capture analysis and findings | Análisis de capturas y hallazgos |
| `help.rf.analyses.title` | Capture analysis and findings | Análisis de capturas y hallazgos |
<!-- labels:end -->
