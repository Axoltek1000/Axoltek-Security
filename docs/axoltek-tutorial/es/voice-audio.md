<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Voz y audio

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

El menú 7 cubre el micrófono, el altavoz, las órdenes de voz sin conexión y el asistente de IA.

<!-- feature: voice-ollama -->
## Preguntar a Ollama (consejo de IA)

**Dónde encontrarlo:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### Qué hace

Envía un breve resumen de los últimos escaneos a tu servidor local de IA Ollama y muestra un consejo de seguridad de una línea. Sin Wi-Fi u Ollama muestra en su lugar un consejo integrado.

<!-- section: when -->
### Cuándo usarlo

Para una pista rápida en lenguaje sencillo después de un escaneo.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo se envían recuentos y frecuencias, y solo a la dirección de Ollama que configures. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Configura antes el servidor: 9. Settings > 2. Set Ollama IP/Host, y únete a un Wi-Fi.
2. Abre 7. Voice & Mic, resalta 1. Ask Ollama Voice y pulsa la rueda.
3. Espera hasta 60 s (este tiempo no se puede ampliar) y lee la ficha. Mientras tanto, la GUI sigue respondiendo.

![Preguntar a Ollama (consejo de IA): el elemento del menú, resaltado](../images/voice-ollama-menu.png)

<!-- section: result -->
### Qué significa el resultado

"OLLAMA AI RESPONSE" muestra el consejo de la IA. "ON-DEVICE AI ADVISOR" significa que no se llegó al servidor y se muestra un consejo integrado.

<!-- section: next -->
### Qué hacer después

Toma el consejo como una pista y compáralo con el informe completo.

<!-- feature: voice-dbmeter -->
## Sonómetro (dB)

**Dónde encontrarlo:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### Qué hace

Mide el nivel de sonido durante 30 segundos (gira la rueda para +30 s) y muestra la media, el mínimo y el máximo, y si se oyó voz.

<!-- section: when -->
### Cuándo usarlo

Para comprobar si una sala es lo bastante silenciosa para conversaciones confidenciales, o para probar el micrófono.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. No se graba ni se envía nada; solo se miden niveles. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 7. Voice & Mic, resalta 2. Acoustic dB Meter y pulsa la rueda.
2. Observa el nivel en directo. Gira para +30 s; BACK para.
3. Lee la ficha.

![Sonómetro (dB): el elemento del menú, resaltado](../images/voice-dbmeter-menu.png)

![Sonómetro (dB): la pantalla de ejecución mientras trabaja](../images/voice-dbmeter-run.png)

<!-- section: result -->
### Qué significa el resultado

"Average: N dB SPL" y "Voice / Conversation: ACTIVE" o "Quiet Room". "Mic returns silence" es un fallo del micrófono.

El medidor ahora muestra "Leq N dB(A) uncal." con Lmin y Lmax: una media ponderada A de la energía sonora de toda la medición. El micrófono no está calibrado: compare lecturas entre sí, no con un sonómetro.

<!-- section: next -->
### Qué hacer después

Si las conversaciones se oyen en zonas públicas, añade enmascaramiento de sonido o cambia las reuniones de sitio.

<!-- feature: voice-fox -->
## Tono de búsqueda de radio (fox-hunt)

**Dónde encontrarlo:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### Qué hace

Activa un tono cuyo tono sube a medida que la señal Sub-GHz es más fuerte, para que puedas caminar hacia un transmisor oculto.

<!-- section: when -->
### Cuándo usarlo

Para localizar un transmisor que viste en la vista de espectro.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo recibe en la banda actual. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Sintoniza antes la banda (2. Sub-GHz > 1. Cycle Band).
2. Abre 7. Voice & Mic, resalta 3. RF Fox-Hunt Tone y pulsa la rueda para activarlo.
3. Muévete; cuanto más agudo, más cerca estás.
4. Vuelve a elegir el elemento para desactivarlo.

![Tono de búsqueda de radio (fox-hunt): el elemento del menú, resaltado](../images/voice-fox-menu.png)

<!-- section: result -->
### Qué significa el resultado

"RF FOX-HUNT TONE: ON" con la banda y el nivel de señal actual.

<!-- section: next -->
### Qué hacer después

Cuando lo encuentres, captura la señal con 2. Sub-GHz > 3. Capture Remote.

<!-- feature: voice-bt -->
## Emparejar unos auriculares Bluetooth

**Dónde encontrarlo:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### Qué hace

Busca dispositivos de audio Bluetooth. El chip del dispositivo solo admite Bluetooth Low Energy, así que los auriculares clásicos no pueden conectarse; la pantalla lo indica.

<!-- section: when -->
### Cuándo usarlo

Solo para confirmar esta limitación.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 7. Voice & Mic, resalta 4. Pair BT Headset y pulsa la rueda.
2. Elige la fila de búsqueda: el dispositivo se reinicia en modo Bluetooth (unos 10 s). Después elige cualquier fila de auriculares y lee el mensaje.
3. Elige la última fila para salir.

![Emparejar unos auriculares Bluetooth: el elemento del menú, resaltado](../images/voice-bt-menu.png)

<!-- section: result -->
### Qué significa el resultado

"BT AUDIO UNAVAILABLE": usa el altavoz integrado. El mensaje es el mismo en modo Bluetooth.

<!-- section: next -->
### Qué hacer después

Sal del modo Bluetooth con BACK en el menú BLE, tras 5 minutos sin uso o con cualquier elemento de Wi-Fi o de voz (por ejemplo 5. Voice Commands); el dispositivo se reinicia en modo normal.

<!-- feature: voice-commands -->
## Órdenes de voz

**Dónde encontrarlo:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### Qué hace

Reconoce en el propio dispositivo órdenes cortas habladas en inglés, sin Internet: di "Hi ESP" y luego una orden como "scan network", "battery status", "start canary" o "volume up". Cada orden abre la misma pantalla que el menú.

<!-- section: when -->
### Cuándo usarlo

Para usarlo con las manos libres sobre el terreno.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. La voz se procesa en el dispositivo. Las órdenes que cambian algo (canary on/off, volumen) esperan a que gires hasta YES y pulses la rueda; la voz nunca transmite. En modo Bluetooth las órdenes de voz están desactivadas; al elegir 5. Voice Commands el dispositivo se reinicia antes en modo normal. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 7. Voice & Mic, resalta 5. Voice Commands y pulsa la rueda.
2. Di "Hi ESP", espera el pitido y di la orden. También puedes pulsar la rueda para hablar sin la palabra de activación.
3. Para una orden que cambia un ajuste, gira hasta YES y pulsa la rueda antes de 15 segundos.
4. Pulsa OK (o mantén pulsada la rueda) para salir.

![Órdenes de voz: el elemento del menú, resaltado](../images/voice-commands-menu.png)

![Órdenes de voz: la pantalla de ejecución mientras trabaja](../images/voice-commands-run.png)

<!-- section: result -->
### Qué significa el resultado

"Heard:" muestra la orden y "Result:" lo que pasó. "scan network" abre la pantalla de ejecución del escaneo Wi-Fi. "Unavailable" significa que no están instalados los modelos de voz.

<!-- section: next -->
### Qué hacer después

Activa 6. Wake Word On/Off para usar la voz sin abrir esta pantalla.

<!-- feature: voice-wake -->
## Activar o desactivar la palabra de activación

**Dónde encontrarlo:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### Qué hace

Activa o desactiva la escucha en segundo plano de "Hi ESP". Activada, las órdenes de voz funcionan también desde el menú principal, y el ajuste se mantiene tras reiniciar.

<!-- section: when -->
### Cuándo usarlo

Si quieres control por voz en todo momento.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Gasta algo más de batería. Las demás funciones de micrófono la pausan mientras se usan. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 7. Voice & Mic, resalta 6. Wake Word On/Off y pulsa la rueda.
2. Lee la ficha (WAKE WORD: ON u OFF).

![Activar o desactivar la palabra de activación: el elemento del menú, resaltado](../images/voice-wake-menu.png)

<!-- section: result -->
### Qué significa el resultado

ON: di "Hi ESP" y una orden en cualquier momento. OFF: el micrófono queda libre. En modo Bluetooth la palabra de activación está siempre desactivada; vuelve cuando el dispositivo se reinicia en modo normal.

<!-- section: next -->
### Qué hacer después

Desactívala cuando no la necesites para ahorrar batería.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
