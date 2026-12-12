<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Radio Sub-GHz (mandos a distancia)

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/sub-ghz.md) · [Español](../es/sub-ghz.md) · [Français](../fr/sub-ghz.md) · [Deutsch](../de/sub-ghz.md) · [Italiano](../it/sub-ghz.md) · [Português](../pt/sub-ghz.md) · [日本語](../ja/sub-ghz.md) · [한국어](../ko/sub-ghz.md) · [简体中文](../zh-Hans/sub-ghz.md) · [繁體中文](../zh-Hant/sub-ghz.md)

El menú 2 trabaja con los mandos de radio de puertas, garajes, alarmas y enchufes (315, 433,92, 868 y 915 MHz). Puede decirte si un mando es fácil de copiar.

<!-- feature: subghz-band -->
## Cambiar de banda

**Dónde encontrarlo:** `2. [Sb] Sub-GHz RF` > `1. Cycle Band (NZ/AU)`

<!-- section: what -->
### Qué hace

Pasa la radio Sub-GHz a la banda siguiente: 433,92, 315, 868,35 y 915 MHz, y muestra el nivel de ruido en ella.

<!-- section: when -->
### Cuándo usarlo

Antes de capturar un mando que usa otra banda. En Nueva Zelanda y Australia la mayoría de los mandos usan 433,92 MHz.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo sintoniza el receptor. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 2. Sub-GHz, resalta 1. Cycle Band (NZ/AU) y pulsa la rueda.
2. Repite hasta que la ficha muestre la banda que quieres.
3. Pulsa la rueda u OK para cerrar la ficha.

![Cambiar de banda: el elemento del menú, resaltado](../images/subghz-band-menu.png)

<!-- section: result -->
### Qué significa el resultado

Un "Live Noise Floor" de unos -100 dBm es una banda tranquila. "RADIO FAULT: CC1101 missing" en rojo significa que el módulo de radio no funciona.

El ruido de fondo se muestra como un intervalo ("Noise floor A..B dBm (4x)") a partir de cuatro lecturas estabilizadas. "RSSI floor stuck" significa que la radio no recibe de verdad: ejecute el autodiagnóstico.

<!-- section: next -->
### Qué hacer después

¿No sabes la banda? Usa 2. Freq Hopper Sweep mientras pulsas el mando.

<!-- feature: subghz-hopper -->
## Barrido de frecuencias

**Dónde encontrarlo:** `2. [Sb] Sub-GHz RF` > `2. Freq Hopper Sweep`

<!-- section: what -->
### Qué hace

Escucha por turnos en 315, 433,92, 868 y 915 MHz (1 segundo en cada banda, 2 pasadas: 8 segundos en total) e informa de la señal más fuerte.

<!-- section: when -->
### Cuándo usarlo

Para saber qué banda usa un mando: sigue pulsándolo mientras barre.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo recibe. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 2. Sub-GHz, resalta 2. Freq Hopper Sweep y pulsa la rueda.
2. Sigue pulsando el botón del mando cerca del dispositivo durante el barrido.
3. Lee la ficha final.

![Barrido de frecuencias: el elemento del menú, resaltado](../images/subghz-hopper-menu.png)

![Barrido de frecuencias: la pantalla de ejecución mientras trabaja](../images/subghz-hopper-run.png)

<!-- section: result -->
### Qué significa el resultado

"Strongest: X MHz" con un pico por encima de -82 dBm significa que se encontró una señal ahí. "No carrier" significa que no se oyó nada fuerte. "CC1101 RSSI floor stuck" es un fallo de radio, no una banda tranquila.

El barrido escucha 1 segundo en cada una de las 4 bandas, dos veces. Mantén pulsado el botón del mando durante todo el barrido: una pulsación corta se pierde fácilmente.

<!-- section: next -->
### Qué hacer después

Cambia la banda a la frecuencia más fuerte y captura.

<!-- feature: subghz-capture -->
## Capturar un mando y comprobar si se puede copiar

**Dónde encontrarlo:** `2. [Sb] Sub-GHz RF` > `3. Capture Remote`

<!-- section: what -->
### Qué hace

Escucha hasta 30 segundos hasta 3 pulsaciones del mismo botón de un mando de radio (espera a que sueltes entre pulsaciones, para que una pulsación larga nunca cuente dos veces), las compara y te dice si el mando usa un código fijo (fácil de copiar) o un código variable (cambia en cada pulsación). Solo un código FIXED (pulsaciones idénticas) se guarda como reproducible en la lista de 8 huecos. Un código ROLLING o UNKNOWN se conserva solo como evidencia y nunca se reproduce. Una sola pulsación nunca se guarda como reproducible. Un mando infrarrojo se captura desde su primera pulsación.

<!-- section: when -->
### Cuándo usarlo

Para comprobar lo seguro que es el mando de tu propia puerta, garaje, alarma o enchufe.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo recibe. Captura únicamente mandos tuyos. Nunca captures ni reproduzcas la llave de un coche. Los mandos de código variable solo se capturan y clasifican, nunca se reproducen. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Elige primero la banda correcta (1. Cycle Band).
2. Abre 2. Sub-GHz, resalta 3. Capture Remote y pulsa la rueda (o pulsa OK en el menú principal con Sub-GHz resaltado).
3. Acerca el mando al dispositivo y pulsa el MISMO botón hasta 3 veces, con aproximadamente 1 segundo entre pulsaciones, soltándolo entre una y otra (la pantalla muestra "Press 1/3" y "Release the button"). Gira la rueda para +30 s si necesitas más tiempo.
4. Lee la tarjeta: "FIXED CODE SAVED!" significa que se guardó como reproducible; "EVIDENCE ONLY: ..." ("Kept as evidence only - rolling/unknown: no replay") significa que se registró pero nunca se reproducirá. Pulsa la rueda para cerrarla.
5. En la GUI, pulsa Cargar análisis en "Análisis de capturas y hallazgos" para ver el veredicto. El botón de la GUI "Clasificar un mando (3 pulsaciones)" hace las tres pulsaciones en una sola ejecución.

![Capturar un mando y comprobar si se puede copiar: el elemento del menú, resaltado](../images/subghz-capture-menu.png)

![Capturar un mando y comprobar si se puede copiar: la pantalla de ejecución mientras trabaja](../images/subghz-capture-run.png)

<!-- section: result -->
### Qué significa el resultado

FIXED (High): el mismo código en cada pulsación, así que cualquiera que lo grabe una vez puede reproducirlo. ROLLING (Low): el código cambia en cada pulsación, lo que resiste una reproducción simple. UNKNOWN (Info): las pulsaciones no coincidieron limpiamente; vuelve a capturar más cerca de la antena. "1 press: press 2-3 times" significa que solo se oyó una pulsación: vuelve a ejecutarlo y pulsa más veces. "Nothing in 30 s" significa que la radio funcionó pero no oyó nada. Los códigos ROLLING y UNKNOWN se conservan solo como evidencia (sus tiempos en bruto no se guardan) y el dispositivo nunca los reproduce.

La etiqueta del código indica qué se decodificó: "OOK PT2262/EV1527" se usa solo para una trama completa de 24 o 25 bits; las demás tramas completas son "OOK fixed-length (N-bit frame)"; una trama corta o rota es "Unknown OOK (partial N bits)" y cuenta como UNKNOWN.

<!-- section: next -->
### Qué hacer después

Para un mando FIXED, sustituye el receptor por uno de código variable o actualiza su firmware. Usa Guardar hallazgos en la GUI para llevar el veredicto al informe.

<!-- feature: subghz-saved -->
## Mandos guardados (reproducir)

**Dónde encontrarlo:** `2. [Sb] Sub-GHz RF` > `4. Saved Remotes (Play)`

<!-- section: what -->
### Qué hace

Muestra los mandos que capturaste (radio e infrarrojos comparten una lista de 8 huecos). Elige uno para reproducirlo (una copia limpia) o borrarlo. Solo se pueden reproducir los códigos FIXED y los códigos infrarrojos completos. Las entradas de radio marcadas con [?] no se pueden reproducir: un código variable muestra "ROLLING: never replayed" y uno sin verificar (por ejemplo, guardado por un firmware anterior) muestra "UNKNOWN: re-capture to verify".

<!-- section: when -->
### Cuándo usarlo

Para demostrar, con tu propio equipo, que un mando de código fijo se puede copiar.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Transmite. Reproduce solo hacia equipos que sean tuyos. Los mandos de código variable y los no verificados nunca se reproducen. La región de transmisión viene bloqueada en Nueva Zelanda por defecto, y el dispositivo rechaza las bandas no permitidas en esa región (315 y 868 MHz en Nueva Zelanda). Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 2. Sub-GHz, resalta 4. Saved Remotes (Play) y pulsa la rueda.
2. Gira hasta un mando guardado (RF o IR con su código) y pulsa la rueda: se abre una tarjeta con Play, Delete y Back ("Play (locked)" en una entrada que no se puede reproducir).
3. Elige Play: se envía una trama al instante. En la tarjeta de resultado, pulsa la rueda para volver a la tarjeta Play / Delete / Back, u OK para salir.
4. Para quitar una sola entrada, elige Delete: "DELETE REMOTE N?" (Click = Yes, OK = No). [Clear All Remotes] quita todas las entradas IR y Sub-GHz, pero solo después de "Delete all N remotes?" (Click = Yes, OK = No). Guarda antes tus hallazgos (Guardar hallazgos).

![Mandos guardados (reproducir): el elemento del menú, resaltado](../images/subghz-saved-menu.png)

<!-- section: result -->
### Qué significa el resultado

"SINGLE-FRAME PLAY TX!" significa que se envió: una trama limpia y la pausa que el mando deja entre tramas, enviadas 5 veces como un botón mantenido, en la frecuencia exacta de la captura. Las entradas IR muestran la tarjeta infrarroja con el reintento de portadora (ver Infrarrojos). "PLAY FAILED" significa que no se envió nada (por ejemplo, la banda está bloqueada o falta la radio). "NOT PLAYABLE" con "Kept as evidence only - rolling/unknown: no replay" significa que la entrada es un código variable o sin verificar: vuelve a capturarlo con 2-3 pulsaciones. "REMOTES CLEARED" significa que Clear All Remotes vació la lista completa. En la GUI, el panel "Mandos guardados en el dispositivo" muestra las mismas entradas con un botón Eliminar para cada una (reproducir solo en las entradas reproducibles, con la confirmación escrita).

<!-- section: next -->
### Qué hacer después

Si tu receptor reaccionó a la copia, regístralo como hallazgo y planifica el cambio a código variable.

<!-- feature: subghz-universal -->
## Mando universal

**Dónde encontrarlo:** `2. [Sb] Sub-GHz RF` > `5. Universal Remote`

<!-- section: what -->
### Qué hace

Envía códigos de encendido/apagado de 9 marcas de televisores y proyectores por infrarrojos (LG/Vizio, Samsung, Sony, Panasonic, Philips RC5 y RC6, TCL/Hisense Roku, Toshiba y proyector Epson, cada una con su propio protocolo y portadora), luego una breve ráfaga en 433,92 MHz, con progreso y un botón para detener. Los aires acondicionados, bombas de calor, calefactores, ventiladores y otros dispositivos domóticos no están en este barrido: para ellos usa 3. Capture Remote y Teach & test del menú de infrarrojos.

<!-- section: when -->
### Cuándo usarlo

Para comprobar, con tus propias pantallas, si responden a un mando genérico.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Transmite en cuanto pulsas la rueda. Puede apagar pantallas cercanas; avisa antes a la gente. La ráfaga de 433,92 MHz pasa antes la comprobación de región. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Apunta el lateral izquierdo del dispositivo (donde está el LED IR) a tu televisor o proyector, a 1-2 m.
2. Abre 2. Sub-GHz, resalta 5. Universal Remote y pulsa la rueda.
3. Observa el progreso; pulsa BACK para parar en cualquier momento.
4. Lee la ficha y pulsa la rueda.

![Mando universal: el elemento del menú, resaltado](../images/subghz-universal-menu.png)

<!-- section: result -->
### Qué significa el resultado

"IR codes sent: N/9 brands" y "433.92MHz burst: SENT", "blocked: <motivo>" (las normas de la región lo impidieron) o "no CC1101".

Después de enviar, el dispositivo pregunta "DID THE TARGET REACT?". Elige YES solo si viste reaccionar la pantalla; solo entonces la prueba se guarda como resultado.

<!-- section: next -->
### Qué hacer después

Si no pasó nada, comprueba el LED de infrarrojos del lateral izquierdo de la carcasa con la cámara de un teléfono (se ve un destello morado).

<!-- feature: subghz-spectrum -->
## Vista de espectro

**Dónde encontrarlo:** `2. [Sb] Sub-GHz RF` > `6. Spectrum View`

<!-- section: what -->
### Qué hace

Muestra lo ocupada que está una banda de radio, con un gráfico de barras en directo y una cascada desplazable con un marcador.

<!-- section: when -->
### Cuándo usarlo

Para ver si un mando, sensor o alarma está transmitiendo, o para encontrar un canal tranquilo.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo recibe; nunca transmite. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 2. Sub-GHz, resalta 6. Spectrum View y pulsa la rueda.
2. Pulsa la rueda para cambiar la banda predefinida. Gira la rueda para mover el marcador.
3. Pulsa OK (o mantén pulsada la rueda) para salir.

![Vista de espectro: el elemento del menú, resaltado](../images/subghz-spectrum-menu.png)

![Vista de espectro: la pantalla de ejecución mientras trabaja](../images/subghz-spectrum-run.png)

<!-- section: result -->
### Qué significa el resultado

Los picos son transmisores activos. Una línea plana puede ser simplemente una banda tranquila; pulsa un mando cerca para comprobar que la vista funciona. "CC1101 not detected" significa que falta el módulo de radio.

<!-- section: next -->
### Qué hacer después

Captura la señal que viste con 3. Capture Remote.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
