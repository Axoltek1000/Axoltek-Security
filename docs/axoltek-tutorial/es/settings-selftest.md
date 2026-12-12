<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Ajustes y autodiagnóstico del hardware

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

El menú 9 contiene los ajustes del dispositivo. Pulsa OK en el menú principal con Settings resaltado para abrir esta lista directamente.

<!-- feature: settings-wifi -->
## Conectarse a un Wi-Fi

**Dónde encontrarlo:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### Qué hace

Busca redes, te deja elegir una, escribir su contraseña con la rueda y la guarda.

<!-- section: when -->
### Cuándo usarlo

Antes de usar las herramientas de red, la hora por NTP, la radio por Internet u Ollama.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. La contraseña se guarda en el dispositivo y nunca aparece en las capturas de pantalla. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 1. Connect Local WiFi y pulsa la rueda.
2. Gira hasta tu red y pulsa la rueda.
3. Escribe la contraseña: gira hasta cada carácter y pulsa la rueda. Pulsa OK (o elige [SAVE]) para guardar.

![Conectarse a un Wi-Fi: el elemento del menú, resaltado](../images/settings-wifi-menu.png)

<!-- section: result -->
### Qué significa el resultado

El dispositivo se une a la red; la barra de estado muestra que está conectado. También puedes enviar los datos del Wi-Fi desde la GUI.

<!-- section: next -->
### Qué hacer después

Elige la zona horaria (7. Time Zone) para que el reloj se sincronice.

<!-- feature: settings-ai -->
## Conexión de IA (servidor Ollama, clave API, proveedores)

**Dónde encontrarlo:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### Qué hace

2. Set Ollama IP/Host y 3. Set LLM API Key se escriben con la rueda. 10. Add LLM / Voice explica que los proveedores en la nube se añaden desde la GUI.

<!-- section: when -->
### Cuándo usarlo

Para usar el consejo de IA o los proveedores de voz.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Las claves se quedan en el dispositivo y no aparecen en las capturas de pantalla. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 2. Set Ollama IP/Host y pulsa la rueda.
2. Escribe la dirección y el puerto (por ejemplo 192.168.x.x:11434, con la dirección de tu servidor) y pulsa OK para guardar.
3. Para una clave, usa 3. Set LLM API Key de la misma forma, o pégala en la GUI.

![Conexión de IA (servidor Ollama, clave API, proveedores): el elemento del menú, resaltado](../images/settings-ai-menu.png)

<!-- section: result -->
### Qué significa el resultado

El valor guardado lo usa 7. Voice & Mic > 1. Ask Ollama Voice.

<!-- section: next -->
### Qué hacer después

Pruébalo con 1. Ask Ollama Voice.

<!-- feature: settings-pairing -->
## Código de emparejamiento de la GUI

**Dónde encontrarlo:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Qué hace

Muestra el código de 6 cifras que la GUI necesita para emparejarse por Wi-Fi y puede crear uno nuevo.

<!-- section: when -->
### Cuándo usarlo

Al emparejar por el punto de acceso Wi-Fi, o para desconectar un PC que conocía el código anterior.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Un código nuevo también cierra todas las sesiones Wi-Fi existentes. Esta pantalla nunca se captura para las imágenes. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 4. GUI Pairing Code y pulsa la rueda.
2. Escribe el código en la GUI.
3. Para crear un código nuevo, gira hasta New PIN y pulsa la rueda. Pulsa BACK para salir.

![Código de emparejamiento de la GUI: el elemento del menú, resaltado](../images/settings-pairing-menu.png)

<!-- section: result -->
### Qué significa el resultado

La GUI muestra el dispositivo como emparejado.

<!-- section: next -->
### Qué hacer después

Consulta Primeros pasos > Emparejar con la GUI.

<!-- feature: settings-bt -->
## Emparejar audio o micrófono Bluetooth

**Dónde encontrarlo:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### Qué hace

La misma pantalla de audio Bluetooth que Voice & Mic > 4: este chip no admite el audio Bluetooth clásico. Su búsqueda reinicia el dispositivo en modo Bluetooth (unos 10 s).

<!-- section: when -->
### Cuándo usarlo

Solo para confirmar la limitación.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 5. Pair BT Audio/Mic y pulsa la rueda.
2. Lee el mensaje y elige la última fila para salir.

![Emparejar audio o micrófono Bluetooth: el elemento del menú, resaltado](../images/settings-bt-menu.png)

<!-- section: result -->
### Qué significa el resultado

"BT AUDIO UNAVAILABLE".

<!-- section: next -->
### Qué hacer después

Usa el altavoz y el micrófono integrados. Sal del modo Bluetooth con BACK en el menú BLE, tras 5 minutos sin uso o con cualquier elemento de Wi-Fi o de voz.

<!-- feature: settings-clock -->
## Reloj, temporizador y zona horaria

**Dónde encontrarlo:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### Qué hace

6. Set Clock & Timer ajusta el día y la hora y un temporizador (apagado, 5, 15, 30 o 60 minutos). 7. Time Zone elige tu zona y sincroniza la hora por Wi-Fi.

<!-- section: when -->
### Cuándo usarlo

Tras el primer uso, o cuando el reloj va mal.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 7. Time Zone y pulsa la rueda; gira hasta tu zona y pulsa la rueda.
2. Para poner la hora a mano, abre 6. Set Clock & Timer: gira hasta un campo, pulsa para editar, gira para cambiar y vuelve a pulsar.
3. Elige Save & Exit (o pulsa OK) para guardar.

![Reloj, temporizador y zona horaria: el elemento del menú, resaltado](../images/settings-clock-menu.png)

<!-- section: result -->
### Qué significa el resultado

"TIME ZONE SET" con "Synced" si había Wi-Fi; si no, la zona se guarda y se sincroniza más tarde.

¿No hay hora de red? Con el dispositivo conectado por el cable USB, abre en la GUI el panel "Bases de Home Assist (almacenamiento, reloj, región de transmisión)" y pulsa "Sincronizar el reloj del dispositivo con este PC": el dispositivo toma el reloj del PC ("Reloj del dispositivo ajustado desde este PC.").

<!-- section: next -->
### Qué hacer después

Nada más; los registros y los puntos de control ya llevan la hora correcta.

<!-- feature: settings-radio -->
## Radio por Internet y volumen del dispositivo

**Dónde encontrarlo:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### Qué hace

8. Internet Radio reproduce una emisora por el altavoz integrado (necesita Wi-Fi). 9. Device Volume ajusta el volumen de pitidos, voz y radio.

<!-- section: when -->
### Cuándo usarlo

Para tener audio de fondo, o para subir o bajar los pitidos.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 9. Device Volume, pulsa la rueda, gira para fijar el nivel y pulsa la rueda para guardar.
2. Para la radio, abre 8. Internet Radio, gira hasta una emisora y pulsa la rueda; elige Stop para pararla. OK sube el volumen.

![Radio por Internet y volumen del dispositivo: el elemento del menú, resaltado](../images/settings-radio-menu.png)

<!-- section: result -->
### Qué significa el resultado

"VOLUME SAVED" con el nivel (0-21). "RADIO START FAILED" significa que no hay Wi-Fi o no se llega a la emisora.

<!-- section: next -->
### Qué hacer después

Nada más.

<!-- feature: settings-display -->
## Giro de pantalla y brillo

**Dónde encontrarlo:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### Qué hace

11. Rotate Screen 180 pone la pantalla del revés. 12. Brightness/Stealth recorre 100 %, 65 %, 35 % y Stealth (anillo LED apagado).

<!-- section: when -->
### Cuándo usarlo

Para usarlo con la mano izquierda o para pasar desapercibido.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 11. Rotate Screen 180 o 12. Brightness/Stealth y pulsa la rueda.
2. Vuelve a pulsar para seguir cambiando.

![Giro de pantalla y brillo: el elemento del menú, resaltado](../images/settings-display-menu.png)

<!-- section: result -->
### Qué significa el resultado

La ficha confirma el modo nuevo; se guarda y se mantiene tras reiniciar.

<!-- section: next -->
### Qué hacer después

Nada más.

<!-- feature: settings-clear -->
## Borrar capturas

**Dónde encontrarlo:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### Qué hace

Borra todos los mandos guardados, las etiquetas NFC y el registro del recorrido, incluidas las copias guardadas en el almacenamiento doméstico del dispositivo. Los ajustes de Wi-Fi y de IA se conservan.

<!-- section: when -->
### Cuándo usarlo

Después de una prueba, para que no queden señales capturadas en el dispositivo.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Pregunta antes, con NO seleccionado. (En las listas guardadas, [Clear All Remotes] también pregunta antes, "Delete all N remotes?"; la fila [Clear Saved NFC Tags] no pregunta: borra al instante.) Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 13. Clear Captures y pulsa la rueda.
2. Gira hasta YES y pulsa la rueda para borrar, o pulsa la rueda sobre NO para cancelar.

![Borrar capturas: el elemento del menú, resaltado](../images/settings-clear-menu.png)

<!-- section: result -->
### Qué significa el resultado

"CAPTURE VAULT CLEARED!": las listas guardadas están vacías. "VAULT NOT FULLY CLEARED" significa que no se pudieron quitar las copias del almacenamiento doméstico; un restablecimiento de fábrica (Factory Reset) las borra.

<!-- section: next -->
### Qué hacer después

Antes de borrar, guarda en el informe los hallazgos que necesites.

<!-- feature: settings-protected -->
## Restablecer valores de fábrica y apagar

**Dónde encontrarlo:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### Qué hace

14. Factory Reset borra todos los ajustes, las claves, el código de emparejamiento y las capturas, y reinicia el dispositivo. 15. Power Off Device lo apaga.

<!-- section: when -->
### Cuándo usarlo

Antes de dar el dispositivo a otra persona (restablecer) o para ahorrar batería (apagar).

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Ambos están protegidos: solo se pueden elegir en el propio dispositivo, nunca desde el PC ni por voz. El restablecimiento pregunta antes, con NO seleccionado. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings y resalta 14. Factory Reset o 15. Power Off Device.
2. Pulsa la rueda. Para restablecer, gira hasta YES y pulsa la rueda para confirmar.

![Restablecer valores de fábrica y apagar: el elemento del menú, resaltado](../images/settings-protected-menu.png)

<!-- section: result -->
### Qué significa el resultado

Tras restablecerlo, el dispositivo se reinicia con los ajustes por defecto y un código de emparejamiento nuevo.

<!-- section: next -->
### Qué hacer después

Vuelve a emparejar la GUI y configura el Wi-Fi y la zona horaria.

<!-- feature: settings-selftest -->
## Autodiagnóstico del hardware

**Dónde encontrarlo:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### Qué hace

Comprueba 9 componentes: radio Sub-GHz CC1101 (identificador del chip y una prueba de ruido en directo), lector NFC PN532, receptor de infrarrojos, módulo nRF24 de 2,4 GHz, tarjeta MicroSD, micrófono, bucle de prueba del altavoz, RAM interna y radio BLE. Cada uno obtiene PASS o FAIL con una solución. La línea de infrarrojos también comprueba que el hardware de temporización usado para capturar y reproducir IR puede arrancar.

<!-- section: when -->
### Cuándo usarlo

Antes de una visita, después de una caída o cuando un escaneo informa de un fallo o nunca encuentra nada.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo lee el hardware y nunca transmite. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 9. Settings, resalta 16. Hardware Self-Test y pulsa la rueda.
2. Espera hasta unos 20 s mientras se comprueba cada componente; puede terminar antes. La GUI sigue respondiendo y también puede ejecutar el autodiagnóstico en modo Bluetooth.
3. Lee la ficha de resumen. En la GUI, el panel Autodiagnóstico del hardware muestra cada línea.

![Autodiagnóstico del hardware: el elemento del menú, resaltado](../images/settings-selftest-menu.png)

![Autodiagnóstico del hardware: la pantalla de ejecución mientras trabaja](../images/settings-selftest-run.png)

![Autodiagnóstico del hardware: la ficha de resumen](../images/settings-selftest-done.png)

<!-- section: result -->
### Qué significa el resultado

"SELF-TEST: N/M OK", donde M es el número de componentes realmente comprobados (una línea BLE omitida no cuenta). Cada componente que falla aparece con su solución, por ejemplo "Reseat the CC1101 module" o, para el nRF24, "Module not fitted on this board revision".

La prueba ahora emite un pitido corto de 1 kHz y lo escucha con el micrófono, y pide al lector NFC su versión de firmware. Un altavoz silenciado se indica como "not tested", no como aprobado.

Línea BLE: en modo normal la radio BLE no se prueba. La línea indica el último arranque en modo Bluetooth desde el encendido, o "Not checked: BLE runs in BT mode only" (omitida, no es un fallo). Solución: haz un escaneo BLE (el dispositivo se reinicia en modo Bluetooth) y ejecuta allí el autodiagnóstico.

Línea MicroSD: sin tarjeta muestra FAIL con una solución. Es lo esperado si no tienes tarjeta; solo afecta a la unidad SD por USB y al registro.

<!-- section: next -->
### Qué hacer después

Repara los componentes que fallen antes de fiarte de los escaneos que dependen de ellos. La falta del nRF24 solo afecta a la comprobación MouseJack.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
