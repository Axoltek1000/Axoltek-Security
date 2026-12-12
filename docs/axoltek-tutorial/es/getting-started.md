<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Primeros pasos

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

Aprende los controles una vez: todas las funciones del dispositivo los usan de la misma manera.

<!-- feature: start-controls -->
## Botones, rueda y BACK

<!-- section: what -->
### Qué hace

El dispositivo tiene una rueda que se gira y se pulsa, y un botón lateral aparte que las pantallas llaman OK o BACK. Girar mueve el resaltado, pulsar la rueda abre o inicia el elemento resaltado y BACK vuelve atrás o detiene.

Desde el firmware v2.9.9, el botón lateral es Atrás (BACK) en todas las pantallas. BACK siempre te lleva un paso atrás y nunca envía, guarda, borra ni responde YES; una pregunta de borrado siempre empieza en NO. Cuando esta guía dice "pulsa OK para volver" u "OK detiene", se refiere a este botón lateral.

<!-- section: when -->
### Cuándo usarlo

Siempre que uses el dispositivo sin el PC.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Moverse por los menús nunca inicia nada por sí solo. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. En el menú principal, gira la rueda para resaltar uno de los nueve módulos (1. Wi-Fi a 9. Settings).
2. Pulsa la rueda para abrir la lista del módulo. Queda resaltado el primer elemento.
3. Gira la rueda hasta el elemento que quieras y pulsa la rueda para iniciarlo.
4. Pulsa BACK para cerrar la lista, o elige el último elemento, [Back to Main].
5. Atajo: pulsar OK en el menú principal inicia el elemento principal del módulo (Sub-GHz: 3. Capture Remote; Settings: abre la lista).
6. En cualquier pantalla de función, mantén pulsada la rueda alrededor de un segundo para salir.

![Botones, rueda y BACK: el menú principal](../images/start-controls-home.png)

<!-- section: result -->
### Qué significa el resultado

La línea resaltada indica dónde estás. Cuando una función termina, vuelves a la lista desde la que la iniciaste.

<!-- section: next -->
### Qué hacer después

Lee la siguiente sección sobre la pantalla de ejecución y prueba Settings > 16. Hardware Self-Test.

<!-- feature: start-runscreen -->
## La pantalla de ejecución (cuenta atrás, parar, más tiempo)

<!-- section: what -->
### Qué hace

Cada escaneo, captura o escucha abre la misma pantalla de ejecución: el nombre de la función, una cuenta atrás como "Listening 00:12/00:30", una barra de progreso, líneas en directo y un pie. El pie dice "BACK/Click=Stop Turn=+15s" (el tiempo que puedes añadir, que depende del elemento) o, cuando el tiempo no se puede ampliar, "BACK or Click = Stop".

Cada elemento con tiempo muestra su duración prevista. Los barridos (escaneo Wi-Fi, referencia de la LAN, Show LAN Devices, diagnóstico de red, autodiagnóstico) pueden terminar antes de tiempo; eso cuenta como completado, no como parado. Los elementos de captura (captura IR, captura Sub-GHz, lectura NFC) se detienen en cuanto capturan algo. La GUI sigue conectada durante la ejecución y su botón Stop funciona.

<!-- section: when -->
### Cuándo usarlo

Siempre que una función tarde algo más que un instante.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. La pantalla de ejecución nunca transmite ni confirma nada por sí misma. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Inicia cualquier escaneo, por ejemplo Sub-GHz > 3. Capture Remote.
2. Observa la cuenta atrás. Gira la rueda un paso para añadir el tiempo que indica el pie (por ejemplo "Turn=+15s"). Si el pie no muestra "Turn=", el tiempo no se puede ampliar.
3. Pulsa BACK o la rueda en cualquier momento para parar. El dispositivo se detiene en una fracción de segundo.
4. Lee la ficha final y pulsa la rueda u OK para continuar.

![La pantalla de ejecución (cuenta atrás, parar, más tiempo): la pantalla de ejecución mientras trabaja](../images/start-runscreen-run.png)

<!-- section: result -->
### Qué significa el resultado

La ficha final siempre dice una de cuatro cosas. DONE: se encontró algo, o un barrido terminó antes y se completó. NOTHING FOUND: la radio escuchó (casi) todo el tiempo pero no había nada. ERROR: falta una pieza o no funciona, con el motivo. STOPPED: lo paraste antes de tiempo, así que el resultado es parcial.

<!-- section: next -->
### Qué hacer después

Si obtienes ERROR, ejecuta Settings > 16. Hardware Self-Test. Si obtienes NOTHING FOUND, acércate y vuelve a intentarlo, o escucha durante más tiempo.

<!-- feature: start-btmode -->
## Modo Bluetooth

<!-- section: what -->
### Qué hace

Para usar Bluetooth el dispositivo tiene que reiniciarse, porque la voz y el Wi-Fi no caben en memoria junto a Bluetooth. El dispositivo se reinicia en modo Bluetooth (unos 10 s), ejecuta el elemento Bluetooth y se queda en ese modo hasta que sales.

<!-- section: when -->
### Cuándo usarlo

Ocurre solo cuando eliges 4. BLE & 2.4G > 1. BLE Device Scan, 2. Tracker/Skimmer o 4. BadBLE HID Test, 7. Voice & Mic > 4. Pair BT Headset o 9. Settings > 5. Pair BT Audio/Mic, o cuando la GUI ejecuta la parte BLE de el autodiagnóstico.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Cambiar de modo es solo un reinicio; no se envía nada ni se inicia nada que no hayas elegido. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Elige el elemento Bluetooth, por ejemplo 4. BLE & 2.4G > 1. BLE Device Scan.
2. La pantalla muestra "Restarting into Bluetooth mode (~10 s)" y el dispositivo se reinicia.
3. La cabecera muestra ahora BT MODE y el escaneo empieza solo. BadBLE es la excepción: espera en su fila con "BT MODE READY / Not started automatically. / Press the wheel on it", y eres tú quien pulsa la rueda.
4. Para salir, pulsa BACK en el menú BLE (o elige allí [Back to Main]), deja el dispositivo sin usar 5 minutos o elige un elemento de Wi-Fi o de voz. El dispositivo se reinicia en modo normal (unos 10 s).

![Modo Bluetooth: la ficha de reinicio](../images/start-btmode-restart.png)

![Modo Bluetooth: el menú BLE con la cabecera BT MODE](../images/start-btmode-header.png)

<!-- section: result -->
### Qué significa el resultado

Los resultados sobreviven al reinicio y llegan a la GUI y al informe. En modo Bluetooth la palabra de activación y las órdenes de voz están desactivadas, y el Wi-Fi puede estar apagado, así que usa el cable USB para la GUI. "BT MODE FAILED" significa que Bluetooth no arrancó dos veces seguidas y el dispositivo volvió al modo normal.

<!-- section: next -->
### Qué hacer después

Para comprobar la propia radio Bluetooth, ejecuta Settings > 16. Hardware Self-Test mientras el dispositivo está en modo Bluetooth.

<!-- feature: start-pairing -->
## Emparejar con la GUI

**Dónde encontrarlo:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### Qué hace

Vincula la GUI de la plataforma Axoltek de tu PC con el dispositivo, para que la pestaña Wireless pueda mostrar ejecuciones en directo, iniciar escaneos y leer resultados.

<!-- section: when -->
### Cuándo usarlo

La primera vez que usas el dispositivo con un PC, o después de restablecer los valores de fábrica.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Con el cable USB la GUI se empareja sin código. Por Wi-Fi necesita el código de 6 cifras que muestra el dispositivo, y los códigos erróneos se bloquean. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Conecta el dispositivo al PC con un cable USB.
2. En la GUI abre la pestaña Wireless, elige el modo de emparejamiento Auto (o USB Serial) y pulsa Verify & Pair.
3. Sin cable: conecta el PC al punto de acceso Wi-Fi del dispositivo, Axoltek-Field-Pair, elige ese modo en la GUI y, en el dispositivo, abre 9. Settings > 4. GUI Pairing Code y escribe el código de 6 cifras en la GUI.
4. Pulsa BACK en el dispositivo para cerrar la pantalla del código.

![Emparejar con la GUI: el elemento del menú, resaltado](../images/start-pairing-menu.png)

<!-- section: result -->
### Qué significa el resultado

La GUI muestra el dispositivo como emparejado y empieza a mostrar su pantalla y su estado. Para hacer cambios desde la GUI, como activar la trampa de red o iniciar ejecuciones, hace falta el cable USB.

Tras un reinicio al entrar o salir del modo Bluetooth, la GUI se vuelve a emparejar sola por USB; por Wi-Fi te pide de nuevo el código.

El modo privacidad (privacy mode), que se activa desde la GUI o por el cable USB para hacer capturas, enmascara el código de emparejamiento, las direcciones (192.168.x.x), los nombres de red (WiFi-01), las direcciones de hardware, los identificadores de tarjetas NFC, los nombres Bluetooth y el reloj. Se mantiene tras un reinicio en modo Bluetooth, pero no después de apagar el dispositivo.

<!-- section: next -->
### Qué hacer después

Abre la tarjeta de la GUI "Ejecuciones en directo, autodiagnóstico y análisis de capturas" para seguir las ejecuciones, y pulsa su botón Guía del dispositivo para abrir esta guía.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
