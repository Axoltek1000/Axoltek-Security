<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Bluetooth (BLE) y 2,4 GHz

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

El menú 4 enumera los dispositivos Bluetooth Low Energy cercanos, busca rastreadores y comprueba los receptores inalámbricos de teclado. Los elementos Bluetooth reinician antes el dispositivo en modo Bluetooth (ver [Modo Bluetooth](getting-started.md)).

<!-- feature: ble-scan -->
## Escaneo de dispositivos BLE

**Dónde encontrarlo:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### Qué hace

Busca dispositivos Bluetooth Low Energy durante 15 segundos e informa de cuántos hay, de rastreadores, de posibles lectores fraudulentos de tarjetas (skimmers) y del dispositivo más fuerte.

<!-- section: when -->
### Cuándo usarlo

Para ver qué dispositivos Bluetooth hay alrededor, por ejemplo en una sala de reuniones.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo escucha, pero los nombres y direcciones de los dispositivos pueden ser datos personales. Guarda solo lo necesario. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 4. BLE & 2.4G, resalta 1. BLE Device Scan y pulsa la rueda.
2. La pantalla muestra "Restarting into Bluetooth mode (~10 s)" y el dispositivo se reinicia. Después la cabecera muestra BT MODE y el escaneo se ejecuta solo durante 15 s (gira para +15 s, BACK para parar). Los resultados sobreviven al reinicio y llegan a la GUI.
3. Lee la ficha.

![Escaneo de dispositivos BLE: el elemento del menú, resaltado](../images/ble-scan-menu.png)

![Escaneo de dispositivos BLE: la pantalla de ejecución mientras trabaja](../images/ble-scan-run.png)

<!-- section: result -->
### Qué significa el resultado

"BLE devices: N". Los rastreadores en ámbar merecen un vistazo. En las capturas, los nombres de los dispositivos Bluetooth aparecen enmascarados. "No BLE advertisers" significa que la radio funcionó y no había nada cerca. "The BLE radio did not start" es un fallo.

<!-- section: next -->
### Qué hacer después

Usa 2. Tracker/Skimmer para centrarte en los rastreadores. Para salir del modo Bluetooth: pulsa BACK en este menú, deja el dispositivo sin usar 5 minutos o elige cualquier elemento de Wi-Fi o de voz; el dispositivo se reinicia en modo normal.

<!-- feature: ble-tracker -->
## Escaneo de rastreadores y skimmers

**Dónde encontrarlo:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### Qué hace

Un escaneo Bluetooth de 30 segundos (en modo Bluetooth), centrado en tipos conocidos de rastreador (como las etiquetas tipo AirTag) y en dispositivos parecidos a skimmers.

<!-- section: when -->
### Cuándo usarlo

Si sospechas que alguien te rastrea o que han manipulado un terminal de pago.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo escucha. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 4. BLE & 2.4G, resalta 2. Tracker/Skimmer y pulsa la rueda.
2. Tras el reinicio en modo Bluetooth, muévete despacio durante los 30 s; gira para +30 s.
3. Lee la ficha.

![Escaneo de rastreadores y skimmers: el elemento del menú, resaltado](../images/ble-tracker-menu.png)

<!-- section: result -->
### Qué significa el resultado

"Trackers:" indica el tipo de rastreador encontrado. Una señal fuerte que te sigue a todas partes es la señal de alarma.

<!-- section: next -->
### Qué hacer después

Revisa tu bolso y tu coche; en el caso de skimmers, avisa al dueño del terminal. Para salir del modo Bluetooth: pulsa BACK en este menú, deja el dispositivo sin usar 5 minutos o elige cualquier elemento de Wi-Fi o de voz; el dispositivo se reinicia en modo normal.

<!-- feature: ble-mousejack -->
## Comprobación MouseJack con nRF24

**Dónde encontrarlo:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### Qué hace

Recorre los canales de 2,4 GHz que usan muchos teclados y ratones inalámbricos para encontrar receptores que podrían aceptar pulsaciones inyectadas.

<!-- section: when -->
### Cuándo usarlo

Para revisar tus propios teclados y ratones inalámbricos.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo recibe. Prueba únicamente tus propios teclados y ratones. Esta parte necesita el módulo nRF24 opcional. No necesita el modo Bluetooth. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 4. BLE & 2.4G, resalta 3. nRF24 MouseJack y pulsa la rueda.
2. Usa el teclado o el ratón cerca durante el barrido.
3. Lee la ficha.

![Comprobación MouseJack con nRF24: el elemento del menú, resaltado](../images/ble-mousejack-menu.png)

<!-- section: result -->
### Qué significa el resultado

"RISK: HID Dongle Candidate!" significa que se vio un receptor posiblemente vulnerable. ERROR con "may not be fitted" significa que esta placa no tiene módulo nRF24, así que no hay veredicto.

<!-- section: next -->
### Qué hacer después

Actualiza el firmware del receptor (por ejemplo Logitech Unifying) o cámbialo por un modelo Bluetooth.

<!-- feature: ble-badble -->
## Comprobación BadBLE HID

**Dónde encontrarlo:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### Qué hace

Busca durante 20 s (gira para +10 s) teclados Bluetooth y otros dispositivos de entrada cercanos con los que un ordenador podría emparejarse.

<!-- section: when -->
### Cuándo usarlo

Para comprobar que tus ordenadores no se emparejan con teclados Bluetooth desconocidos.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** En este firmware solo escanea. Aun así, la GUI pide una confirmación escrita porque pertenece a la familia de pruebas de pulsaciones. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 4. BLE & 2.4G, resalta 4. BadBLE HID Test y pulsa la rueda. El dispositivo se reinicia en modo Bluetooth y vuelve a esta fila con "BT MODE READY / Not started automatically. / Press the wheel on it": nunca arranca solo, así que pulsa la rueda otra vez para ejecutarlo.
2. Lee la ficha.

![Comprobación BadBLE HID: el elemento del menú, resaltado](../images/ble-badble-menu.png)

<!-- section: result -->
### Qué significa el resultado

"WARN: Open BLE HID in range" significa que un dispositivo de entrada Bluetooth se anuncia cerca. "PASS: No Rogue BLE HID Found" es bueno.

<!-- section: next -->
### Qué hacer después

Asegúrate de que tus ordenadores solo emparejan dispositivos Bluetooth después de que un usuario lo apruebe. Para salir del modo Bluetooth: pulsa BACK en este menú, deja el dispositivo sin usar 5 minutos o elige cualquier elemento de Wi-Fi o de voz; el dispositivo se reinicia en modo normal.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
