<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Guía del dispositivo Axoltek

Idiomas: [English](../en/index.md) · [Español](../es/index.md) · [Français](../fr/index.md) · [Deutsch](../de/index.md) · [Italiano](../it/index.md) · [Português](../pt/index.md) · [日本語](../ja/index.md) · [한국어](../ko/index.md) · [简体中文](../zh-Hans/index.md) · [繁體中文](../zh-Hant/index.md)

Esta guía explica con palabras sencillas cada función del dispositivo de mano Axoltek (un LilyGO T-Embed CC1101 Plus con Axoltek OS). Cada función tiene las mismas seis partes: qué hace, cuándo usarla, si es segura y legal, los botones exactos que hay que pulsar, qué significa el resultado y qué hacer después.

## Antes de empezar

- Prueba solo equipos, redes y tarjetas que sean tuyos o para los que tengas permiso por escrito.
- Las funciones marcadas con TRANSMITE emiten señales de radio, infrarrojos o Wi-Fi, que están reguladas. La región de transmisión viene bloqueada en Nueva Zelanda por defecto: allí se rechazan 315 y 868 MHz. Para cambiar la región hace falta el cable USB, escribir el nombre de la región en la GUI y pulsar la rueda en el dispositivo.
- Cada transmisión se comprueba según el tipo de aparato: los calefactores solo se APAGAN fuera de su propia página de mando; las puertas, portones de garaje, alarmas, cerraduras y vehículos se rechazan. El envío sin ti delante del dispositivo (envío desatendido o programado) no está incluido.
- Los mandos guardados, las etiquetas NFC y los mandos de casa se guardan en el almacenamiento doméstico del dispositivo. Si el dispositivo no tiene hora de red, ajusta su reloj desde la GUI (usa el reloj de tu PC).
- Empieza por [Primeros pasos](getting-started.md): explica la rueda, el botón BACK y la pantalla de ejecución que usan todos los escaneos.
- Los elementos Bluetooth reinician el dispositivo en modo Bluetooth (unos 10 s; la cabecera muestra BT MODE y la palabra de activación se desactiva). Sales de él con BACK en el menú BLE, tras 5 minutos sin uso o eligiendo un elemento de Wi-Fi o de voz. Ver [Modo Bluetooth](getting-started.md).
- Si un escaneo no encuentra nada o dice "fallo de radio", ejecuta Settings > 16. Hardware Self-Test.

## Páginas

1. [Primeros pasos](getting-started.md): Botones, rueda, BACK, la pantalla de ejecución, el modo Bluetooth y el emparejamiento con la GUI.
2. [Wi-Fi y herramientas de red](wifi-network.md): Escaneos Wi-Fi, escucha de tráfico, la prueba de portal cautivo y las herramientas de red.
3. [Radio Sub-GHz (mandos a distancia)](sub-ghz.md): Mandos a distancia: capturar, distinguir código fijo y variable, reproducir y ver el espectro.
4. [Tarjetas y etiquetas NFC (13,56 MHz)](nfc.md): Tarjetas de acceso y etiquetas: leer, comprobar las claves y emular.
5. [Bluetooth (BLE) y 2,4 GHz](ble-24ghz.md): Dispositivos Bluetooth, rastreadores y receptores de teclado de 2,4 GHz.
6. [Infrarrojos](infrared.md): Mandos de televisor, proyector y de casa: capturar, reproducir, Find my code, aprender tus propios mandos, importar archivos y apagado universal.
7. [BadUSB y herramientas USB](badusb-usb.md): Fichas de comprobación USB, la sesión de prueba USB y la información de la versión USB.
8. [Voz y audio](voice-audio.md): Órdenes de voz, palabra de activación, sonómetro y consejos de IA.
9. [Recorrido guiado](field-walk.md): Un recorrido de cinco puntos de control por un lugar.
10. [Ajustes y autodiagnóstico del hardware](settings-selftest.md): Wi-Fi, IA, emparejamiento, reloj, sonido, pantalla, restablecimiento y autodiagnóstico del hardware.
11. [La sala de crisis (para las personas que deciden)](war-room.md): Para las dos personas que aprueban, sin conocimientos de informática: avisos del teléfono, leer una tarjeta, aprobar, rechazar o esperar, y deshacer.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.

El dispositivo portátil Axoltek y su firmware son propietarios y no forman parte de este repositorio. El firmware no está publicado y no está cubierto por la Apache License 2.0.
