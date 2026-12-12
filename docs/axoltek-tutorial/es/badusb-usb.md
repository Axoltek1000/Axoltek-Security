<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB y herramientas USB

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

El menú 6 contiene listas de comprobación de seguridad USB y las herramientas para compartir la tarjeta SD con un ordenador.

<!-- feature: usb-hidcards -->
## Fichas de comprobación de seguridad USB

**Dónde encontrarlo:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### Qué hace

Los elementos 1 a 4 (Safe HID Verify, Run DuckyScript, Check USB Lockout, Reset HID State) muestran una ficha de comprobación sobre ataques con teclados USB: verifica que tus ordenadores bloquean los teclados USB desconocidos cuando están bloqueados. En este firmware no escriben nada.

<!-- section: when -->
### Cuándo usarlo

Al revisar las políticas de dispositivos USB.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo muestran una ficha. La GUI pide una confirmación escrita porque pertenecen a la familia de pruebas de pulsaciones. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 6. BadUSB HID, resalta uno de los elementos 1-4 y pulsa la rueda.
2. Lee la ficha y pulsa la rueda.

![Fichas de comprobación de seguridad USB: el elemento del menú, resaltado](../images/usb-hidcards-menu.png)

<!-- section: result -->
### Qué significa el resultado

La ficha nombra la comprobación (por ejemplo "Win+R Lock-Screen Check") y la política que hay que verificar.

El título de la tarjeta dice "GUIDANCE ONLY - not tested": no se envió nada a ningún ordenador, así que es una lista de comprobación, nunca un aprobado.

<!-- section: next -->
### Qué hacer después

Revisa la política de control de dispositivos USB de tus ordenadores.

<!-- feature: usb-sddrive -->
## Unidad SD por USB (sesión de prueba USB)

**Dónde encontrarlo:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### Qué hace

Inicia una sesión de prueba USB: el ordenador ve la tarjeta SD del dispositivo como una unidad USB (solo lectura o lectura y escritura). Necesita una tarjeta MicroSD; sin ella la sesión no puede empezar (mira la línea MicroSD de Settings > 16. Hardware Self-Test). La conexión USB de la GUI se corta durante la sesión y el dispositivo se reinicia al final.

<!-- section: when -->
### Cuándo usarlo

Para copiar capturas o registros de la tarjeta SD sin la GUI.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Cambia la conexión USB, así que exige mantener pulsada la rueda 2 segundos y nunca se inicia desde el PC. Con lectura y escritura el ordenador puede cambiar o borrar archivos. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 6. BadUSB HID, resalta 5. USB SD Drive y pulsa la rueda.
2. Gira hasta SD drive read-only (recomendado) y pulsa la rueda.
3. Mantén pulsada la rueda 2 segundos para confirmar (OK cancela).
4. Copia los archivos y termina la sesión en el dispositivo. Termina sola a los 15 minutos y el dispositivo se reinicia.

![Unidad SD por USB (sesión de prueba USB): el elemento del menú, resaltado](../images/usb-sddrive-menu.png)

<!-- section: result -->
### Qué significa el resultado

El ordenador muestra una unidad nueva. Tras el reinicio, el dispositivo vuelve a su puerto USB normal.

<!-- section: next -->
### Qué hacer después

Vuelve a conectar la GUI después del reinicio.

<!-- feature: usb-info -->
## Modo y versión USB

**Dónde encontrarlo:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### Qué hace

Explica qué versión del firmware se está ejecutando (la normal o la de herramientas USB) y cómo cambiar.

<!-- section: when -->
### Cuándo usarlo

Cuando el dispositivo no aparece en el PC como esperas.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo información. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 6. BadUSB HID, resalta 6. USB Mode / Build y pulsa la rueda.
2. Gira la rueda para desplazarte; pulsa OK para salir.

![Modo y versión USB: el elemento del menú, resaltado](../images/usb-info-menu.png)

![Modo y versión USB: la pantalla de ejecución mientras trabaja](../images/usb-info-run.png)

<!-- section: result -->
### Qué significa el resultado

"USB MODE: DEFAULT BUILD" o "TOOLS BUILD", con los pasos de recuperación.

<!-- section: next -->
### Qué hacer después

Desde la v2.9.5, si el PC no ve el dispositivo después de desenchufar y volver a enchufar el cable mientras funciona con batería, la compilación por defecto puede volver a conectarse al PC por sí sola en unos segundos (esto aún no se ha confirmado en el hardware). Si el PC sigue sin ver el dispositivo, desenchufa y vuelve a enchufar el cable, o mantén pulsada la rueda mientras conectas el cable para entrar en el modo de recuperación.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
