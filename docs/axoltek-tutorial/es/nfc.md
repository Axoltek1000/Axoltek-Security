<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Tarjetas y etiquetas NFC (13,56 MHz)

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

El menú 3 lee tarjetas de acceso, de transporte y etiquetas apoyadas en la parte trasera del dispositivo, y te dice lo fácil que es clonarlas.

<!-- feature: nfc-capture -->
## Capturar una tarjeta NFC

**Dónde encontrarlo:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### Qué hace

Busca una tarjeta de 13,56 MHz durante un máximo de 15 segundos, lee su identificador y su tipo (MIFARE Classic, DESFire EV1/EV2/EV3, NTAG...) y la guarda (8 huecos) con un veredicto de seguridad. Se detiene en cuanto lee una tarjeta; girar la rueda añade +15 s. El lector solo funciona con tarjetas y etiquetas de 13,56 MHz (MIFARE, DESFire, NTAG, ISO 14443), no con tarjetas de proximidad ni llaveros de 125 kHz.

<!-- section: when -->
### Cuándo usarlo

Para comprobar lo segura que es tu propia tarjeta de acceso o de transporte.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo lee. Lee únicamente tarjetas tuyas. Nunca copies una tarjeta del trabajo. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 3. NFC, resalta 1. Capture NFC Badge y pulsa la rueda.
2. Apoya la tarjeta plana contra la parte trasera del dispositivo. Si no encuentra nada, muévela despacio por la parte trasera y los bordes.
3. Lee la ficha que aparece; pulsa la rueda u OK.

![Capturar una tarjeta NFC: el elemento del menú, resaltado](../images/nfc-capture-menu.png)

![Capturar una tarjeta NFC: la pantalla de ejecución mientras trabaja](../images/nfc-capture-run.png)

<!-- section: result -->
### Qué significa el resultado

Se muestran el UID y el tipo. En la lista de análisis de la GUI: CLONEABLE o DEFAULT-KEYS es High (la tarjeta se puede copiar), MIFARE Classic sin claves de fábrica es Medium y DESFire EV2/EV3 es HARDENED (Low). "PN532 not detected" es un fallo del lector, no un resultado vacío. "NOTHING FOUND" tras los 15 s completos no es un fallo: no había ninguna tarjeta de 13,56 MHz al alcance. La tarjeta explica por qué: "Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges." (solo tarjetas de 13,56 MHz; los llaveros de 125 kHz no se pueden leer; pásala despacio por la parte trasera y los bordes). Muchos llaveros de edificios y tarjetas de proximidad antiguas son de 125 kHz, que este hardware no puede leer en absoluto; comprueba el tipo de tarjeta con el lector NFC de un teléfono. En las capturas, el identificador de la tarjeta (UID) aparece enmascarado.

<!-- section: next -->
### Qué hacer después

Ejecuta después 2. MIFARE Key Audit. Para resultados High, planifica el paso a tarjetas DESFire EV2/EV3.

<!-- feature: nfc-keyaudit -->
## Auditoría de claves MIFARE

**Dónde encontrarlo:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### Qué hace

Prueba las claves de fábrica conocidas en la última tarjeta capturada.

<!-- section: when -->
### Cuándo usarlo

Después de capturar una tarjeta MIFARE Classic.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo lee, en tu propia tarjeta. La clave nunca se envía al PC ni se incluye en un informe. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Captura antes la tarjeta (1. Capture NFC Badge).
2. Abre 3. NFC, resalta 2. MIFARE Key Audit y pulsa la rueda.
3. Mantén la tarjeta en la parte trasera hasta que aparezca la ficha. Gira la rueda para +15 s si necesitas más tiempo.

![Auditoría de claves MIFARE: el elemento del menú, resaltado](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### Qué significa el resultado

"MIFARE KEY VULNERABLE!" en rojo significa que la tarjeta todavía usa una clave de fábrica y se puede leer y copiar. "Default Keys Rejected" es bueno. STOPPED o un fallo del lector no dan veredicto.

La tarjeta de rechazo ahora dice "KeyA sector-0 only: 4/4 rejected". Solo se probó la clave A del sector 0 con 4 claves de fábrica, así que no demuestra que todos los sectores sean seguros.

<!-- section: next -->
### Qué hacer después

Pide al proveedor de las tarjetas que cambie las claves o pasa a DESFire EV2/EV3.

<!-- feature: nfc-saved -->
## Tarjetas guardadas: emular o clonar

**Dónde encontrarlo:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### Qué hace

Enumera las tarjetas capturadas. Al elegir una, el dispositivo se hace pasar por esa tarjeta durante 4 segundos; la fila que sigue a la lista escribe la primera tarjeta guardada en una tarjeta virgen.

<!-- section: when -->
### Cuándo usarlo

Para comprobar, con tu propio lector, si acepta un identificador de tarjeta copiado.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Actúa sobre otros equipos (emulación y escritura de tarjetas). Úsalo solo con tu propio lector y tus tarjetas. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 3. NFC, resalta 3. Saved Tags / Play y pulsa la rueda.
2. Gira hasta una tarjeta guardada y pulsa la rueda; acerca la parte trasera del dispositivo a tu lector antes de 4 segundos.
3. Para clonar, elige la fila que sigue a las tarjetas y apoya una tarjeta virgen o "mágica" en la parte trasera.
4. Elige la última fila para salir. Cuidado: [Clear Saved NFC Tags] borra todas las etiquetas guardadas a la vez, sin confirmación.

![Tarjetas guardadas: emular o clonar: el elemento del menú, resaltado](../images/nfc-saved-menu.png)

<!-- section: result -->
### Qué significa el resultado

"NFC READER POLLED!" significa que el lector habló con el dispositivo. Si tu puerta o lector lo aceptó, el sistema confía solo en el identificador de la tarjeta. "NFC TAGS CLEARED" significa que la fila Clear vació la lista.

<!-- section: next -->
### Qué hacer después

Registra un hallazgo High y planifica tarjetas más seguras (DESFire EV2/EV3) y una mejor configuración del lector.

<!-- feature: nfc-reset -->
## Reiniciar el bus del PN532

**Dónde encontrarlo:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### Qué hace

Reinicia la conexión con el lector NFC y con el medidor de batería.

<!-- section: when -->
### Cuándo usarlo

Cuando las lecturas NFC dicen que falta el lector o fallan una y otra vez.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo reinicia la conexión. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 3. NFC, resalta 4. Reset PN532 Bus y pulsa la rueda.
2. Lee la ficha y pulsa la rueda.

![Reiniciar el bus del PN532: el elemento del menú, resaltado](../images/nfc-reset-menu.png)

<!-- section: result -->
### Qué significa el resultado

"PN532 (0x24): ONLINE" significa que el lector ha vuelto. STANDBY significa que sigue sin responder.

<!-- section: next -->
### Qué hacer después

Si sigue en STANDBY, vuelve a encajar el módulo y ejecuta Settings > 16. Hardware Self-Test.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
