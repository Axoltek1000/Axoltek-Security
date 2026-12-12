<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Recorrido guiado

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

El menú 8 registra niveles de radio en cinco puntos de control mientras recorres un lugar.

<!-- feature: walk-checkpoints -->
## Marcar puntos de control y pasar al siguiente

**Dónde encontrarlo:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### Qué hace

Un recorrido de cinco pasos (límite de la calle, recepción, puestos de trabajo, puerta/garaje, sala de servidores). Al marcar un punto se registran allí los niveles de señal Wi-Fi y Sub-GHz.

<!-- section: when -->
### Cuándo usarlo

Durante un recorrido por un lugar, para ver hasta dónde llegan las señales.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo registra niveles de señal. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Ve al punto de control que aparece como activo (empieza por 1. Street Boundary).
2. Abre 8. Field Walk, resalta 1. Mark Checkpoint y pulsa la rueda.
3. La medición dura 5 s (gira para +5 s). Lee la ficha; indica el siguiente punto. Usa 2. Next Checkpoint para saltarte uno. En modo Bluetooth, Mark Checkpoint necesita Wi-Fi, así que el dispositivo se reinicia antes en modo normal.

![Marcar puntos de control y pasar al siguiente: el elemento del menú, resaltado](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### Qué significa el resultado

"CHECKPOINT LOGGED!" con el pico Wi-Fi y el nivel Sub-GHz. Un Wi-Fi fuerte en el límite de la calle significa que tu red se oye desde fuera.

El valor de Wi-Fi es la lectura más fuerte de un punto de acceso medido en directo en ese lugar durante 5 segundos: la red elegida en el escaneo Wi-Fi o, si no hay ninguna, la primera de la lista. "Target AP not heard here" significa que no se recibió en este punto.

<!-- section: next -->
### Qué hacer después

Marca los cinco y luego lee 4. Walk Summary.

<!-- feature: walk-summary -->
## Resumen y reinicio del recorrido

**Dónde encontrarlo:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### Qué hace

Muestra cuántos puntos de control están hechos y las lecturas clave. 3. Reset Walk Log borra los cinco para volver a empezar.

<!-- section: when -->
### Cuándo usarlo

Al final de un recorrido, o antes de uno nuevo.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 8. Field Walk, resalta 4. Walk Summary y pulsa la rueda.
2. Para empezar de nuevo, elige 3. Reset Walk Log.

![Resumen y reinicio del recorrido: el elemento del menú, resaltado](../images/walk-summary-menu.png)

<!-- section: result -->
### Qué significa el resultado

"Completed: N of 5 Checkpoints" con las lecturas de Wi-Fi en la calle y de Sub-GHz en la puerta. La GUI lee el mismo registro para el informe del dominio 13.

<!-- section: next -->
### Qué hacer después

Guarda los hallazgos inalámbricos desde la GUI.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
