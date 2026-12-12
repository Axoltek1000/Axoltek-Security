<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Infrarrojos

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/infrared.md) · [Español](../es/infrared.md) · [Français](../fr/infrared.md) · [Deutsch](../de/infrared.md) · [Italiano](../it/infrared.md) · [Português](../pt/infrared.md) · [日本語](../ja/infrared.md) · [한국어](../ko/infrared.md) · [简体中文](../zh-Hans/infrared.md) · [繁體中文](../zh-Hant/infrared.md)

El menú 5 trabaja con mandos de televisores, proyectores, ventiladores, luces y bombas de calor (aires acondicionados). Los infrarrojos no tienen ninguna seguridad: cualquier código copiado funciona. El LED IR y el receptor IR están ambos en el lateral izquierdo de la carcasa, así que apunta siempre el lateral izquierdo ("LEFT side IR window") hacia el mando o el aparato. Desde el firmware v2.9.8, 2. Universal Remote abre el selector de categorías UNIVERSAL REMOTE: barridos de encendido y Find my brand por categoría (TV, proyector, barra de sonido, decodificador, bomba de calor solo APAGAR, ventilador, luz LED, purificador), Learn or capture y My remotes. Desde v2.9.7, 5. Home Remotes es el mando de cada día para tus propios aparatos y 6. Rooms los lista por habitación.

<!-- feature: ir-capture -->
## Capturar un mando de infrarrojos

**Dónde encontrarlo:** `5. [IR] Infrared` > `1. Capture IR Remote`

<!-- section: what -->
### Qué hace

Escucha hasta 20 segundos una pulsación de un mando infrarrojo (se detiene en cuanto captura un código; girar la rueda añade +20 s) y la graba con una temporización por hardware de 1 µs. Decodifica NEC, Samsung, Sony (12, 15 o 20 bits), Panasonic, Philips RC5/RC6, LG, Sharp y JVC, y desde la v2.9.6 también RCA, Midea24, RC6-6-32 (Windows Media Center) y Symphony; cualquier otro se guarda como temporización en bruto. Los códigos largos de bombas de calor y aires acondicionados que llegan en varias partes se unen en una sola trama completa (hasta 4 partes). También anota si el mando repite el código mientras se mantiene el botón y luego lo guarda.

<!-- section: when -->
### Cuándo usarlo

Para copiar el mando de tu propio televisor, proyector o aire acondicionado, o para ver qué equipos se controlan por infrarrojos.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo recibe. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 5. Infrared, resalta 1. Capture IR Remote y pulsa la rueda.
2. La pantalla dice "Aim at LEFT side IR window": apunta el mando, de cerca, al lateral izquierdo del dispositivo y pulsa un botón una vez.
3. Lee la ficha.

![Capturar un mando de infrarrojos: el elemento del menú, resaltado](../images/ir-capture-menu.png)

![Capturar un mando de infrarrojos: la pantalla de ejecución mientras trabaja](../images/ir-capture-run.png)

<!-- section: result -->
### Qué significa el resultado

"IR SAVED TO REMOTE LIST!" con el protocolo, la dirección y el comando (o el número de flancos en bruto), cuántas repeticiones oyó y cuántas tramas envía una reproducción. Todo código IR se puede copiar (Info), lo que solo importa en equipos de seguridad. "Frame incomplete: retry" significa que el dispositivo captó un código largo a medias: pulsa el botón otra vez. "IR receiver stuck LOW" es un fallo, a menudo por luz solar o una lámpara. "RMT ... busy" significa que el hardware del receptor no pudo arrancar; ejecuta la autoprueba.

La tarjeta también ofrece **Aprender y probar**: pulsa la rueda y pulsa el mismo botón del mando 2 veces más. El dispositivo compara las capturas (mismo código decodificado o tiempos en bruto dentro de la tolerancia) y muestra TEACH: CONSISTENT o TEACH: INCONSISTENT. Capturar no transmite.

<!-- section: next -->
### Qué hacer después

Reprodúcelo desde 3. Saved Remotes (Play) para comprobar que funciona. Para conservar un mando entero (todos los botones, con un nombre), usa en su lugar Learn a remote en los mandos de casa.

Para encontrar una repetición que funcione de verdad en tu TV o equipo, usa Aprender y probar (ver Mandos IR guardados).

<!-- feature: ir-universal -->
## Universal Remote (barridos de encendido por categoría, buscar la marca, aprender, tus mandos)

**Dónde encontrarlo:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Qué hace

Desde el firmware v2.9.8, 2. Universal Remote abre la pantalla UNIVERSAL REMOTE: un mando preprogramado organizado por categorías, con unos 1.070 juegos de códigos de la tabla propia de Axoltek y de colecciones con licencia abierta (los archivos NOTICE y PROVENANCE acompañan al código fuente). Las categorías son TV, Projector, Soundbar / AV, Set-top box, Heat pump / AC (OFF), Fan, LED light y Air purifier, y después Learn or capture y My remotes. Cada categoría tiene:

- **Power sweep**: una pulsación envía el código de encendido de cada marca por orden de popularidad en Nueva Zelanda (TV: unos 300 códigos), con la marca en pantalla. Para bombas de calor y aires acondicionados es un **OFF sweep**: solo se envía el código de APAGAR de cada marca.
- **TV power sweep (quick)** (solo TV): el barrido antiguo de 9 marcas, seguido de una ráfaga de 433,92 MHz.
- **Find my brand**: elige la marca (o "I don't know the brand") y prueba sus juegos de códigos con una pulsación cada uno.
- **Brand list A-Z**: lo mismo, con las marcas en orden alfabético.

Learn or capture copia tu propio mando botón a botón; My remotes muestra todos los mandos que encontraste, aprendiste o instalaste. Una bomba de calor / aire acondicionado encontrada con el barrido de APAGAR solo guarda su código de APAGAR; para el control completo (modo, temperatura, ventilador) usa Heat pump / AC > Full remote set-up (consulta la sección de bomba de calor / AC más abajo).

<!-- section: when -->
### Cuándo usarlo

Para encender o apagar una TV, un proyector, una barra de sonido, un decodificador, un ventilador, una luz LED o un purificador cuando no sabes qué código usa (por ejemplo en una casa que visitas), para apagar una bomba de calor, o para demostrar que los equipos de infrarrojos obedecen a cualquier mando con línea de visión.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Los barridos, Find my brand, los envíos de prueba y tus mandos envían infrarrojos (el barrido rápido de TV también envía una ráfaga de 433,92 MHz). Un barrido solo empieza al pulsar la rueda en el dispositivo y luego envía un código por marca con una breve pausa; OK lo detiene al instante. Cualquier otro envío necesita su propia pulsación de la rueda. La GUI solo puede abrir la tarjeta de inicio de un barrido (con la confirmación TRANSMIT escrita); puede moverse por las listas pero nunca iniciar un barrido ni un envío, y entonces el dispositivo muestra "Press the wheel on device". Cada código se comprueba según el tipo de aparato: las bombas de calor y los aires acondicionados solo reciben su código de APAGAR, los calefactores nunca se barren y se rechazan portones, puertas de garaje, alarmas, cerraduras y vehículos. El botón Universal Remote de la GUI (con la confirmación escrita) también solo abre la tarjeta de inicio del barrido rápido de TV; el barrido empieza al pulsar la rueda en el dispositivo. Úsalo solo en tus propios equipos o con permiso del propietario. Lee las normas en [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función de transmisión.

<!-- section: steps -->
### Paso a paso

1. Abre 5. Infrared, resalta 2. Universal Remote y pulsa la rueda. Se abre la lista UNIVERSAL REMOTE (gira para moverte, pulsa la rueda para abrir, OK para volver).
2. Elige la categoría, por ejemplo TV, y luego Power sweep (Heat pump / AC: OFF sweep).
3. Apunta el lado izquierdo del dispositivo al aparato, a 1-3 m, y pulsa la rueda en la tarjeta de inicio. El código de cada marca se envía por turno con su nombre en pantalla.
4. En cuanto el aparato reaccione, pulsa la rueda ("it reacted"). OK detiene el barrido en su lugar.
5. Si paraste con OK o el barrido terminó, responde "DID IT REACT?": gira a YES y pulsa la rueda solo si reaccionó. NO está seleccionado de entrada.
6. En "WHICH ONE?" el dispositivo muestra el código justo anterior a la parada. Pulsa la rueda para enviarlo de nuevo; gira para ir a un código anterior o posterior. Cada envío es una pulsación.
7. Cuando el aparato reaccione, responde YES: se guarda el mando completo de la marca ("REMOTE BOUND") y aparece en My remotes. NO muestra el código anterior.
8. Find my brand o Brand list A-Z: elige la marca; cada juego de códigos tiene su propia tarjeta SEND (pulsa la rueda) y después responde DID IT REACT?.
9. Learn or capture: elige el tipo y captura cada botón de tu propio mando, apuntando a la ventana IR del lado IZQUIERDO. My remotes: abre un mando y pulsa la rueda sobre un botón para enviarlo.

![Universal Remote: la opción del menú, resaltada](../images/ir-universal-menu.png)

<!-- section: result -->
### Qué significa el resultado

"REMOTE BOUND ... Saved as <id>": el juego de códigos de esa marca funcionó y el mando completo está guardado. "NO REACTION ... Nothing was saved.": ningún código hizo reaccionar al aparato; prueba Find my brand, otra orientación o Learn or capture. "Not sent: <motivo>" significa que la comprobación de transmisión rechazó ese código y no se envió nada. Un mando encontrado se guarda para el informe como hallazgo Info con la marca: los infrarrojos no tienen contraseña, así que cualquiera con línea de visión (incluso a través de una ventana) puede controlar ese aparato.

<!-- section: next -->
### Qué hacer después

Usa el mando guardado desde My remotes o Home Remotes. En el panel Home remotes de la GUI, Universal sweep prepara el barrido de una categoría en el dispositivo (TRANSMIT escrito, por el cable USB); la rueda la sigues pulsando en el dispositivo. Mantén los equipos de infrarrojos fuera de la vista desde las ventanas. Si no reacciona nada, comprueba el LED IR del lado izquierdo de la carcasa con la cámara de un móvil.

<!-- feature: ir-home-files -->
## Importar y exportar archivos de mandos (GUI)

**Dónde encontrarlo:** la GUI de la plataforma, panel Home remotes (Find my code, importación, mandos instalados), con el dispositivo conectado por USB.

<!-- section: what -->
### Qué hace

Lee archivos de códigos de mandos de tu propio ordenador, los comprueba y los instala en el dispositivo como mandos de casa. Formatos: Flipper .ir, Pronto Hex, LIRC (raw), IRDB CSV y Climate JSON. De los archivos Flipper lee NEC, NECext, Samsung32, SIRC, RC5, RC6, RCA, Pioneer y códigos raw; los demás protocolos se omiten con un aviso, nunca se adivinan. El dispositivo también puede enviar los protocolos nuevos NECext, RC6-6-32 (Windows Media Center), RCA, Pioneer, Denon, Symphony, Midea24 y LEGO Power Functions. El mismo panel lista los mandos del dispositivo, exporta uno como archivo Flipper .ir y borra uno.

Los paquetes de biblioteca firmados (archivos .axopack) son otra forma de añadir códigos de mando: el responsable del proyecto los crea y los firma con la herramienta de paquetes de la plataforma (consulta las notas para desarrolladores en [docs/CHANGELOG.md](../../CHANGELOG.md)). Mientras el responsable no haya creado una clave de publicación, el dispositivo rechaza todos los paquetes. Un paquete nunca contiene clases de aparatos de calor ni de seguridad (calefactores, alarmas, portones, cerraduras y similares).

<!-- section: when -->
### Cuándo usarlo

Para reutilizar un archivo de mando que ya tienes, hacer una copia de un mando aprendido en el dispositivo o poner orden en los mandos del dispositivo.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Comprobar e instalar un archivo solo sube códigos por el cable USB; no se envía nada a ningún aparato. El envío se queda en el dispositivo, una pulsación de la rueda por envío. Los archivos IRDB CSV tienen su propia licencia restrictiva: importa solo un archivo que hayas obtenido tú, para tus propios aparatos, después de leer el aviso. Los mandos de archivos IRDB o de origen desconocido se quedan en tu ordenador y en el dispositivo y no entran en ningún paquete compartido. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Conecta el dispositivo con el cable USB y abre el panel Home remotes en la GUI.
2. En la importación de archivos, elige el formato, el tipo de aparato, el origen del archivo y un nombre, y luego elige el archivo de códigos (512 KB como máximo).
3. Para un archivo IRDB CSV, lee el aviso de licencia y marca la casilla que confirma que obtuviste el archivo tú mismo y lo usarás solo en tus aparatos.
4. Pulsa el botón de comprobar el archivo. Para cada mando listo, pulsa el botón de instalar en el dispositivo.
5. En la lista de mandos del dispositivo, pulsa el botón de cargar la lista. Export .ir guarda un mando como archivo; el botón de borrar lo elimina tras confirmar.

<!-- section: result -->
### Qué significa el resultado

Tras la comprobación verás cuántos mandos están listos y cuántos códigos se omitieron. Una vez instalado, el mando aparece en HOME REMOTES en el dispositivo. Un archivo de más de 512 KB no se lee. En la v2.9.9, los archivos de bomba de calor / AC (Climate JSON) se siguen guardando solo para aprendizaje y no se pueden enviar; para el control completo de la bomba de calor usa Heat pump / AC > Full remote set-up en el dispositivo.

<!-- section: next -->
### Qué hacer después

En el dispositivo, abre 5. Infrared > 5. Home Remotes y elige el mando por su nombre para enviar sus botones (una pulsación de la rueda por envío).

<!-- feature: ir-home-remotes -->
## Home Remotes (mandos de uso diario, botones grandes, probador, orientación y alcance)

**Dónde encontrarlo:** `5. [IR] Infrared` > `5. Home Remotes`

<!-- section: what -->
### Qué hace

Desde el firmware v2.9.7, 5. Home Remotes convierte el dispositivo en el mando de cada día para los aparatos que configuraste (con Find my code, Learn a remote o una importación desde la GUI). La lista HOME REMOTES tiene:

- **Tus mandos por nombre.** Cada uno abre una página de mando a pantalla completa: 12 botones por página (encendido, volumen, silencio, canales, entrada, flechas y OK, números, guía, reproducir / pausa / parar, retroceso / avance); la última casilla es Options.
- **By type**: TV, Sound / AV / players (barra de sonido, receptor AV, DVD / Blu-ray, consolas, PC multimedia), Projector / screen, Set-top box / media (receptor Freeview, reproductor Roku, Windows MCE / Kodi), Lights, Fans, Heaters, Heat pumps / AC, Other.
- **Big buttons: ON / OFF**: un mando de letra grande y alto contraste con 4 a 7 botones grandes por aparato (por ejemplo Power, Vol +, Vol -, Ch +, Ch -, Mute en un televisor) y MORE para todos los botones.
- **Remote tester**: comprueba si un mando funciona. Solo recibe y nunca guarda.
- **Aim helper**: prueba una tecla inofensiva (Mute, Info, ...) de hasta 6 maneras (como se aprendió, enviada 2 o 3 veces, portadora de 38, 36 o 40 kHz) y guarda la que hace reaccionar al aparato.
- **Range test (1/3/5 m)**: 10 envíos de una tecla inofensiva a 1, 3 o 5 m; la tasa de éxito se guarda para el informe.
- **Set up remotes**: la pantalla de 2. Universal Remote (el selector de categorías UNIVERSAL REMOTE: barridos de encendido, Find my brand, Learn or capture, My remotes).

Según el tipo: en un proyector, apagar es el botón «Off x2» (se envía dos veces, con 1,5 s de separación) y encender se rechaza durante 90 segundos después (enfriamiento de la lámpara); las pantallas motorizadas tienen Scr down, Scr up y Scr stop; las luces LED tienen encendido, apagado, brillo y colores, y los modos de destello o estroboscópicos nunca se envían. Un mando de bomba de calor / aire acondicionado aprendido solo envía su APAGADO; uno preprogramado (Heat pump / AC > Full remote set-up, ver más abajo) abre su propia pantalla de mando de bomba de calor.

<!-- section: when -->
### Cuándo usarlo

Cada día, como mando de tu propio televisor, barra de sonido, proyector, decodificador o luces LED; Big buttons para familiares que prefieren botones grandes y claros; el probador cuando un mando parece muerto; la ayuda de orientación y la prueba de alcance antes de confiar en el dispositivo desde el otro lado de la habitación.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Cada botón envía infrarrojos y cada envío es una pulsación de la rueda en el propio dispositivo. Mantener pulsada la rueda repite solo Vol, Ch, las flechas y el brillo (unas 3 por segundo, como máximo 10 envíos) y se detiene al soltarla. La GUI, los comandos de voz y el control remoto no pueden pulsar por ti: las páginas de mando rechazan seleccionar, girar y volver a distancia, y abrir 5. Home Remotes o 6. Rooms desde la GUI no abre nada ni envía nada. Nada se envía por temporizador ni programación. Cada envío pasa el control por tipo de aparato: un botón de calefactor que podría ENCENDERLO muestra antes un aviso rojo HEATER WARNING y nunca se repite; puertas, portones de garaje, alarmas, cerraduras y vehículos se rechazan. El probador solo recibe. Úsalo solo en tus propios equipos. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 5. Infrared, resalta 5. Home Remotes y pulsa la rueda. Se abre la lista HOME REMOTES (gira para moverte, pulsa la rueda para abrir, OK para volver).
2. Elige un mando por su nombre, o By type, luego el tipo y luego el mando. Se abre su página: gira la rueda para moverte entre botones, pulsa la rueda para enviar una vez el botón resaltado, pulsa OK para volver.
3. Para cambiar rápido el volumen, el canal, las flechas o el brillo, mantén pulsada la rueda en ese botón: tras medio segundo vuelve a enviar unas 3 veces por segundo, como máximo 10 envíos, hasta que la sueltes.
4. Big buttons: elige «Big buttons: OFF» en la lista para activarlo (se recuerda). Los mandos se abren entonces con 4 a 7 botones grandes; MORE muestra todos los botones.
5. Options (la última casilla de una página de mando completa): All buttons / Big buttons, Room, Aim helper, Range test (1/3/5 m) o Button list / delete para este mando.
6. Remote tester: elígelo, apunta tu propio mando al lado IZQUIERDO del dispositivo y pulsa cualquier botón. La tarjeta muestra el código recibido y si pertenece a uno de tus mandos. Pulsa OK para parar.
7. Aim helper: elige el mando, apunta el lado IZQUIERDO del dispositivo al aparato, pulsa la rueda en cada tarjeta AIM para enviar una vez la tecla de prueba y responde DID IT REACT? (YES solo si reaccionó).
8. Range test: colócate a 1, 3 o 5 m del aparato, elige el mando y la distancia, pulsa la rueda en cada una de las 10 tarjetas RANGE y responde DID IT REACT? tras cada envío. Repite para las otras distancias. En una bomba de calor, apágala antes: la prueba envía su botón de APAGADO.
9. Set up remotes abre la misma pantalla que 2. Universal Remote (el selector de categorías UNIVERSAL REMOTE: barridos de encendido, Find my brand, Learn or capture, My remotes).

![Home Remotes: el elemento del menú, resaltado](../images/ir-home-remotes-menu.png)

<!-- section: result -->
### Qué significa el resultado

El pie muestra «Sent: <botón>» (con «x N» tras un botón mantenido). «NOT SENT» con un motivo significa que el control de transmisión rechazó ese envío. «OFF sent twice. Cooling down» sigue a un apagado de proyector; «Cooling down: wait N s» significa que encender aún se rechaza. Una bomba de calor / aire acondicionado muestra «Learned remote: OFF only».

Aim helper: «AIM SAVED» significa que cada envío posterior de ese mando usa la variante; «NO VARIANT WORKED» significa que no se cambió nada. Range test: «RANGE 3 m: 9/10» con RELIABLE (9 o 10 reaccionaron), PARTIAL (5 a 8) o UNRELIABLE (menos de 5). Una prueba detenida antes de 10 envíos queda NOT EVALUATED. Cada resultado se guarda para el informe como Info (una medida del dispositivo, no una debilidad de tu casa) y aparece en el panel Home remotes de la GUI, en la prueba de alcance infrarrojo. Remote tester: «REMOTE WORKS: N HEARD» con el protocolo y el código; «Nothing heard yet» significa revisar las pilas del mando y la orientación.

<!-- section: next -->
### Qué hacer después

Pon cada mando en una habitación (Options > Room, o en la GUI) y usa 6. Rooms. Haz la prueba de alcance a 1, 3 y 5 m con tu televisor y con la unidad interior de tu bomba de calor. Un mando de bomba de calor aprendido se prueba con su botón de APAGADO; uno preprogramado se comprueba con «Send OFF now» en su propia pantalla de mando a 1, 3 y 5 m. Mantén los equipos controlados por infrarrojos fuera de la vista desde las ventanas.

<!-- feature: ir-heat-pump -->
## Mando de bomba de calor / aire acondicionado (preprogramado, todas las marcas principales)

**Dónde encontrarlo:** `5. [IR] Infrared` > `2. Universal Remote`

<!-- section: what -->
### Qué hace

Desde el firmware v2.9.9 el dispositivo es un mando completo para bombas de calor y aires acondicionados de todas las marcas principales, sin enseñarle ningún botón. Conoce los protocolos de mando de 22 marcas en el orden de NZ (Panasonic, Mitsubishi Electric, Daikin, Fujitsu, Samsung, LG, Toshiba, Hitachi, Mitsubishi Heavy, Midea, Haier, Gree, Carrier, Kelvinator, Hisense, TCL, Electrolux, Sharp, Hyundai, Teco y más), con varias familias de modelos por marca. La configuración es una prueba de APAGADO por familia: el dispositivo envía el APAGADO de esa familia y tú respondes si el equipo se apagó. El mando guardado muestra entonces el estado completo: encendido, modo (automático, frío, calor, deshumidificar, solo ventilador), temperatura 16-31 C dentro de los límites del equipo, velocidad del ventilador, oscilación, silencioso / potente / económico cuando el equipo los tiene, y el temporizador de apagado del propio equipo. Dentro del dispositivo, el firmware propietario genera las tramas con la biblioteca IRremoteESP8266 (v2.9.0, LGPL-2.1), usa su numeración de protocolos y las envía por el transmisor infrarrojo normal del dispositivo. El catálogo de bombas de calor que el generador de paquetes de la plataforma envía al dispositivo solo contiene datos de protocolo (números de protocolo y de modelo, límites de temperatura) y ningún código de la biblioteca.

<!-- section: when -->
### Cuándo usarlo

Cuando quieres ajustar la bomba de calor desde el otro lado de la habitación, o el mando original se perdió o se rompió. El infrarrojo es de un solo sentido: el equipo nunca responde, así que la pantalla muestra el último estado enviado (marcado con "~" en equipos cuyo mando envía códigos de alternancia).

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Cada envío es una pulsación de la rueda en el dispositivo, en una tarjeta OFF TEST o en la fila SEND. Cambiar un ajuste nunca envía nada. La GUI solo puede preparar un estado o abrir la configuración; no puede pulsar por ti y una selección remota sobre SEND se rechaza. No hay temporizador de encendido ni horario: solo el temporizador de apagado del propio equipo. Los barridos y escenas siguen siendo solo APAGADO, y los calefactores siguen siendo solo APAGADO (una bomba de calor no es un calefactor). Úsalo solo con tus propios equipos. Lee las reglas en [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función de transmisión.

<!-- section: steps -->
### Paso a paso

1. Abre 5. Infrared, resalta 2. Universal Remote y pulsa la rueda. Elige Heat pump / AC y luego Full remote set-up.
2. Elige la marca (orden de NZ). Una marca marcada "(learn only)" no tiene códigos integrados: usa Learn a remote o el barrido de APAGADO.
3. Elige "Try each in order" (recomendado) o el modelo de mando impreso en tu propio mando. Enciende la bomba de calor con su propio mando y apunta el lado IZQUIERDO del dispositivo a la unidad interior.
4. En cada tarjeta OFF TEST pulsa la rueda una vez: el dispositivo envía el APAGADO de esa familia. Responde DID IT TURN OFF? en el dispositivo (NO es la opción por defecto). NO muestra la siguiente familia; YES guarda el mando y lo abre.
5. En la pantalla del mando de la bomba de calor gira la rueda hasta un ajuste (Power, Mode, Temp, Fan, Swing, Quiet, Powerful, Econo, Off timer) y pulsa la rueda para cambiarlo. Mientras cambias ajustes no se envía nada; la fila superior muestra SEND* si hay cambios sin enviar.
6. Resalta SEND y pulsa la rueda: se envía todo el estado una vez. "Send OFF now" envía APAGADO al instante. Pulsa OK para volver.
7. Más tarde ábrelo desde 5. Home Remotes (por nombre o By type > Heat pumps / AC). En el panel Home remotes de la GUI puedes preparar un estado: aparece en el dispositivo y solo se envía cuando pulsas la rueda en SEND.

<!-- section: result -->
### Qué significa el resultado

"SENT" con el estado (por ejemplo "ON Heat 21C") significa que la trama salió del dispositivo; "Unit state saved" significa que el dispositivo lo recuerda como estado supuesto, "State assumed (toggle)" marca equipos con códigos de alternancia. "NOT SENT" con un motivo significa que la comprobación de transmisión lo rechazó. "NONE TURNED IT OFF" significa que ninguna familia de esa marca funcionó: no se guardó nada. La fila del temporizador muestra un aviso cuando el equipo necesita la hora (sincroniza antes el reloj del dispositivo desde el PC).

<!-- section: next -->
### Qué hacer después

Asigna la bomba de calor a una habitación (Opciones en Home Remotes o en la GUI) y comprueba el alcance desde donde te sientas con "Send OFF now". Si ninguna familia funciona, usa Learn a remote: los botones aprendidos de una bomba de calor siguen funcionando solo como APAGADO.

<!-- feature: ir-rooms -->
## Habitaciones

**Dónde encontrarlo:** `5. [IR] Infrared` > `6. Rooms`

<!-- section: what -->
### Qué hace

6. Rooms lista tus mandos por habitación: Lounge, Bedroom, Kids room, Garage, Kitchen, Dining room, Office y Outdoor (y cualquier habitación de una importación de la GUI), cada una con su número de mandos, y luego «No room» y «How to put one in a room». Elige una habitación para ver sus mandos y luego un mando para abrir su página, la misma que en 5. Home Remotes. La habitación se guarda con cada mando en el almacenamiento doméstico del dispositivo.

<!-- section: when -->
### Cuándo usarlo

Cuando tienes varios mandos y piensas en ellos por habitación, por ejemplo el televisor, la barra de sonido y el proyector del salón juntos.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Las páginas de mando abiertas desde una habitación envían infrarrojos igual que en 5. Home Remotes: una pulsación de la rueda por envío, nada se envía solo, los mismos controles por tipo de aparato. Elegir o cambiar una habitación no envía nada. Úsalo solo en tus propios equipos. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Poner un mando en una habitación: ábrelo en 5. Home Remotes, elige la casilla Options, luego Room, y elige la habitación (o No room). «ROOM SAVED» lo confirma.
2. Abre 5. Infrared, resalta 6. Rooms y pulsa la rueda.
3. Elige una habitación y luego un mando. Envía sus botones como en Home Remotes (una pulsación de la rueda por envío); OK vuelve.
4. Desde la GUI (dispositivo en el cable USB): panel Home remotes > Remotes on the device > Load list. Cada mando tiene una lista de habitación; cambiarla guarda la habitación en el dispositivo.

![Habitaciones: el elemento del menú, resaltado](../images/ir-rooms-menu.png)

<!-- section: result -->
### Qué significa el resultado

Cada habitación muestra cuántos mandos tiene, por ejemplo «Lounge (3)». «No remotes here yet.» significa que la habitación está vacía. «Home storage not ready.» significa que el almacenamiento doméstico no está montado (consulta 9. Settings y la información Home de la GUI); tus mandos no se pierden.

<!-- section: next -->
### Qué hacer después

Los nombres de las habitaciones se quedan en tu dispositivo y en tus propias copias de seguridad; en los informes públicos se enmascaran. Abre a diario los mandos que más usas desde su habitación.

<!-- feature: ir-saved -->
## Mandos de infrarrojos guardados (reproducir)

**Dónde encontrarlo:** `5. [IR] Infrared` > `3. Saved Remotes (Play)`

<!-- section: what -->
### Qué hace

Envía un código infrarrojo capturado como lo hace el mando original: el mismo protocolo, la misma frecuencia portadora y temporización, repetido como una pulsación real. Comparte la lista con los mandos Sub-GHz guardados.

<!-- section: when -->
### Cuándo usarlo

Para demostrar que un código de infrarrojos copiado funciona en tu propio equipo.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Transmite infrarrojos. Úsalo en tus propios equipos. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 5. Infrared, resalta 3. Saved Remotes (Play) y pulsa la rueda.
2. Gira hasta una entrada IR y pulsa la rueda: se abre una tarjeta con Play, Delete y Back. Elige Play para enviarla.
3. Si el equipo no reaccionó, gire la rueda para elegir otra portadora (36, 38, 40 o 56 kHz) y pulse la rueda para enviarla de nuevo.
4. Pulsa OK para volver a la lista. Para quitar una sola entrada, ábrela y elige Delete: "DELETE REMOTE N?" (Click = Yes, OK = No). [Clear All Remotes] quita todas las entradas IR y Sub-GHz (la lista es compartida), pero solo después de "Delete all N remotes?" (Click = Yes, OK = No).

**Aprender y probar** (desde la tarjeta de captura de 1. Capture IR Remote):

5. Pulsa la rueda en la tarjeta de resultado y pulsa el mismo botón del mando 2 veces más.
6. Pulsa la rueda para empezar la prueba, apunta el lateral izquierdo del dispositivo al equipo desde 1-2 m (la distancia probada) y pulsa la rueda en la tarjeta SEND para enviar una variante.
7. Responde DID THE DEVICE RESPOND? en el dispositivo: YES guarda la variante que funciona con el mando, NO ofrece la siguiente. Pulsa OK para parar.

![Mandos de infrarrojos guardados (reproducir): el elemento del menú, resaltado](../images/ir-saved-menu.png)

<!-- section: result -->
### Qué significa el resultado

"IR SENT" muestra el protocolo, la portadora usada y cuántas tramas se enviaron. "IR PLAY FAILED" muestra por qué no se envió nada. Si un código en bruto solo funciona con una portadora, esa es la portadora que usa tu mando. Un código en bruto que solo se pudo guardar en parte muestra "RAW frame truncated" (marcado con [!] en la lista, "Play (locked)" en su tarjeta) y no se envía: vuelve a capturarlo. El panel de la GUI "Mandos guardados en el dispositivo" muestra las mismas entradas, con un botón Eliminar para cada una.

Aprender y probar prueba las variantes en este orden: el protocolo decodificado, los tiempos en bruto, portadoras de 38, 36, 40 y 56 kHz, 1, 2 o 3 repeticiones y (solo códigos en bruto) compensación del receptor de 0, 60 o 120 µs. Cada envío necesita pulsar la rueda en el dispositivo; la GUI solo muestra las indicaciones y puede cancelar. YES guarda la variante (marcada [T] en la lista) y registra "repetible (sin código variable ni autenticación)": Info para una TV, High si el IR controla una puerta, portón o alarma. Si ninguna variante funciona, no se guarda nada y el resultado lo indica.

<!-- section: next -->
### Qué hacer después

Los infrarrojos no se pueden proteger; protege los equipos de seguridad de otra forma (tapa el receptor, desactiva el control por infrarrojos).

<!-- feature: ir-projector -->
## Probar el infrarrojo de un proyector

**Dónde encontrarlo:** `5. [IR] Infrared` > `4. Test Projector IR`

<!-- section: what -->
### Qué hace

Envía un código de encendido Epson/BenQ y un código Sony a un proyector o pantalla.

<!-- section: when -->
### Cuándo usarlo

Para comprobar si los proyectores de las salas de reuniones se pueden apagar desde la propia sala.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Transmite en cuanto pulsas la rueda. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Apunta el lateral izquierdo del dispositivo (donde está el LED IR) al proyector, a 1-2 m.
2. Abre 5. Infrared, resalta 4. Test Projector IR y pulsa la rueda.
3. Lee la ficha.

![Probar el infrarrojo de un proyector: el elemento del menú, resaltado](../images/ir-projector-menu.png)

<!-- section: result -->
### Qué significa el resultado

Si el proyector reaccionó, cualquiera en la sala puede controlarlo.

Tras enviar, el dispositivo pregunta "DID THE TARGET REACT?". Elige YES solo si viste reaccionar el proyector; solo entonces la prueba se guarda como resultado.

<!-- section: next -->
### Qué hacer después

Desactiva el control por infrarrojos en los ajustes del proyector si eso importa.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
