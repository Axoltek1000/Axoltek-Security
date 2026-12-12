<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi y herramientas de red

[Volver al índice de la guía](index.md)

Idiomas: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

El menú 1 revisa el Wi-Fi que te rodea y, cuando el dispositivo se ha unido a tu propia red, la vigila para detectar intrusos.

En modo Bluetooth, al elegir cualquier elemento de Wi-Fi el dispositivo se reinicia antes en modo normal (unos 10 s). Las herramientas LAN, el diagnóstico de red y WireGuard esperan después hasta 20 s a que se conecte el Wi-Fi guardado.

<!-- feature: wifi-scan -->
## Escanear e inspeccionar puntos de acceso

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### Qué hace

Enumera las redes Wi-Fi que te rodean (tres pasadas, activas y pasivas, hasta unos 12 s) y califica cada una: abierta, WEP/WPA antiguo, solo WPA2, oculta o con una señal fuerte que se escapa al exterior.

<!-- section: when -->
### Cuándo usarlo

Para revisar la seguridad de tu propio Wi-Fi o ver lo que alguien de fuera ve desde la calle.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo escucha los anuncios de las redes; nunca se conecta. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 1. Wi-Fi, resalta 1. Scan & Inspect APs y pulsa la rueda.
2. Espera a que termine el escaneo (hasta unos 12 s; acaba en cuanto se completan las pasadas).
3. Gira la rueda para recorrer las redes, empezando por las de más riesgo.
4. Pulsa la rueda u OK para salir.

![Escanear e inspeccionar puntos de acceso: el elemento del menú, resaltado](../images/wifi-scan-menu.png)

![Escanear e inspeccionar puntos de acceso: la lista de redes (nombres enmascarados)](../images/wifi-scan-run.png)

<!-- section: result -->
### Qué significa el resultado

Cada ficha muestra la gravedad (CRIT, HIGH, MED, LOW o PASS), el canal y la señal, el punto débil (WEAK) y la solución (FIX), por ejemplo "Enable WPA3-SAE/PMF". En las capturas, los nombres de red aparecen enmascarados como WiFi-01.

<!-- section: next -->
### Qué hacer después

Corrige primero la red más débil en tu router. La orden de voz "scan network" inicia este mismo escaneo.

<!-- feature: wifi-sniff -->
## Escucha de sondeos y EAPOL

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### Qué hace

Escucha el tráfico Wi-Fi durante 120 segundos y cuenta las solicitudes de sondeo (teléfonos que buscan redes conocidas), los intercambios EAPOL (dispositivos que se conectan) y las tramas de desautenticación.

<!-- section: when -->
### Cuándo usarlo

Para ver lo "habladores" que son los dispositivos de alrededor, o si alguien está echando dispositivos del Wi-Fi.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Solo recibe, pero también cuenta tramas de los teléfonos de personas cercanas. Recoge solo lo que necesite la prueba. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 1. Wi-Fi, resalta 2. Probe/EAPOL Sniff y pulsa la rueda.
2. Observa la cuenta atrás (120 s). Gira la rueda para +60 s, o pulsa BACK para parar antes.
3. La línea 2 indica si salta por los canales 1-13 o está fijado en uno (por ejemplo, mientras el dispositivo está unido a un Wi-Fi).
4. Lee la ficha final y pulsa la rueda u OK.

![Escucha de sondeos y EAPOL: el elemento del menú, resaltado](../images/wifi-sniff-menu.png)

![Escucha de sondeos y EAPOL: la pantalla de ejecución mientras trabaja](../images/wifi-sniff-run.png)

<!-- section: result -->
### Qué significa el resultado

Recuentos de sondeos, EAPOL, desautenticaciones y balizas. Cero tramas, ni siquiera balizas, significa un lugar muy tranquilo o un fallo de recepción Wi-Fi. Las tramas de desautenticación en rojo indican que alguien podría estar atacando una red.

<!-- section: next -->
### Qué hacer después

Si ves tramas de desautenticación en tu propia red, activa Protected Management Frames (802.11w) en el router.

<!-- feature: wifi-portal -->
## Prueba de concienciación con portal cautivo

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### Qué hace

Crea un falso punto de acceso Wi-Fi para invitados con una página de inicio, para comprobar si la gente se une a redes desconocidas. Cuenta las visitas y las aceptaciones; nunca pide ni guarda contraseñas.

<!-- section: when -->
### Cuándo usarlo

Solo en un ejercicio planificado de concienciación del personal, en tus propias instalaciones y con permiso.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Emite una red Wi-Fi a la que pueden unirse personas reales. Úsalo solo con consentimiento y apágalo en cuanto termines. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 1. Wi-Fi, resalta 3. Captive Portal AP y pulsa la rueda. Se abre una lista de ajustes; todavía no se emite nada.
2. Opcional: gira hasta 2. Tpl y pulsa para cambiar el diseño de la página.
3. Gira hasta 1. [START Captive Portal] y pulsa la rueda para iniciarlo. Ojo: elegir 3. Preset, 4. CloneAP o 5. Custom SSID también inicia el punto de acceso con ese nombre.
4. Al terminar pulsa 1. [STOP Portal AP] y después 6. [Back to Menu].

![Prueba de concienciación con portal cautivo: el elemento del menú, resaltado](../images/wifi-portal-menu.png)

<!-- section: result -->
### Qué significa el resultado

La cabecera muestra PORTAL ON con V (visitas) y C (personas que pulsaron aceptar). Cifras altas indican que el personal necesita formación.

<!-- section: next -->
### Qué hacer después

Detén el portal, borra los recuentos que no necesites e informa al personal sobre los riesgos de unirse a Wi-Fi desconocidos.

<!-- feature: wifi-wids -->
## Comprobación WIDS de desautenticación

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### Qué hace

Un escuchador de 60 segundos como la escucha de sondeos y EAPOL, centrado en ataques de desautenticación (un sencillo detector de intrusiones inalámbricas).

<!-- section: when -->
### Cuándo usarlo

Cuando el Wi-Fi se cae una y otra vez sin motivo claro.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo recibe; el dispositivo nunca envía tramas de desautenticación. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 1. Wi-Fi, resalta 4. Deauth WIDS Check y pulsa la rueda.
2. Déjalo 60 s (gira para +30 s, BACK para parar).
3. Lee la ficha final.

![Comprobación WIDS de desautenticación: el elemento del menú, resaltado](../images/wifi-wids-menu.png)

![Comprobación WIDS de desautenticación: la pantalla de ejecución mientras trabaja](../images/wifi-wids-run.png)

<!-- section: result -->
### Qué significa el resultado

"Deauth/WIDS Alerts" por encima de cero (en rojo) significa que se vieron tramas de desautenticación cerca.

<!-- section: next -->
### Qué hacer después

Repite cerca del punto de acceso; si siguen las alertas, activa 802.11w en el router y avisa a quien gestione la red.

<!-- feature: wifi-tripwire -->
## Trampa de red (LAN tripwire)

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### Qué hace

Abre puertos de servicio señuelo (como SSH, SMB o RDP) en la propia dirección del dispositivo dentro de tu red. Nadie debería conectarse nunca a ellos, así que cualquier conexión es una alarma.

<!-- section: when -->
### Cuándo usarlo

Como sensor barato de alerta temprana en la red de casa o de la oficina.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo escucha en el propio dispositivo y nunca se conecta hacia fuera. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Primero únete a tu Wi-Fi: 9. Settings > 1. Connect Local WiFi.
2. Abre 1. Wi-Fi, resalta 5. LAN Tripwire y pulsa la rueda.
3. Pulsa la rueda para activarla o desactivarla. Gira la rueda para recorrer los avisos.
4. Pulsa OK/BACK (o mantén pulsada la rueda) para salir; la trampa sigue funcionando en segundo plano. En modo Bluetooth, el dispositivo se reinicia antes en modo normal y espera al Wi-Fi guardado.

![Trampa de red (LAN tripwire): el elemento del menú, resaltado](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### Qué significa el resultado

Cada aviso muestra la hora, la dirección del visitante y el puerto, además de los primeros bytes que envió ("peek"). Cualquier aviso significa que algo está explorando tu red.

<!-- section: next -->
### Qué hacer después

Busca el equipo con esa dirección. El servicio de alertas de la GUI puede enviar estos avisos a tu teléfono.

<!-- feature: wifi-baseline -->
## Fijar la referencia de la red

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### Qué hace

Recorre tu red con suavidad (unas 17 peticiones por segundo, hasta 45 s) y guarda la lista de dispositivos que hay ahora. El barrido puede terminar antes; eso cuenta como completado. La vigilancia de dispositivos nuevos compara con ella.

<!-- section: when -->
### Cuándo usarlo

Una vez, cuando sepas que todos los dispositivos de la red son tuyos.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Solo pregunta "quién está ahí"; nunca inicia sesión ni escanea los dispositivos. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Únete antes a tu Wi-Fi (9. Settings > 1).
2. Abre 1. Wi-Fi, resalta 6. Set LAN Baseline y pulsa la rueda.
3. Pulsa la rueda para recorrer y guardar. Sustituye cualquier referencia anterior.
4. Espera a la barra de progreso y pulsa OK/BACK para salir (OK durante el recorrido lo cancela).

![Fijar la referencia de la red: el elemento del menú, resaltado](../images/wifi-baseline-menu.png)

<!-- section: result -->
### Qué significa el resultado

"Saved baseline: N devs" es el número de dispositivos registrados.

<!-- section: next -->
### Qué hacer después

Activa 7. New-Device Watch.

<!-- feature: wifi-watch -->
## Vigilancia de dispositivos nuevos

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### Qué hace

Cada pocos minutos (10 por defecto) recorre la red y avisa de dispositivos nuevos, de un cambio en la dirección del router (señal de suplantación ARP), de respuestas DNS que parecen secuestradas y de cambios de portal cautivo.

<!-- section: when -->
### Cuándo usarlo

En casa o en una oficina pequeña donde sabes qué dispositivos deben estar.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Usa el mismo recorrido suave que la referencia; nunca escanea puertos. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Fija antes una referencia (6. Set LAN Baseline).
2. Abre 1. Wi-Fi, resalta 7. New-Device Watch y pulsa la rueda.
3. Pulsa la rueda para activar o desactivar la vigilancia. Gira para recorrer los avisos.
4. Pulsa OK/BACK para salir; la vigilancia sigue en marcha.

![Vigilancia de dispositivos nuevos: el elemento del menú, resaltado](../images/wifi-watch-menu.png)

<!-- section: result -->
### Qué significa el resultado

"Base" frente a "Now" muestra cuántos dispositivos se esperaban y cuántos se ven. DNS:HIJACK? o Net:PORTAL en rojo requieren atención. Los teléfonos con direcciones aleatorias pueden parecer nuevos cada día.

<!-- section: next -->
### Qué hacer después

Revisa los dispositivos desconocidos en 8. Show LAN Devices y en tu router.

<!-- feature: wifi-devices -->
## Mostrar los dispositivos de la red

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### Qué hace

Enumera los dispositivos encontrados en tu red con su dirección y su identificador de hardware. Su barrido dura hasta 45 s y puede terminar antes (completado). En las capturas, las direcciones y los identificadores de hardware aparecen enmascarados.

<!-- section: when -->
### Cuándo usarlo

Para ver qué hay en tu red ahora mismo.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Lista de solo lectura; pulsar la rueda hace el mismo recorrido suave que la referencia. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Abre 1. Wi-Fi, resalta 8. Show LAN Devices y pulsa la rueda.
2. Gira para desplazarte. Pulsa la rueda para volver a recorrer.
3. Pulsa OK/BACK para salir.

![Mostrar los dispositivos de la red: el elemento del menú, resaltado](../images/wifi-devices-menu.png)

<!-- section: result -->
### Qué significa el resultado

Un * en rojo marca un dispositivo que no está en la referencia. Una r marca una dirección aleatoria (privada), habitual en teléfonos. El router aparece en verde.

<!-- section: next -->
### Qué hacer después

Identifica cada dispositivo con *. Si alguno es desconocido, cambia la contraseña del Wi-Fi.

<!-- feature: wifi-diag -->
## Diagnóstico de red

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### Qué hace

Un comprobador de red de bolsillo: detalles del enlace Wi-Fi, IP/puerta de enlace/DNS, ping, consulta DNS, comprobación de un puerto TCP y latencia más velocidad. Una ejecución dura como máximo 50 s; la GUI sigue respondiendo y puede detenerla.

<!-- section: when -->
### Cuándo usarlo

Cuando "Internet va lento" o un equipo no llega a un servidor.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Cada prueba toca un solo destino y solo cuando lo pides. No es un escáner de puertos. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Únete antes a un Wi-Fi (9. Settings > 1).
2. Abre 1. Wi-Fi, resalta 9. Net Diagnostics y pulsa la rueda.
3. Gira hasta una prueba y pulsa la rueda para ejecutarla. Usa Target> y Port> para cambiar lo que se prueba.
4. Pulsa OK/BACK (o elige [Back]) para salir.

![Diagnóstico de red: el elemento del menú, resaltado](../images/wifi-diag-menu.png)

![Diagnóstico de red: la pantalla de ejecución mientras trabaja](../images/wifi-diag-run.png)

<!-- section: result -->
### Qué significa el resultado

PING OK o PING FAILED, DNS OK o DNS FAILED, y los tiempos. Si falla el ping a la puerta de enlace, el problema está en el Wi-Fi; si el ping funciona pero falla el DNS, está en el DNS.

<!-- section: next -->
### Qué hacer después

Corrige la primera capa que falle (Wi-Fi, luego router, luego DNS, luego servidor).

<!-- feature: wifi-wireguard -->
## VPN WireGuard

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### Qué hace

Conecta el dispositivo a tu propio servidor VPN WireGuard, para que su tráfico pase por tu VPN en redes no fiables.

<!-- section: when -->
### Cuándo usarlo

En Wi-Fi públicos, o para llegar a la red de casa desde fuera.

<!-- section: safe -->
### ¿Es seguro y legal?

**No transmite.** Sí. Las claves solo se cargan por el cable USB desde la GUI y nunca se muestran ni se devuelven. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Carga los ajustes de la VPN desde la GUI por USB (pestaña Wireless > WireGuard VPN).
2. En el dispositivo abre 1. Wi-Fi > 10. WireGuard VPN.
3. Elige Connect VPN y pulsa la rueda. Status / Details muestra el estado.
4. Elige Disconnect VPN al terminar; OK/BACK sale.

![VPN WireGuard: el elemento del menú, resaltado](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### Qué significa el resultado

El título muestra UP cuando está conectada, READY cuando está configurada pero apagada y NO CFG cuando no hay ajustes cargados.

<!-- section: next -->
### Qué hacer después

Activa Auto-connect solo si quieres la VPN cada vez que el dispositivo se una a un Wi-Fi.

<!-- feature: wifi-travel -->
## Router de viaje

**Dónde encontrarlo:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### Qué hace

Comparte el Wi-Fi al que se ha unido el dispositivo (por ejemplo, el de un hotel) como su propio punto de acceso protegido, para que tu portátil y tu teléfono solo vean el dispositivo. Se apaga tras un temporizador (60 minutos por defecto).

<!-- section: when -->
### Cuándo usarlo

De viaje, para mantener tus dispositivos fuera de una red compartida.

<!-- section: safe -->
### ¿Es seguro y legal?

> **TRANSMITE.** Emite un punto de acceso Wi-Fi. Úsalo solo para tus propios dispositivos. La contraseña solo se muestra en la pantalla del dispositivo. Lee las normas de [docs/LEGAL.md](../../LEGAL.md) (sección 3) antes de usar cualquier función que transmita.

<!-- section: steps -->
### Paso a paso

1. Únete antes al Wi-Fi de origen (9. Settings > 1).
2. Abre 1. Wi-Fi, resalta 11. Travel Router y pulsa la rueda.
3. Elige Start Hotspot. Elige Show SSID + Password para leer los datos en el dispositivo.
4. Elige Stop Hotspot al terminar. [Back] lo deja funcionando en segundo plano.

![Router de viaje: el elemento del menú, resaltado](../images/wifi-travel-menu.png)

<!-- section: result -->
### Qué significa el resultado

La línea de estado indica cuántos clientes hay conectados y cuándo se apagará. Mientras funciona, el punto de emparejamiento del dispositivo está apagado: usa el cable USB para la GUI.

<!-- section: next -->
### Qué hacer después

Detén el punto de acceso al irte. Usa New Password antes de compartirlo con un grupo nuevo.

---

Esta guía forma parte de Axoltek y se publica bajo la licencia Apache-2.0, como el resto de la documentación (ver REUSE.toml). Las capturas de pantalla proceden de un dispositivo real en modo privacidad, por lo que las direcciones, los nombres de red y los códigos aparecen enmascarados, y son las mismas en todos los idiomas.
