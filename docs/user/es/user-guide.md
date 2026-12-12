<!-- translation: lang=es source=docs/user/en/user-guide.md source-sha256=018a9d5d7031 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Uso de la ventana de Axoltek

[Volver al índice de la guía](index.md)

*Estamos añadiendo las capturas de pantalla. Hasta entonces, es posible que las imágenes de esta página no se muestren.*

Esta página le acompaña desde el primer inicio hasta su primer informe. Los nombres de las tarjetas
aparecen en **negrita**, exactamente como se ven en la ventana.

<!-- section: before-you-start -->
## Antes de empezar

- Instale Axoltek como se describe en la [guía de instalación](install.md). El
  [inicio rápido](quickstart.md) contiene los mismos pasos para quienes prefieren la línea de comandos.
- Asegúrese de que tiene permiso para comprobar la red. En la red de su propia casa, lo tiene. En
  una empresa, obtenga antes el permiso por escrito del propietario.
- Cierre otros programas que usen mucho tráfico de red. Un análisis puede durar desde unos minutos
  hasta una hora, según el tamaño de la red y el perfil de velocidad.

<!-- section: open-gui -->
## Abrir la ventana

En Windows, haga doble clic en `easy-gui.bat` dentro de la carpeta de Axoltek. En macOS o Linux,
ejecute `./easy-gui.sh` desde la carpeta de Axoltek. Se abre una pequeña ventana de consola y luego
su navegador web muestra la ventana de Axoltek. Solo funciona en su propio equipo; no es un sitio
web de internet.

`easy-run.bat` (o `./easy-run.sh` en macOS o Linux) abre la misma ventana. Todo se introduce en la
ventana: el nombre de quien aprueba, qué probar, la lista de exclusión, la ventana de pruebas y las
confirmaciones de nivel 3. Nunca necesita abrir ni editar un archivo. Antes de una ejecución, la lista
**¿Listo para ejecutar?** muestra lo que aún falta, y su botón **Corregir** le lleva al lugar
adecuado. El ejecutor de consola solo de texto es solo para uso avanzado (`easy-run.bat --console`).

El navegador abre Axoltek mediante un enlace privado de inicio de sesión. Cada enlace funciona una
sola vez y caduca a los 5 minutos; cualquier otro navegador ve una página bloqueada. Si necesita un
enlace nuevo, pulse Intro en la ventana de consola y abra el enlace que aparece. Mantenga abierta la
ventana de consola mientras usa Axoltek.

Si Axoltek ya se está ejecutando para esta carpeta, un segundo inicio se detiene y le indica dónde
está la instancia en ejecución.

<!-- section: setup-wizard -->
## El asistente de configuración (primer inicio)

La primera vez que abre Axoltek aparece el **Asistente de configuración**. Puede volver a abrirlo en
cualquier momento con el botón **Asistente de configuración** de la parte superior de la ventana.

1. **0. Uso aceptable (obligatorio).** Lea las breves normas. Marque **He leído la política de uso
   aceptable y acepto cumplirla** y luego pulse **Aceptar y continuar**. Nada más funciona hasta que
   usted acepte.
2. **1. Hardware del sistema & nivel local.** Axoltek examina la memoria y la tarjeta gráfica de su
   equipo para sugerir qué modelos de IA locales puede ejecutar. No necesita cambiar nada.
3. **2. Estado de proveedor verificado.** Muestra qué asistentes de IA están disponibles. La IA es
   opcional. Si desea una IA privada en su propio equipo, el asistente le muestra cómo instalar
   Ollama.
4. **3. Jurisdicción & perfil de política de modelos de IA.** Elija las normas que se aplican al
   lugar donde se encuentra, para que solo se sugieran modelos de IA adecuados.
5. **4. Modelos recomendados (por rol).** Opcional. Descarga un modelo de IA local sugerido solo
   después de que usted lo acepte.
6. Pulse **Aplicar configuración**, o **Cerrar** para omitir las partes opcionales.

![El primer paso del asistente de configuración: las normas de uso aceptable](../../../tools/axoltek/tutorial/img/es/setup-wizard-aup.png)

<!-- section: language -->
## Elegir el idioma

Use la lista de idiomas de la parte superior de la ventana. La ventana cambia de idioma al instante.
Los informes que cree a partir de ese momento usan el mismo idioma en sus títulos y etiquetas.

![La lista de idiomas en la parte superior de la ventana](../../../tools/axoltek/tutorial/img/es/language-select.png)

<!-- section: start-guide -->
## "¿Por dónde empiezo?"

El panel **¿Por dónde empiezo?** de la parte superior enumera objetivos habituales, por ejemplo
**Revisar la red de mi casa o pequeña oficina** o **Compartir los resultados con la dirección, un
auditor o una aseguradora**. Cada objetivo le indica qué tarjetas usar, en qué orden, y qué
tarjetas puede ignorar. Solo necesita unas pocas tarjetas.

El botón **Visita guiada** de la parte superior de la ventana muestra el mismo recorrido como una
breve presentación de diapositivas.

![El panel "¿Por dónde empiezo?" con su lista de objetivos](../../../tools/axoltek/tutorial/img/es/start-guide.png)

<!-- section: scope -->
## Paso 1: Alcance y encargo

La tarjeta **01 · Alcance y encargo** registra qué está comprobando y quién lo autorizó.

1. Escriba el **Nombre de la organización / patrimonio evaluado**, por ejemplo el nombre de su
   empresa o "Red de casa".
2. Escriba el **Nombre y cargo del aprobador autorizado**: la persona que autorizó la comprobación.
   En su propia casa, esa persona es usted.
3. El correo electrónico y la dirección de contacto son opcionales.
4. Marque **Confirmo que estoy autorizado para evaluar la organización / patrimonio indicado arriba
   y acepto las reglas del encargo de esta evaluación.**
5. Pulse **Aplicar autorización**. La tarjeta muestra ahora que el alcance está autorizado.

Axoltek encuentra su red por sí mismo. Si la red es grande, puede escribir un rango de direcciones
en **Limitar el análisis a una subred (opcional)**. Un rango escrito nunca se analiza de inmediato:
aparece en **Propuestas de alcance pendientes** y usted debe aceptarlo primero. Nada amplía el
alcance de forma automática.

![La tarjeta Alcance y encargo con la casilla de autorización marcada](../../../tools/axoltek/tutorial/img/es/scope-card.png)

<!-- section: tier -->
## Paso 2: Nivel de ejecución

La tarjeta **02 · Nivel de ejecución y gobernanza** establece hasta dónde puede llegar la
comprobación.

- **Nivel 1 (Análisis de postura autónomo de solo lectura)** solo observa. Encuentra dispositivos y
  debilidades conocidas sin intentar entrar a la fuerza. Elija el Nivel 1 para su primera ejecución.
- **Nivel 2 (Validación activa controlada)** añade pruebas prácticas, pero solo las tareas que usted
  marque. También es necesario para las comprobaciones con inicio de sesión descritas en
  [Revisar el interior de sus equipos](credentialed-collection.md).
- **Nivel 3 (Endurecimiento final y revisión de purple team)** requiere la aprobación de dos
  personas distintas y está pensado para revisiones formales.

**Solo plan (simulación)** muestra lo que se ejecutaría sin tocar nada. No genera ningún informe.

![La tarjeta Nivel de ejecución con el Nivel 1 seleccionado](../../../tools/axoltek/tutorial/img/es/tier-card.png)

<!-- section: credentialed -->
## Opcional: revisar el interior de sus equipos

Un análisis normal examina sus equipos desde fuera, como lo haría un visitante. Si desea que Axoltek
inicie sesión y lea las actualizaciones instaladas, el software y la configuración de seguridad,
use la tarjeta **Revisar el interior de sus equipos (comprobaciones con credenciales)**.
Tiene su propia guía de cinco pasos: [Revisar el interior de sus equipos](credentialed-collection.md). En
una red doméstica puede omitirla.

<!-- section: ai -->
## Opcional: explicaciones con IA

La tarjeta **03 · Síntesis de IA y sesiones de CLI** puede añadir al informe explicaciones en
lenguaje sencillo.

- **Ninguno** no usa IA. El informe sigue estando completo.
- **Ollama local** usa un modelo de IA privado en su propio equipo. Nada sale de su equipo.
- Las opciones en la nube (Anthropic Claude, Google Gemini, OpenAI ChatGPT) envían los hallazgos,
  como nombres de equipos y de cuentas, a esa empresa. Solo funcionan después de que usted marque la
  casilla de consentimiento y pulse **Aprobar este proveedor para el encargo**. Su clave de API
  nunca se guarda.

La misma tarjeta contiene el **Perfil de velocidad del análisis**. Se recomienda **Estándar**.
**Rápido** es más veloz pero omite algunas comprobaciones. **Profundo** es el más exhaustivo y el
más lento.

<!-- section: run -->
## Paso 3: Ejecutar la evaluación

Pulse **Ejecutar evaluación de seguridad**. Permanezca cerca durante la ejecución: Axoltek puede
pedirle que apruebe un paso de mayor riesgo, y una solicitud que nadie responda en 5 minutos se
omite de forma segura.

- **Parada de emergencia** termina la ejecución al instante y cierra los programas de análisis.
  También deja un indicador STOP que bloquea nuevas ejecuciones hasta que usted lo borre en la
  tarjeta Alcance y encargo.
- **Empezar de nuevo** elimina todas las ejecuciones anteriores, los hallazgos, las evidencias y la
  configuración. Úselo solo cuando realmente quiera empezar desde cero.

![Los botones de ejecución y el perfil de velocidad](../../../tools/axoltek/tutorial/img/es/run-controls.png)

<!-- section: watch -->
## Paso 4: Seguir el progreso

La tarjeta **Secuenciador de ejecución y estado en vivo** muestra la etapa actual, un temporizador y
un registro en directo. Cuando termina la ejecución, un resumen indica cuántos hallazgos hay, qué
acciones bloqueó la protección de seguridad y las advertencias que haya.

![La tarjeta de estado en vivo durante una ejecución](../../../tools/axoltek/tutorial/img/es/stepper-live.png)

<!-- section: adaptive-defence -->
## Opcional: defensa adaptativa

Marque **Defensa adaptativa (nivel 1, comprobaciones seguras automáticas)** justo encima del botón de
ejecución para que los ayudantes de Axoltek sigan lo que encontró el análisis. Usan reglas fijas y no
usan IA, salvo que elija un modelo de IA comprobado de este equipo en la consola de defensa (vea más
abajo). Por sí solos solo hacen comprobaciones seguras de solo lectura y escriben
archivos de plan; todo lo que tenga más riesgo aparece como una recomendación para que decida una
persona. El interruptor está apagado de forma predeterminada y no se recuerda para la siguiente
ejecución.

Abra la pestaña **03 · Consola de defensa (defensa adaptativa)** para seguirlos:

- **Qué está haciendo ahora** es una lista en directo. Pulse **¿Por qué?** en una línea para ver el
  motivo y las evidencias.
- **Hecho y comprobado** muestra las comprobaciones realizadas y lo que mostró una segunda comprobación.
- **Auditoría** indica si el registro de actividad sigue intacto.
- **Pausar** deja terminar el paso actual y no inicia nada nuevo; **Reanudar** continúa. El botón rojo
  **STOP** termina toda la ejecución al instante, como la parada de emergencia.

El informe incluye una sección **Defensa adaptativa** con los mismos pasos, ronda a ronda. Las
versiones para la dirección, la aseguradora y el regulador omiten este detalle.

**Opcional: un modelo de IA local.** La tarjeta **Ajustes de IA de la defensa** de la misma pestaña está
desactivada de forma predeterminada. Abra primero **Comprobar un modelo de IA**, elija un modelo que ya
esté instalado en este equipo y pulse **Comprobar este modelo** (solo usa datos de ejemplo inventados y
no descarga nada). Solo un modelo que haya aprobado una tarea puede elegirse para esa tarea. Después, la
IA solo ordena los pasos seguros propios de Axoltek y escribe notas breves en inglés; cada línea de la
lista en directo indica si la eligió la IA o una regla fija. **La IA escribe sus propios scripts de
comprobación** queda en gris con la velocidad Suave, y con Estándar o Rápida solo funciona mientras usted
está en la aplicación: si la cierra, la oculta o la deja sin usar 10 minutos, no se ejecuta ningún script
escrito por la IA.

![La consola de defensa con la lista en directo](../../../tools/axoltek/tutorial/img/es/defence-console.png)

Para que un modelo que supera todas las tareas active la defensa adaptativa por defecto en este equipo, marque **Usar también esta comprobación como la comprobación de lanzamiento de IA en este equipo** antes de pulsar **Comprobar este modelo**. Hasta que el propietario configure las claves, este resultado solo está protegido por una suma de comprobación, no por una firma.

![Ajustes de IA de la defensa / Comprobar un modelo de IA](../../../tools/axoltek/tutorial/img/es/defence-ai-settings.png)

**Necesita su visto bueno.** Los pasos con más riesgo (nivel 2 y nivel 3) nunca se ejecutan solos: cada uno se
convierte en una tarjeta de la lista **Necesita su visto bueno** de la misma pestaña. Una tarjeta dice qué
ocurrirá, por qué, qué pasa si dice que no, cómo deshacerlo y quién debe aprobarlo. Escriba su nombre completo y
pulse **Aprobar**, **Omitir** o **Rechazar**. Una tarjeta que nadie decide a tiempo se omite y no se ejecuta nada.
Algunas tarjetas son solo recomendaciones en esta versión y no tienen el botón **Aprobar**. Un paso de nivel 3
necesita dos personas distintas: después de aprobarlo, pulse **Enviar enlace al teléfono**. Un enlace de un solo
uso llega al teléfono de la segunda persona, que confirma allí con su propio nombre; nunca se muestra en la
aplicación. Sin una segunda persona, el paso sigue siendo una recomendación. Los pasos aprobados se ejecutan
durante una ejecución atendida o cuando pulsa **Hacer ahora los pasos aprobados**. De esta forma solo se ejecutan pasos de nivel 2. Los pasos de nivel 3 se registran como aprobados; solo se ejecutan los planes de contención, como se describe más abajo en **Contención en vivo**.

![Tarjetas de Necesita su visto bueno](../../../tools/axoltek/tutorial/img/es/defence-approvals.png)

**Política de nivel 2 firmada.** Si aprueba una y otra vez la misma comprobación de nivel 2 de bajo riesgo, la
tarjeta **Política de nivel 2 firmada** le permite autorizarla de antemano. Elija qué puede ocurrir, en qué
dispositivos, cuántas veces y durante cuántos días (como máximo 30), pulse **Mostrar en palabras sencillas** y lea
el resultado. Luego escriba su nombre completo y la frase de contraseña de su clave de operador y pulse **Firmar y
guardar la política**. Aun así, no se ejecuta nada de nivel 2 mientras usted no está en la aplicación, y
**Retirar la política** la desactiva de nuevo en cualquier momento.

![Política de nivel 2 firmada](../../../tools/axoltek/tutorial/img/es/defence-policy-wizard.png)

**Próximos movimientos probables de un atacante.** Tras una ejecución con defensa adaptativa, la tarjeta
**Próximos movimientos probables de un atacante** muestra hasta tres rutas que un atacante podría seguir con más
probabilidad a partir de lo que encontró la evaluación. Cada ruta lleva la marca **Predicción**: se deduce de los
hallazgos, no es algo que haya ocurrido. Cada una muestra sus fases de ataque, si está abierta, cerrándose o
cerrada, y lo que Axoltek hace al respecto. **Puntos débiles compartidos por varias rutas** indica los lugares donde
una sola corrección cierra más de una ruta. **Cobertura de cada fase del ataque** muestra, para cada fase de un
ataque, cuántas detecciones, medidas de refuerzo y señuelos la cubren; un hueco significa que nada cubre esa fase
todavía.

![Próximos movimientos probables de un atacante y la cobertura de las fases del ataque](../../../tools/axoltek/tutorial/img/es/defence-routes.png)

**Modo de vigilancia.** El modo de vigilancia está desactivado de forma predeterminada. Para usarlo, ponga
**Defensa adaptativa** en **Por ejecución y vigilar entre ejecuciones** en la tarjeta **Modo de vigilancia**, pulse
**Empezar a vigilar** y confirme. Mientras la aplicación está abierta, echa un vistazo ligero cada 15 minutos,
revisa una vez al día los dispositivos del alcance con comprobaciones seguras de solo lectura y convierte todo lo
demás en una tarjeta en **Necesita su visto bueno**. Nunca cambia nada por su cuenta. La etiqueta **Vigilando**
muestra su última señal de vida; si deja de responder, la etiqueta lo indica y la aplicación lo termina. **Dejar de
vigilar** lo termina en cualquier momento, igual que **STOP** y la parada de emergencia. En **Seguir vigilando con
la aplicación cerrada**, escriba su nombre completo, pulse **Crear la tarea de Windows** y confirme: la tarea solo
hace comprobaciones ligeras, como usted y sin contraseña guardada, y **Quitar la tarea de Windows** la elimina de
nuevo. **Lo que detectó la vigilancia** enumera señales de ataques automatizados. Puede descargar para revisarlo un
archivo de frenado sugerido para un servidor web; la aplicación nunca lo aplica.

![La tarjeta Modo de vigilancia](../../../tools/axoltek/tutorial/img/es/defence-watch.png)

**Alertas y segunda persona.** Un paso de Tier 3 necesita una segunda persona que confirme en su propio teléfono.
En **Alertas y segunda persona**, escriba su nombre completo y el nombre completo de la segunda persona, pulse
**Guardar** para cada una y pulse **Mostrar configuración del teléfono** para cada persona e introduzca el servidor y el tema privado que aparecen en la aplicación gratuita ntfy del teléfono propio de esa persona. Por seguridad, el código de la segunda persona solo se muestra una vez, justo después de guardarlo: si hay que volver a configurar su teléfono, pulse **Crear un código nuevo** mientras esté con usted.
Deben ser dos personas distintas. Rellene la **Dirección que usan los teléfonos para llegar al servicio de alertas**
y pulse **Iniciar el servicio de alertas**. Se detiene al cerrar la aplicación o al pulsar **Detener el servicio de
alertas**; la aplicación nunca lo inicia por su cuenta.

![Alertas y segunda persona](../../../tools/axoltek/tutorial/img/es/defence-alert-setup.png)

**Contención en vivo.** Axoltek puede llevar a cabo un pequeño conjunto fijo de pasos de contención en sus propios sistemas,
por ejemplo desactivar una cuenta o bloquear una dirección durante un tiempo fijado. Prepárelo en la misma pestaña:

1. En **Conectores de defensa y almacén**, pulse **Añadir conector**, rellene el formulario y pulse **Guardar conector**. Los secretos se guardan cifrados en este
   equipo y no se vuelven a mostrar nunca. **Probar conexión** hace una sola comprobación de solo lectura.
2. En **Qué puede hacer la defensa activa (alcance)**, elija los tipos de acción y las direcciones permitidos y pulse **Guardar permisos del alcance**.
3. En **Personas aprobadoras y sus dispositivos**, pulse **Registrar un dispositivo** para cada persona aprobadora. El enlace de registro va solo a la aplicación del teléfono de esa persona; este ordenador muestra solo un código de emparejamiento de 6 cifras. En su propio teléfono, la persona abre el enlace, escribe el código de emparejamiento y su nombre completo y luego añade la clave a una aplicación de autenticación. Nadie puede hacerlo por otra persona desde este ordenador. Mantenga en privado el código de configuración del canal de alertas de cada persona aprobadora: quien lo tenga también podría registrar el primer teléfono de esa persona.
4. En **Modo real**, escriba su nombre completo y LIVE y pulse **Activar el modo real**. El cambio queda registrado. **Desactivar el modo real** surte
   efecto al momento. Hasta entonces, cada plan solo genera un informe de simulación y no cambia nada.

![Conectores de defensa y almacén](../../../tools/axoltek/tutorial/img/es/defence-connectors.png)

![Personas aprobadoras y sus dispositivos](../../../tools/axoltek/tutorial/img/es/defence-approver-devices.png)

![Modo real](../../../tools/axoltek/tutorial/img/es/defence-live-mode.png)

Cuando una alerta coincide con un procedimiento fijo, aparece un **Plan de contención** con el nombre del tipo de alerta. Las dos personas aprobadoras entran en la **Sala de crisis** con el código de su propio teléfono. La primera pulsa **Aprobar con el código de mi dispositivo** en este ordenador; luego **Enviar enlace al teléfono de la segunda persona aprobadora** envía un enlace de un solo uso al teléfono de la segunda persona, que lee allí el plan y confirma con su propio código. Cuando dos personas distintas han aprobado en dos teléfonos distintos, pulse **Ejecutar el plan aprobado**. **Qué pasó** muestra cada paso y su comprobación, y **Preparar deshacer** crea un plan nuevo que vuelve a necesitar dos aprobaciones. La IA nunca aprueba ni ejecuta un paso.

![Sala de crisis](../../../tools/axoltek/tutorial/img/es/defence-war-room.png)

![Qué pasó](../../../tools/axoltek/tutorial/img/es/defence-timeline.png)

**Dos cosas se llaman «sala de crisis».** La tarjeta **Sala de crisis** bajo **Plan de contención**
(arriba) es la reunión en sí: las dos personas aprobadoras se unen con el código de su propio teléfono y, mientras está
abierta, un plan puede ejecutarse. La tarjeta **Sala de crisis** más abajo en la **Consola de defensa** es la **sala de
crisis en directo**: la pantalla compartida de un incidente donde se leen las tarjetas, se habla y se decide. Se usan
las dos: unirse a la reunión y después decidir en la sala de crisis en directo.

**Tres botones envían algo a un teléfono, y cada uno hace una sola cosa.**

* **Registrar un dispositivo** (Personas aprobadoras y sus dispositivos) envía una vez el enlace de registro de una persona, para
  emparejar su teléfono.
* **Invitar a la segunda persona aprobadora por teléfono** / **Enviar enlace al teléfono de la segunda persona aprobadora** (la reunión y el plan) invitan a la segunda persona a
  unirse y a confirmar ese plan.
* **Enviar el enlace de la sala de crisis a un teléfono** (sala de crisis en directo) permite a la segunda persona ver y usar la sala de crisis
  en directo en su teléfono o tableta. Solo funciona en su propio teléfono registrado, solo en la misma red, y deja de
  funcionar cuando se cierra la sala.

**Cómo usar la sala de crisis en directo.**

1. Abra la pestaña **Consola de defensa**. En **Sala de crisis**, deje seleccionado **Abiertos** y
   escriba su nombre completo.
2. Pulse el incidente. Se abre el panel con todas las tarjetas de ese incidente.
3. Lea la tarjeta desde arriba. La línea del reloj cuenta **hacia arriba** los minutos desde el primer aviso y recuerda
   que los atacantes suelen avanzar en unos 29 minutos. Es un recordatorio, no un temporizador: al terminar ese tiempo
   no pasa nada por sí solo. Una segunda línea indica cuánto tiempo sigue abierta la reunión sin actividad.
4. Lea **Qué está pasando**, **En palabras de todos los días**, **Qué hace Aprobar**,
   **Riesgo si actuamos ahora**, **Riesgo si esperamos** y **¿Se puede deshacer?**.
5. Para incorporar a la segunda persona aprobadora, elíjala en **Enviar el enlace de la sala de crisis a un teléfono** y pulse el botón.
6. Cada persona pulsa **Aprobar** o **Rechazar** en su propio dispositivo, con el código de su propia
   aplicación de autenticación. Después del primer **Aprobar**, la tarjeta indica que falta una segunda persona y
   las demás personas aprobadoras reciben un aviso breve (sin enlace ni detalles). No se ejecuta nada hasta que una
   segunda persona distinta, en un segundo dispositivo distinto, lo haya aprobado. **Rechazar** detiene el plan
   y no cambia nada.
7. Al terminar, escriba su nombre completo, marque la casilla y pulse **Cerrar la sala de crisis**. Los enlaces de teléfono
   dejan de funcionar; el registro se conserva.

![Sala de crisis: una tarjeta en lenguaje sencillo](../../../tools/axoltek/tutorial/img/es/warroom-card.png)

![La línea del reloj arriba de la tarjeta](../../../tools/axoltek/tutorial/img/es/warroom-countdown.png)

![En palabras de todos los días](../../../tools/axoltek/tutorial/img/es/warroom-analogy.png)

![Sala de crisis en el ancho de un teléfono](../../../tools/axoltek/tutorial/img/es/warroom-phone.png)

**Los tipos de tarjeta.**

* **Se sugiere un paso de protección**: una tarjeta con **Aprobar** y **Rechazar**. Necesita dos personas.
* **Para que lo revise una persona** (consejo): una comprobación encontró algo que ningún paso automático debe tocar, por ejemplo
  una puerta de red que dejó de dar señales. La tarjeta muestra **Qué pasa ahora** y qué revisar;
  no hay nada que aprobar.
* **Atento a una segunda señal**: por ahora solo lo ha visto una fuente. Axoltek sigue vigilando y solo propone un paso
  cuando una segunda fuente independiente coincide.
* **Reescrito por la IA local**: el asistente de IA expresó la tarjeta con palabras más sencillas. Los hechos, pasos y
  objetivos son los mismos que en la tarjeta original; **¿Qué vio la IA?** muestra exactamente lo que recibió la
  IA.
* «El registro de la sala de crisis se modificó fuera de Axoltek. Las actualizaciones se han detenido. Las aprobaciones se siguen comprobando por separado.» El registro de este incidente ya no coincide con su sello (como un sello roto en un
  sobre). Cierre la sala de crisis y pida a quien se ocupa de este equipo que revise qué cambió.

**Comprobaciones de avisos.** La tarjeta **Comprobaciones de avisos** muestra nueve comprobaciones con nombres sencillos, por
ejemplo «Sesión copiada usada dos veces» o «Herramientas de control remoto no aprobadas», y cuántos hallazgos tuvo cada una en las últimas 24 horas.
Pulse **Comprobar ahora** después de importar registros. En **Sensibilidad** puede cambiar umbrales,
marcar las herramientas de control remoto que su equipo usa de verdad (esas no se notifican), decidir cuándo se avisa
de secretos de conexión antiguos e importar su propia lista de controladores de riesgo. Escriba su nombre completo,
confirme y pulse **Guardar la configuración de las comprobaciones**. Las comprobaciones buscan patrones conocidos en los registros que usted les
dio: pueden pasar por alto ataques y dar falsas alarmas, como un detector de humo que no huele todos los fuegos y a
veces salta por una tostada.

**Comprobación de seguridad propia de Axoltek.** Axoltek también puede ser un objetivo, como la cerradura de una caja fuerte. La tarjeta
**Comprobación de seguridad propia de Axoltek** revisa cómo está configurado Axoltek en este equipo: a quién responden el panel de control y
el servidor de modelos, el almacén de secretos de conexión, la antigüedad de los secretos guardados y si hay dos
personas aprobadoras y una suplente listas. Cada línea muestra **Bien** (OK),
**Revisar**, **Problema** o **Sin comprobar**, con lo que hay
que hacer. Pulse **Comprobar de nuevo** después de un cambio.

**Ayudante de IA.** La tarjeta **Ayudante de IA** muestra qué modelo local conviene a este equipo (por ejemplo
«un ordenador normal (modelos de IA pequeños)») y a su política de IA, y por qué. Marque **Usar el ayudante de IA en la sala de crisis**, elija **Reescribir las tarjetas con palabras más sencillas**
y **Responder preguntas**, escriba su nombre completo y pulse **Guardar la configuración del ayudante de IA**. El asistente de IA funciona en este equipo,
explica y responde, y nunca aprueba ni ejecuta nada. Una respuesta puede ser incorrecta: está señalada y usted decide.
Si una respuesta contiene un enlace, una dirección de correo electrónico, una petición de código o contraseña o un texto
que parece una instrucción, Axoltek muestra en su lugar los hechos sin más. Sin modelo instalado, las tarjetas
conservan su texto integrado.

![Ayudante de IA](../../../tools/axoltek/tutorial/img/es/warroom-ai-helper.png)

**Si algo no funciona.**

* *El enlace del teléfono no se abre*: el teléfono debe estar en la misma red y ser el teléfono registrado de esa
  persona. Los enlaces también dejan de funcionar al cerrar la sala, al quitar a la persona o al caducar. Envíe un
  enlace nuevo.
* *Se rechaza Aprobar*: puede que el código de la aplicación de autenticación sea antiguo (espere al siguiente) o
  que usted sea la misma persona o use el mismo dispositivo que en la primera aprobación. Debe aprobar una segunda
  persona distinta en otro dispositivo.
* *La tarjeta muestra «Atento a una segunda señal» durante mucho tiempo*: solo una fuente lo ha visto. Importe más
  registros o espere a un segundo aviso; si está seguro, también puede actuar usted fuera de Axoltek.
* *El asistente de IA indica que no hay ningún modelo*: instale el modelo sugerido desde la tarjeta
  **Ayudante de IA** o siga sin él; todo funciona con el texto integrado.
* *La comprobación de seguridad muestra un problema*: siga la línea que aparece debajo y pulse después
  **Comprobar de nuevo**.

**Importar registros.** En **Importar registros**, elija un archivo de registro exportado de un cortafuegos, un
servidor web, Windows o un servicio en la nube, deje **Detectar automáticamente** o elija su tipo, y pulse
**Importar**. Los archivos de hasta 64 MB solo los leen los lectores fijos de Axoltek: nada de su contenido se
ejecuta ni se entrega a una IA como instrucciones, y un archivo que no es un registro reconocido se rechaza. El modo
de vigilancia y la siguiente ejecución analizan lo importado.

![Importar registros](../../../tools/axoltek/tutorial/img/es/defence-log-import.png)

**Clave del catálogo de correcciones.** Antes de que Axoltek ejecute una corrección en este equipo, usted, como
propietario, crea su propia clave y firma la lista de correcciones que puede usar. Hasta entonces, la tarjeta **Clave
del catálogo de correcciones** indica que espera su ceremonia de clave, y las correcciones siguen siendo planes,
exportaciones y tickets. Pulse **Paso 1: leer la lista de correcciones** y lea cada corrección con su comando, su
comprobación previa y posterior y su paso para deshacer. Después escriba su nombre completo, escriba dos veces una
frase de contraseña de al menos 12 caracteres, marque que ha leído la lista y pulse **Crear la clave y firmar la
lista**. La tarjeta muestra entonces la huella de su clave. Guarde la frase de contraseña en un lugar seguro, por
ejemplo un gestor de contraseñas: Axoltek no la guarda. Si la lista cambia más adelante, léala de nuevo y vuelva a
firmarla. **Retirar la clave** detiene todas las correcciones al instante.

![La tarjeta Clave del catálogo de correcciones](../../../tools/axoltek/tutorial/img/es/defence-ceremony.png)

**Correcciones ejecutadas.** Una corrección de su lista firmada solo se ejecuta en este equipo, solo después de
aprobarla en **Necesita su visto bueno** y solo cuando pulsa **Hacer ahora los pasos aprobados**. **Correcciones
ejecutadas** muestra después la comprobación previa, la corrección, la comprobación posterior y, si algo salió mal, el
paso para deshacer, cada uno con su resultado, quién lo aprobó y si la nueva comprobación encontró el problema
resuelto. **Deshacer esta corrección** no deshace nada por sí mismo: crea una tarjeta nueva que debe aprobarse igual
que la corrección.

![Correcciones ejecutadas](../../../tools/axoltek/tutorial/img/es/defence-exec.png)

**Borradores de respuesta.** Cuando dos avisos distintos señalan el mismo dispositivo, Axoltek prepara un paquete
de respuesta para las personas que lo gestionan: una guía de contención, un paquete para investigadores y los plazos
para notificar una brecha. Solo se entrega cuando dos personas distintas lo aprueban en **Necesita su visto bueno**.
Axoltek nunca desconecta un dispositivo por su cuenta.

![Borradores de respuesta](../../../tools/axoltek/tutorial/img/es/defence-response.png)

**Señuelos.** Axoltek puede proponer señuelos, como un archivo falso o una cuenta falsa, cerca de las rutas que un
atacante tomaría con más probabilidad. Un señuelo solo se entrega cuando dos personas lo aprueban, y lo coloca una
persona: pulse **Lo he colocado** cuando lo haya hecho. Cada señuelo tiene una fecha de fin, y **Quitar** lo saca de
la lista.

![Señuelos](../../../tools/axoltek/tutorial/img/es/defence-decoys.png)

**Demostrar que las detecciones saltan.** **Ejecutar los ataques de ejemplo** pasa algunos ataques inventados por
las reglas de detección de Axoltek dentro de la aplicación y muestra, para cada etapa del ataque, cuáles se detectaron,
se detectaron en parte o se pasaron por alto. No se envía nada por la red.

![Demostrar que las detecciones saltan](../../../tools/axoltek/tutorial/img/es/defence-replay.png)

**Caja de seguridad para scripts.** La ayuda de IA está desactivada de forma predeterminada. Si la activa, los
scripts que escribe la IA para comprobar algo solo se ejecutan mientras usted usa la aplicación. En esta versión
Axoltek no puede encerrar los scripts escritos por la IA en una caja impuesta por el sistema operativo, por lo que
siempre se ejecutan solo mientras usted usa la aplicación. **Comprobar la caja de seguridad** muestra cuáles de esos
límites puede imponer este equipo; hoy responde «No disponible aquí», y no se cambia nada en este equipo. **Permitir
scripts de comprobación de IA cuando no estoy** solo se puede marcar después de una comprobación superada, así que en
esta versión sigue desactivado.

![Caja de seguridad para scripts](../../../tools/axoltek/tutorial/img/es/defence-sandbox.png)

El informe también muestra el ciclo cerrado: lo que se encontró, se aprobó, se hizo, se volvió a comprobar y sigue
abierto, los paquetes de respuesta, los señuelos, los ataques de ejemplo detectados y el estado de estas protecciones.
Todas las versiones del informe muestran solo cifras, sin nombres ni direcciones de dispositivos.

El informe también muestra los próximos movimientos probables de un atacante (como predicciones), la cobertura
de cada fase del ataque, la rapidez con la que respondió la defensa y lo que detectó la vigilancia. Las versiones
para la dirección, la aseguradora y el regulador solo nombran las fases de ataque de cada ruta, sin nombres ni
direcciones de dispositivos.

**Contención en vivo: qué esperar y sus límites.** Un plan de contención aparece solo cuando dos detectores distintos de la lista de detectores del alcance envían, en 24 horas, alertas firmadas del mismo tipo conocido sobre la misma cuenta, dirección o dispositivo, o cuando una pasada de vigilancia de la defensa adaptativa encuentra dos señales independientes. Una persona aprueba en este equipo con el código de su propio teléfono inscrito. Después, el plan muestra "Esperando a la segunda persona que aprueba" hasta que una segunda persona, distinta, aprueba en su propio teléfono en la misma red. Tras cinco códigos incorrectos, los códigos de esa persona quedan en pausa durante 15 minutos; tras diez, solo un código correcto en el propio teléfono de esa persona los desbloquea. Quitar un nombre de inicio de sesión de una persona que aprueba pide confirmación primero, y el nombre quitado sigue contando durante 30 días. La caducidad y la retirada de bloqueos y la vigilancia de contramovimientos solo funcionan mientras el servicio de alertas se ejecuta en este equipo. La bóveda que guarda los secretos de los conectores solo funciona en Windows. Si el aislamiento de un dispositivo no se confirma a tiempo, no se deshace nada por sí solo y se puede aprobar un plan nuevo con la alternativa de red.

Límites que debe conocer: dos personas que aprueban y se ponen de acuerdo pueden aprobar cualquier cosa dentro del alcance; quien tenga el teléfono desbloqueado de una persona que aprueba puede aprobar como ella; un paso ya enviado a un servicio remoto termina allí incluso después de STOP; los cambios en la carpeta del encargo hechos por el mismo usuario de Windows se detectan, no se impiden; y la vigilancia solo ve lo que cada conector puede leer.

<!-- section: reports -->
## Paso 5: Abrir sus informes

Cuando la ejecución haya terminado, abra la tarjeta **04 · Entregables y centro ejecutivo**. Empiece
por el **Panel interactivo en HTML** y el **Plan de remediación (Nivel 1 y 2)**. La página
[Cómo leer sus informes](reports.md) explica cada informe.

![La tarjeta Entregables después de una ejecución](../../../tools/axoltek/tutorial/img/es/deliverables-card.png)

<!-- section: patch -->
## Comprobar las actualizaciones de este equipo

La tarjeta **Estado de parches y actualizaciones** comprueba lo actualizado que está el equipo que
está usando. Pulse **Comprobar mi estado de parches ahora**. Solo lee; no se instala ni se cambia
nada. Todo lo que esté desactualizado se añade a su informe.

<!-- section: run-again -->
## Corregir y volver a comprobar

1. Abra el **Plan de remediación**. Enumera las correcciones por orden de prioridad, con pasos en
   lenguaje sencillo.
2. Aplique las correcciones o pida a su proveedor de TI que las aplique.
3. Vuelva a pulsar **Ejecutar evaluación de seguridad**.
4. Abra **Comparación de línea base y validación**. Muestra cómo comparar la nueva ejecución con la
   anterior.

<!-- section: stop -->
## Cuando haya terminado

Cierre la pestaña del navegador. Sus resultados permanecen en la carpeta del encargo de su equipo
hasta que usted los elimine. Mantenga esa carpeta en privado: describe su red.
