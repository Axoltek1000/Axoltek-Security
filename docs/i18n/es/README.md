<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Aviso de traducción.** Esta es una traducción automática, ofrecida para su comodidad, y aún no la han revisado
> hablantes nativos. La versión en inglés del [`README.md`](../../../README.md) es la que prevalece. Los términos de la
> licencia, del CLA y de las marcas solo se aplican en inglés. ¿Ha encontrado un error? Las correcciones son
> bienvenidas: consulte [`TRANSLATING.md`](../TRANSLATING.md).

<p align="center">
  <a href="../../../README.md">English</a> ·
  <strong>Español</strong> ·
  <a href="../fr/README.md">Français</a> ·
  <a href="../de/README.md">Deutsch</a> ·
  <a href="../it/README.md">Italiano</a> ·
  <a href="../pt/README.md">Português</a> ·
  <a href="../ja/README.md">日本語</a> ·
  <a href="../ko/README.md">한국어</a> ·
  <a href="../zh-Hans/README.md">简体中文</a> ·
  <a href="../zh-Hant/README.md">繁體中文</a>
</p>

<p align="center">
  <img src="../../assets/brand/hero-banner.webp" alt="El emblema del ajolote de Axoltek brilla en el centro de un escudo protector, unido por líneas de circuito a un servidor, un portátil, un router, un teléfono, una tableta y un altavoz inteligente, mientras unos fragmentos rojos se rompen en el borde del escudo" width="100%">
</p>

# Axoltek

<p align="center">Encontrarlo. Contenerlo con personas al mando. Deshacer lo que se puede deshacer.</p>

<p align="center">🌐 <a href="https://www.axoltek.net">www.axoltek.net</a></p>

Axoltek es una plataforma de seguridad local para las redes, los equipos y las cuentas en la nube que usted posee
o que está autorizado a evaluar. Revisa su postura de seguridad, vigila patrones de ataque conocidos y, cuando algo
no parece estar bien, pide la aprobación de dos personas antes de cualquier acción de alto impacto. Funciona en su
propio equipo, se explica en lenguaje sencillo y guarda un registro con detección de manipulaciones de lo que se
decidió y se hizo.

<p align="center">Local primero · Personas en el circuito (HITL) · Aprobación por dos personas · 10 idiomas · Apache-2.0</p>

> [!IMPORTANT]
> **Estado del proyecto: edición comunitaria en versión preliminar.** Axoltek todavía no se ha usado en producción ni
> con fines comerciales, y aún no ha pasado una auditoría de seguridad independiente ni una prueba de penetración.
> Pruébelo primero en un laboratorio o en otro entorno no crítico, y úselo junto con sus herramientas de seguridad
> actuales, no en su lugar. Las acciones reales siguen en modo de simulación hasta que usted las active, y aprobar una
> es decisión suya. Antes de confiar en Axoltek, lea [`DISCLAIMER.md`](../../../DISCLAIMER.md) (en inglés), incluidas
> sus [limitaciones conocidas](../../../DISCLAIMER.md#known-limitations).

<p align="center">
  <a href="../../assets/brand/teaser.mp4"><img src="../../assets/brand/teaser-preview.webp" alt="Vista previa animada del vídeo de presentación de Axoltek. Selecciónela para abrir el vídeo de 10 segundos." width="720"></a>
  <br>
  <sub>Vídeo de presentación de 10 segundos (sin sonido)</sub>
</p>

## Ver un informe de ejemplo

<p align="center">
  <a href="../../samples/axoltek-sample-posture-report.html"><img src="../../samples/sample-report-preview.webp" alt="Parte superior de un informe de seguridad de ejemplo de Axoltek: cifras clave, como una puntuación de riesgo de 81 sobre 100 y el número de hallazgos altos y medios, y un gráfico circular de hallazgos por gravedad" width="720"></a>
</p>

Así es un informe terminado de Axoltek. Se creó a partir de una organización inventada, así que todos los nombres, direcciones y hallazgos son ficticios. Muestra cifras clave y gráficos para la dirección, un mapa mundial de los servicios expuestos a internet, cómo un atacante podría encadenar los problemas, una hoja de ruta para corregirlos y todo el detalle técnico.

- [Abrir el informe de ejemplo (HTML)](../../samples/axoltek-sample-posture-report.html) (en inglés). GitHub muestra los archivos HTML como código, así que descargue el archivo y ábralo en su navegador.
- [Descargar el informe de ejemplo en PDF](../../samples/axoltek-sample-posture-report.pdf) (unos 2 MB, en inglés).

---

## Por qué Axoltek

El ajolote regenera lo que pierde. Axoltek se basa en la misma idea: se encuentra un problema, solo se contiene
cuando las personas lo aprueban, y la mayoría de los cambios se pueden deshacer; la tarjeta indica cuándo uno no se
puede. El software vigila y se encarga del papeleo. Las personas toman las decisiones.

Para conocer en detalle cada función, comando y regla de seguridad, lea la [guía completa](../../GUIDE.md) (en
inglés), [`QUICKSTART.md`](../../../QUICKSTART.md) (en inglés) y las guías de usuario de [`docs/user/`](../../user/README.md).

## Funciones principales

<p align="center">
  <img src="../../assets/brand/capabilities-grid.webp" alt="Nueve mosaicos ilustrados, cada uno con la mascota del ajolote: un cerebro de IA luminoso dentro de un pequeño ordenador con forma de casa; dos manos que giran dos llaves a la vez; un teléfono, un altavoz inteligente y un reloj bajo una cúpula en una red doméstica; un barrido de radar que encuentra un punto rojo en un mapa de red; una amenaza sellada dentro de un cubo de cristal; el ajolote regenerando su brazo; una cadena de bloques de cristal sellados; una mano que alcanza un cofre del tesoro que es un señuelo; y bocadillos de diálogo de muchos colores" width="100%">
</p>

| | | |
|---|---|---|
| **1. IA local adaptada a su equipo.** La aplicación lee la memoria y el hardware gráfico de este equipo y sugiere un tamaño de modelo abierto que encaje, dentro de su política de IA. | **2. Las personas aprueban.** Las acciones de alto impacto necesitan dos personas distintas, identificadas por su nombre, cada una en su propio dispositivo registrado. | **3. Apruebe desde su teléfono o tableta.** Cada aprobador registra su propio teléfono o tableta mediante un enlace de un solo uso que se envía a su propio canal de alertas. Las acciones reales también piden un código de la aplicación de autenticación de ese teléfono. El teléfono usa su navegador, una aplicación de autenticación y una aplicación de alertas como ntfy: no hay que instalar ninguna aplicación de Axoltek. |
| **4. Detección en vivo.** Nueve comprobaciones de aviso (D1-D9) revisan los registros importados y las alertas entrantes en busca de patrones de ataque conocidos. | **5. Contención.** Planes generados por código que actúan mediante conectores como Microsoft Entra ID, Microsoft Defender, AWS IAM, Active Directory, OPNsense y los cortafuegos de los equipos. Simulación por defecto. Por ahora, el modo real necesita Windows, donde funciona el almacén de secretos de los conectores. | **6. Deshacer y restaurar.** Los pasos que se pueden deshacer tienen su propio deshacer, y la tarjeta indica con claridad cuándo un paso no se puede deshacer. Cada bloqueo tiene una hora de fin. Una reversión es un plan nuevo que aprueban dos personas. |
| **7. Registro con detección de manipulaciones.** Los hilos de incidentes, las ejecuciones y los registros de auditoría están encadenados mediante hash y sellados en este equipo. Cuando un registro ya no coincide con su sello, la sala de crisis detiene las actualizaciones y lo indica. Esto detecta los cambios; no puede impedir que los haga alguien con la misma cuenta del equipo. | **8. Señuelos y trampas.** Axoltek sugiere dónde un señuelo detectaría pronto a un intruso. Dos personas lo aprueban y una persona lo coloca. | **9. Lenguaje sencillo, 10 idiomas.** Las tarjetas incluyen ayuda en palabras sencillas. La aplicación, sus textos de ayuda y la estructura de los informes están disponibles en 10 idiomas. |

## Cómo funciona la sala de crisis

<p align="center">
  <img src="../../assets/brand/war-room-story.webp" alt="Cuatro viñetas: el ajolote detecta una alerta roja en un mapa de red en el monitor de un escritorio; una persona sopesa tres opciones representadas por un escudo, un candado y una flecha de deshacer; una segunda persona aprueba en una tableta desde el sofá; ambas personas observan la amenaza sellada en un hexágono junto a una cadena de bloques de registro sellados" width="100%">
</p>

1. **Señal.** Una comprobación de aviso encuentra un patrón de ataque conocido en los registros o alertas que
   recibió. Solo propone una contención cuando dos fuentes independientes coinciden; si no, vigila o da consejos.
2. **Propuesta.** Axoltek abre un incidente y muestra una tarjeta de decisión en palabras sencillas: qué está
   pasando, qué haría la aprobación, el riesgo de actuar y el de esperar, y si se puede deshacer. El plan lo
   construye el código a partir de un mapa fijo. La IA local opcional puede reformular la tarjeta, pero nunca elige
   la acción.
3. **Segunda aprobación.** La primera persona aprueba en su dispositivo. No se ejecuta nada hasta que una segunda
   persona distinta aprueba en un segundo dispositivo distinto, como su propio teléfono o tableta registrados.
4. **Ejecutar y comprobar.** Cada paso se comprueba antes y después de ejecutarse. Si un paso falla, su propio
   deshacer se ejecuta una vez (cuando existe y es seguro ejecutarlo por sí solo) y la tarjeta vuelve a las
   personas. Todo queda escrito en el registro encadenado mediante hash.

## Lo que hace bien

- **Análisis de postura e informes.** Descubrimiento de solo lectura en 12 dominios, desde la red y la identidad
  hasta la nube y los servicios de IA, con niveles más estrictos que requieren aprobación humana. Informes en HTML
  (oscuro o claro), impresión a PDF y Markdown.
- **Comprobaciones con credenciales.** Con una cuenta que usted proporciona y un registro de autorización por
  escrito, lee el software instalado, las actualizaciones y la configuración de equipos Windows (WinRM) y Linux
  (OpenSSH), sin cambiar nada.
- **Comparación de vulnerabilidades sin conexión.** Descargue una vez los datos de vulnerabilidades (Microsoft,
  OSV.dev, endoflife.date) y compárelos en su propio equipo, para que un hallazgo pueda indicar Confirmado en lugar
  de Potencial.
- **Corrección guiada.** Indicaciones de corrección para cada hallazgo, un catálogo de comandos firmado y
  exportaciones para revisar antes de ejecutar. Nada se aplica por sí solo: ejecutar una corrección sigue el camino
  aprobado por personas.
- **Correspondencia normativa y paquetes de evidencias.** Los hallazgos se relacionan con marcos como
  ISO/IEC 27001, SOC 2, PCI DSS, NIST CSF 2.0 y CIS Controls v8, y un paquete de evidencias para el auditor reúne
  la evidencia. Esto apoya su trabajo de preparación; no es una auditoría.
- **Datos listos para trabajar sin conexión.** Los catálogos de amenazas y los datos de vulnerabilidades
  descargados siguen funcionando sin conexión a internet.
- **Interfaz gráfica primero.** Después del arranque, el uso normal no requiere editar archivos, ni variables de
  entorno, ni consola.
- **Privacidad.** No se envía telemetría al proyecto. La IA en la nube está desactivada por defecto.

## Seguridad desde el diseño

- **La IA nunca autoriza.** La IA puede sugerir o reformular. No puede conceder alcance, aprobar ni ejecutar nada.
- **Controles humanos.** Las comprobaciones intrusivas necesitan la aprobación de una persona identificada; el
  nivel más estricto y la contención real necesitan dos personas distintas.
- **Cierre seguro ante fallos.** Una configuración o un registro que falta, no se puede leer o ha sido manipulado
  significa "no": el modo real vuelve a la simulación, y un registro que ya no coincide con su sello detiene las
  actualizaciones de la sala de crisis.
- **Una única acción automática y acotada.** Solo si usted la activa: cuando alguien usa un señuelo registrado,
  Axoltek puede desactivar ese señuelo y bloquear brevemente la dirección externa que lo usó. Cualquier otra acción
  espera a las personas.
- **Sin telemetría.** Axoltek no envía nada al proyecto. Además de los sistemas que usted analiza y los conectores
  que configura, los datos solo salen de su equipo por canales que usted activa: la IA en la nube (desactivada por
  defecto), sus propios canales de alerta (por ejemplo, ntfy) y las descargas de inteligencia de amenazas, de datos
  de vulnerabilidades y de modelos de IA.
- **Política de seguridad de contenido (CSP) estricta.** La aplicación y los informes no cargan scripts, fuentes
  ni CDN externos.
- **Parada de emergencia.** Un botón detiene una ejecución y rechaza otras nuevas hasta que una persona lo
  restablece.

Cómo informar de una vulnerabilidad: [`SECURITY.md`](SECURITY.md) (resumen en español) y
[`SECURITY.md`](../../../SECURITY.md) (versión en inglés, que prevalece).

## Inicio rápido

Use Axoltek solo en sistemas que le pertenecen o que tiene permiso por escrito para evaluar.

Necesita Python 3.11 o posterior. Consulte [`INSTALL.md`](../../../INSTALL.md) para la configuración inicial, que
solo se hace una vez.

**Windows:** haga doble clic en `easy-gui.bat`.

**macOS / Linux:**

```bash
bash easy-gui.sh
```

La aplicación se abre en su navegador mediante un enlace de inicio de sesión privado que funciona una sola vez.
Todo lo demás (alcance, aprobadores, ventana de pruebas, aprobaciones) se hace dentro de la aplicación. Los
teléfonos y las tabletas acceden a Axoltek en una dirección que usted configura en la aplicación. De forma
predeterminada, el servicio de alertas solo escucha en este equipo; lea las [limitaciones conocidas](../../../DISCLAIMER.md#known-limitations) antes de
hacerlo accesible desde un teléfono.

El análisis de postura y los informes funcionan en Windows, macOS y Linux. Por ahora, la contención real necesita
Windows, porque el almacén de secretos de los conectores solo funciona en Windows.

- Instalar y comprobar las herramientas: [`INSTALL.md`](../../../INSTALL.md)
- Su primera evaluación, paso a paso: [`QUICKSTART.md`](../../../QUICKSTART.md)
- Guías de usuario en lenguaje sencillo: [`docs/user/`](../../user/README.md)
- La guía completa (arquitectura, plantillas de alcance, modelo de seguridad, uso por consola; en inglés): [`docs/GUIDE.md`](../../GUIDE.md)

## Cumplimiento normativo

Axoltek ayuda a su organización a reunir evidencias y a encontrar carencias de cara a su propia auditoría.
Relaciona los hallazgos con los controles de los marcos y agrupa la evidencia para un auditor. No es una opinión de
auditoría, ni una atestación, ni una certificación, y usarlo no hace que nadie cumpla una norma. La posición honesta,
esquema por esquema (en inglés):
[`docs/COMPLIANCE-AND-CERTIFICATIONS.md`](../../COMPLIANCE-AND-CERTIFICATIONS.md).

## Licencias de un vistazo

El código, la documentación y los datos propios de Axoltek se publican bajo la
[Apache License 2.0](../../../LICENSE) (`Apache-2.0`).

| Tema | Qué se aplica |
|---|---|
| Usar, modificar y compartir el código | Permitido para cualquier fin, incluido el uso comercial, de forma gratuita, bajo la [Apache License 2.0](../../../LICENSE) |
| Al compartir copias o versiones modificadas | Incluya [`LICENSE`](../../../LICENSE), conserve los avisos de derechos de autor, patentes, marcas y atribución y el archivo [`NOTICE`](../../../NOTICE), y marque los archivos que haya modificado |
| El nombre, el logotipo y la mascota de Axoltek | Reservados: son marcas de Axoltek y todos los derechos sobre ellas están reservados. La Apache License no concede ningún derecho a usarlas (sección 6), salvo para describir el origen de la obra y reproducir el archivo `NOTICE`. Consulte [`TRADEMARKS.md`](../../../TRADEMARKS.md) |
| Materiales de marca (banner, ilustraciones, vídeo de presentación, archivos del logotipo) | Reservados (todos los derechos reservados): [`LICENSES/LicenseRef-Axoltek-Brand-Assets.txt`](../../../LICENSES/LicenseRef-Axoltek-Brand-Assets.txt). Puede mostrarlos sin modificar en una copia sin modificar de este repositorio, o en noticias, reseñas, educación o investigación, y puede mostrar y compartir el logotipo tal como lo muestra Axoltek sin modificar en la aplicación y en sus informes. Para cualquier otro uso, escriba a `brand@axoltek.net` |
| Componentes y datos de terceros | Cada uno conserva su propia licencia: [`THIRD-PARTY-NOTICES.md`](../../../THIRD-PARTY-NOTICES.md) |
| Firmware del dispositivo portátil Axoltek | No está en este repositorio ni cubierto por la Apache License 2.0: es propietario y no se ha publicado |

Axoltek se ofrece «tal cual» («AS IS»), sin garantía, según las secciones 7 y 8 de la licencia; consulte
[`DISCLAIMER.md`](../../../DISCLAIMER.md). Para preguntas sobre uso empresarial, soporte o colaboraciones, consulte
[`SUPPORT.md`](../../../SUPPORT.md) (`licensing@axoltek.net`).

*Este resumen no es asesoramiento jurídico; prevalece el texto en inglés de [`LICENSE`](../../../LICENSE).*

## Contribuir

Las contribuciones son bienvenidas, y el repositorio oficial lo gestionan los mantenedores de Axoltek.

- Solo los mantenedores fusionan las pull requests, a su criterio; pueden rechazar o cerrar cualquier pull request.
- Abra primero una issue para funciones nuevas, dependencias nuevas, cambios en un control de seguridad u otros
  cambios grandes. Las correcciones pequeñas, la documentación y las traducciones pueden ir directamente a una pull
  request.
- Las contribuciones se aceptan bajo la Apache License 2.0 y un
  [Contributor License Agreement](../../../CLA.md) (CLA, versión 2.0) breve y sencillo: usted conserva los derechos de
  autor de su trabajo y concede a Axoltek una licencia amplia para usarlo, también en versiones futuras. Acéptelo
  marcando la casilla de la plantilla de la pull request. Además, cada commit necesita una línea DCO `Signed-off-by:`.
- Las pull requests automatizadas o desatendidas (sincronizaciones de espejos, refactorizaciones por bots, agentes
  de IA sin supervisión) se cierran sin revisión. La única excepción son las actualizaciones de Dependabot del
  propio proyecto.
- Puede hacer un fork del repositorio bajo la Apache License 2.0. Si distribuye o publica una
  versión modificada, debe usar su propio nombre y retirar o sustituir los materiales de marca. Ningún fork, espejo o sincronización es una fuente oficial de Axoltek, y los cambios solo
  vuelven mediante una pull request normal y revisada.

La ayuda con las [limitaciones conocidas](../../../DISCLAIMER.md#known-limitations) es especialmente bienvenida.

Lea el resumen en español [`CONTRIBUTING.md`](CONTRIBUTING.md) y, en inglés,
[`CONTRIBUTING.md`](../../../CONTRIBUTING.md), [`GOVERNANCE.md`](../../../GOVERNANCE.md) y el
[`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md). Preguntas y ayuda: [`SUPPORT.md`](../../../SUPPORT.md).

## Seguridad

Informe de las vulnerabilidades de forma privada, mediante el informe privado de vulnerabilidades de GitHub o en
`security@axoltek.net`, nunca en una issue pública. Detalles y plazos de respuesta: [`SECURITY.md`](SECURITY.md)
(resumen) y [`SECURITY.md`](../../../SECURITY.md) (inglés).

## Traducciones

El texto en inglés es el que prevalece. Los otros nueve idiomas son traducciones automáticas que aún no han revisado
hablantes nativos; las correcciones son muy bienvenidas. Solo son vinculantes las versiones en inglés de
[`LICENSE`](../../../LICENSE), [`NOTICE`](../../../NOTICE), [`CLA.md`](../../../CLA.md), [`TRADEMARKS.md`](../../../TRADEMARKS.md), [`DISCLAIMER.md`](../../../DISCLAIMER.md) y los
textos de licencia de [`LICENSES/`](../../../LICENSES/); los
resúmenes traducidos se ofrecen para su comodidad y, si difieren, prevalece el texto en inglés. Cómo ayudar:
[`TRANSLATING.md`](../TRANSLATING.md).

## Marcas

Axoltek(TM), el logotipo y la mascota del ajolote son marcas no registradas de Axoltek. La Apache License 2.0 no
concede derechos de marca. Puede hacer un fork de este repositorio; si distribuye una versión modificada, marque los
archivos que haya cambiado, dele un nombre distinto que no se preste a confusión, quite o sustituya los materiales de
marca y conserve el archivo [`NOTICE`](../../../NOTICE). Los demás nombres de productos son marcas de sus propietarios y se
usan solo para indicar con qué funciona Axoltek; no implican afiliación ni respaldo. Consulte
[`TRADEMARKS.md`](../../../TRADEMARKS.md).

---

<p align="center"><sub>© 2026 Axoltek (axoltek.net) y colaboradores · <a href="https://www.axoltek.net">www.axoltek.net</a> · Con licencia <a href="../../../LICENSE">Apache License 2.0</a>. Se ofrece «tal cual» («AS IS»), sin garantía; consulte <a href="../../../DISCLAIMER.md">DISCLAIMER.md</a>. Nada de lo aquí expuesto es asesoramiento jurídico.</sub></p>
