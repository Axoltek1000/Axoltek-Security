<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Aviso de traducción.** Esta es una traducción asistida por máquina y un **resumen**, ofrecido para su
> comodidad. La versión en inglés de [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) es la que prevalece. Los términos
> de la licencia, del CLA y de las marcas solo se aplican en inglés. ¿Ha encontrado un error? Las correcciones de
> hablantes nativos son bienvenidas: consulte [`TRANSLATING.md`](../TRANSLATING.md).

# Contribuir a Axoltek (resumen)

Las contribuciones a Axoltek son bienvenidas. Como se trata de una herramienta de seguridad, cada contribución debe
respetar las reglas de seguridad, superar las pruebas automáticas y llegar con una licencia clara. Este resumen no
sustituye al texto completo en inglés: [`CONTRIBUTING.md`](../../../CONTRIBUTING.md).

## Cómo se aceptan las contribuciones (con control de los mantenedores)

El repositorio oficial lo gestionan los mantenedores de Axoltek. Cómo se toman las decisiones se explica en
[`GOVERNANCE.md`](../../../GOVERNANCE.md).

- **Las pull requests son bienvenidas, y solo los mantenedores las fusionan**, a su criterio. Pueden rechazar o
  cerrar cualquier pull request sin tener que dar explicaciones.
- **Hable primero de los cambios grandes.** Para una función nueva, una dependencia nueva, un cambio en un control
  de seguridad o cualquier cambio grande, abra antes una issue o una discusión. Las correcciones pequeñas, la
  documentación y las traducciones pueden ir directamente a una pull request.
- **Sin fusión automática.** Los colaboradores no pueden activar la fusión automática ni una cola de fusión. Cada
  fusión es una decisión de un mantenedor, tras la revisión y con la integración continua (CI) en verde.
- **Sin automatización desatendida.** Las pull requests automatizadas o generadas por bots se cierran sin revisión:
  sincronizaciones de espejos o forks, refactorizaciones masivas, bots de dependencias distintos de la configuración
  de Dependabot del propio proyecto y agentes de IA que abren pull requests sin supervisión. El trabajo asistido por
  IA que una persona ha revisado y envía con su propio nombre sí se acepta.
- **Los mantenedores pueden reescribir.** Pueden editar, combinar, dividir o volver a confirmar el trabajo aceptado.
  Su autoría se conserva con una línea `Co-authored-by:`.
- **Forks.** Puede hacer un fork bajo la Apache License 2.0 (consulte [`LICENSE`](../../../LICENSE)). Si distribuye o
  publica una versión modificada, debe usar su propio nombre y retirar o sustituir los materiales de marca
  ([`TRADEMARKS.md`](../../../TRADEMARKS.md)). Ningún fork, espejo o
  sincronización es una fuente oficial de Axoltek. Los cambios de un fork solo vuelven mediante una pull request
  normal y revisada.

## Licencia de su contribución: Apache-2.0, CLA sencillo y firma DCO

Axoltek se publica bajo la Apache License 2.0 (`Apache-2.0`, consulte [`LICENSE`](../../../LICENSE)): cualquiera puede
usarlo, modificarlo y compartirlo, también con fines comerciales. Antes de empezar, lea
[`DISCLAIMER.md`](../../../DISCLAIMER.md) (estado del proyecto y limitaciones conocidas). Cada contribución necesita dos
cosas:

1. **Contributor License Agreement (CLA), versión 2.0.** Lea [`CLA.md`](../../../CLA.md) (en inglés); es breve. Usted
   conserva los derechos de autor de su trabajo y concede a Axoltek una licencia amplia y permanente, que incluye el
   derecho a otorgar sublicencias y a publicar la contribución con otras condiciones en versiones futuras. Lo que se
   haya publicado bajo Apache-2.0 sigue disponible bajo Apache-2.0. Acéptelo marcando la casilla del CLA en la
   plantilla de la pull request. Sin la aceptación del CLA no se puede fusionar.
2. **Firma DCO (Developer Certificate of Origin).** Cada commit debe llevar una línea `Signed-off-by:`, que certifica
   el Developer Certificate of Origin 1.1 (que usted escribió el cambio o tiene derecho a enviarlo):

   ```
   git commit -s -m "Fix scope guard edge case"
   ```

   Use un nombre y un correo que no le importe hacer públicos. El DCO por sí solo no basta: el CLA sigue siendo
   necesario.

## Reglas de seguridad (lo esencial)

- La IA nunca autoriza: no puede conceder alcance, aprobar ni ejecutar nada.
- No debilite ningún control humano, aprobación por dos personas ni comportamiento de cierre seguro ante fallos.
- No copie texto de normas (ISO, PCI DSS, SOC 2, CIS y similares); use solo identificadores y títulos breves con sus
  propias palabras.
- No exagere nunca lo que muestran los resultados ni diga que algo supera una auditoría o cumple una norma: use
  "se relaciona con", "apoya", "alineado con" o "preparación" (consulte la sección 2 del texto en inglés).
- No incluya nunca datos reales de evaluaciones, credenciales ni detalles que identifiquen a un cliente.

Las reglas completas, las pruebas y el estilo de código están en [`CONTRIBUTING.md`](../../../CONTRIBUTING.md) (en
inglés). Código de conducta: [`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md).
