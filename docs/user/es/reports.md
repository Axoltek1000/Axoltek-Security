<!-- translation: lang=es source=docs/user/en/reports.md source-sha256=8c11038bc3da status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Cómo leer sus informes

[Volver al índice de la guía](index.md)

*Estamos añadiendo las capturas de pantalla. Hasta entonces, es posible que las imágenes de esta página no se muestren.*

<!-- section: where -->
## Dónde encontrarlos

Después de una ejecución, abra la tarjeta **04 · Entregables y centro ejecutivo**. La fecha del
informe más reciente aparece en la parte superior de la tarjeta. Cada botón abre un informe en una
nueva pestaña del navegador. Los archivos también están en la carpeta `report` del encargo.

![La tarjeta Entregables con sus botones de informes](../../../tools/axoltek/tutorial/img/es/deliverables-card.png)

<!-- section: dashboard -->
## Panel interactivo en HTML

Empiece por aquí. El panel tiene una vista **Ejecutivo** para la dirección y una vista **Técnico**
para el personal de TI. Muestra:

- el grado de madurez de su seguridad, área por área, en comparación con marcos de referencia
  habituales;
- primero los hallazgos más importantes, cada uno como una tarjeta con su gravedad, lo que
  significa y cómo corregirlo;
- un grafo de ataque: cómo un atacante podría pasar de una debilidad a la siguiente.

<!-- section: technical -->
## Informe técnico en Markdown

El informe escrito completo: cada hallazgo, la lista de dispositivos y servicios encontrados, las
posibles rutas de ataque y reglas de detección para su monitorización de seguridad. Es largo.
Entrégueselo a la persona que vaya a aplicar las correcciones.

<!-- section: remediation -->
## Plan de remediación

El **Plan de remediación (Nivel 1 y 2)** enumera las correcciones por orden de prioridad. Cada
corrección tiene pasos en lenguaje sencillo. Algunas correcciones ofrecen además un comando asistido
que usted revisa antes de que se ejecute; nada se ejecuta sin su aprobación.

![El Plan de remediación con las correcciones por orden de prioridad](../../../tools/axoltek/tutorial/img/es/report-remediation.png)

<!-- section: badges -->
## Hallazgos confirmados, probables y potenciales

Si usó [comprobaciones con credenciales](credentialed-collection.md), los hallazgos de
vulnerabilidades llevan una insignia:

- **Confirmado (con credenciales)**: Axoltek leyó el software
  instalado y falta una corrección. Corrija estos primero.
- **Probable (versión con credenciales)**: Axoltek leyó la versión
  instalada, pero no pudo tener certeza.
- **Potencial (banner de versión)**: una suposición desde fuera.
  Compruébela, o ejecute una comprobación con credenciales para confirmarla.

El resumen **Comprobado desde dentro** le indica cuántos equipos se
comprobaron, a cuántos les faltan actualizaciones de seguridad y cuántas advertencias anteriores se
descartaron.

![Tarjetas de hallazgos con las insignias Confirmado y Potencial](../../../tools/axoltek/tutorial/img/es/report-badges.png)

<!-- section: ruled-out -->
## Descartado por la comprobación con credenciales

Esta parte del informe enumera advertencias del análisis externo que una comprobación con inicio de
sesión demostró que eran erróneas: el fabricante ya las corrigió en ese equipo. Para cada una
muestra el equipo, el número de vulnerabilidad (CVE), lo que sugería el análisis externo, la versión
instalada, la versión que contiene la corrección y la fuente de datos con su fecha. No se oculta
nada; simplemente se traslada aquí.

![La tabla de hallazgos descartados por la comprobación con credenciales](../../../tools/axoltek/tutorial/img/es/report-ruled-out.png)

<!-- section: frameworks -->
## Secciones de marcos de referencia

Si eligió marcos de referencia, el informe tiene una sección para cada uno. Consulte
[Marcos en el informe](compliance-frameworks.md). Recuerde: muestra cómo se relacionan
los hallazgos con cada marco. No es una certificación.

![Una sección de marco de referencia del informe](../../../tools/axoltek/tutorial/img/es/report-framework.png)

<!-- section: audience -->
## Versiones para otros lectores

La tarjeta **Defensa contra adversarios con IA** contiene **Versiones del informe para distintos
lectores**. Marque las versiones que necesite y pulse **Generar las versiones seleccionadas**:

- **Junta directiva**: un resumen de una página;
- **Regulador / auditor**: los datos que pide un auditor;
- **Aseguradora**: respuestas para un cuestionario de ciberseguro;
- **Administrador de TI**: una lista de tareas para el lunes por la mañana.

Se generan a partir del informe existente, así que ejecute antes una evaluación. Para un paquete
completo destinado a un auditor, consulte [El paquete de evidencias para auditores](auditor-evidence-pack.md).

![Las opciones de versiones del informe para distintos lectores](../../../tools/axoltek/tutorial/img/es/audience-versions.png)

<!-- section: language -->
## Idioma del informe

El informe usa el idioma seleccionado en la parte superior de la ventana cuando inició la ejecución.
Los títulos, las etiquetas y las explicaciones están traducidos. Los detalles de los hallazgos
(títulos, descripciones y pasos para corregirlos) se muestran en inglés, salvo en algunas
comprobaciones estándar que tienen una traducción preparada, y el informe lo indica cerca del
principio. El texto traducido es una traducción automática: en caso de duda, la redacción en inglés
es la referencia. Para obtener el informe en otro idioma, elija ese idioma y vuelva a ejecutar la
evaluación.

<!-- section: compare -->
## Comparar dos ejecuciones

Después de aplicar correcciones, vuelva a ejecutar la evaluación y abra **Comparación de línea base
y validación**. Muestra cómo comparar las dos ejecuciones: qué se corrigió, qué es nuevo y qué
puertos abiertos cambiaron.

<!-- section: sharing -->
## Compartir informes de forma segura

- Los informes describen debilidades de su red. Compártalos solo con las personas que los necesiten,
  por un canal seguro.
- Si usó un servicio de IA en la nube, los hallazgos se enviaron a esa empresa.
- Los resultados son una instantánea del día de la ejecución. No son asesoramiento jurídico ni una
  certificación.
