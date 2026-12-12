<!-- translation: lang=es source=docs/user/en/compliance-frameworks.md source-sha256=8cae0a8dfc37 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Marcos en el informe

[Volver al índice de la guía](index.md)

*Estamos añadiendo las capturas de pantalla. Hasta entonces, es posible que las imágenes de esta página no se muestren.*

<!-- section: what-it-is -->
## Qué hace

Muchas organizaciones siguen un marco de referencia de seguridad o privacidad, como ISO 27001,
SOC 2, PCI DSS o una ley de privacidad. Un marco de referencia es una lista de "controles": cosas que
una organización debería hacer, como mantener el software actualizado.

Axoltek puede mostrar cómo se relacionan sus hallazgos con los controles de los marcos que usted
elija. Por ejemplo, una actualización de Windows que falta se relaciona con los controles sobre la
gestión de vulnerabilidades técnicas. Esto le ayuda a explicar los resultados a un auditor, a un
cliente o a su consejo de administración.

<!-- section: not-certification -->
## Qué no significa

Esta correspondencia **no** es una certificación, una auditoría, una atestación ni un dictamen de
cumplimiento. Un análisis solo puede ver hechos técnicos. Muchos controles tratan de políticas,
formación, contratos o seguridad física, que un análisis no puede ver. Solo un auditor acreditado
puede certificar a una organización.

Los nombres de los controles en Axoltek son descripciones breves con nuestras propias palabras,
junto al número oficial del control. No son el texto oficial de la norma. Para leer el texto
oficial, use su propia copia de la norma.

<!-- section: choose -->
## Elegir los marcos de referencia

1. Abra la tarjeta **04 · Entregables y centro ejecutivo**.
2. Busque **Marcos en el informe**. En
   **Marcos que se incluirán**, marque los marcos que necesite. Si eligió un perfil
   de organización, algunos marcos ya aparecen sugeridos.
3. Pulse **Guardar la selección de marcos**. La elección se guarda en el archivo de
   alcance del encargo.
4. Ejecute la evaluación, o vuelva a crear los informes. El informe tiene ahora una sección para
   cada marco elegido.

Si la lista está vacía, pulse **Volver a cargar la lista**.

![La lista de marcos de referencia en la tarjeta Entregables](../../../tools/axoltek/tutorial/img/es/frameworks-selector.png)

<!-- section: which -->
## Qué marcos de referencia están disponibles

La lista de la ventana muestra todos los marcos que conoce esta versión. Incluye:

- **ISO/IEC 27001:2022**: los 93 controles del Anexo A, además de referencias a las cláusulas de
  gestión 4 a 10;
- **SOC 2 Trust Services Criteria**: los 61 criterios;
- **PCI DSS v4.0.1**: los 12 requisitos y sus subrequisitos, para organizaciones que aceptan pagos
  con tarjeta;
- **leyes de privacidad**: por ejemplo la Ley de Privacidad de Nueva Zelanda de 2020 (Privacy Act
  2020), el RGPD de la UE (GDPR) y la ley mexicana de protección de datos (LFPDPPP);
- otros marcos, como el NIST Cybersecurity Framework 2.0, los CIS Controls y el Essential Eight.

<!-- section: read-section -->
## Cómo leer la sección de un marco de referencia

Cada sección de un marco empieza con **Lea esto primero**, que explica
los límites de la correspondencia. Después, para cada control, muestra:

- el número del control y nuestra breve descripción;
- si el análisis encontró problemas relacionados con él, y la gravedad más alta;
- los hallazgos y las comprobaciones en los que se basa ese resultado.

Solo la evidencia directa de una comprobación determina el estado de un control. Cuando no se
comprobó nada, el informe lo indica en lugar de hacer suposiciones.

<!-- section: outside-scan -->
## Controles fuera del análisis técnico

La parte **Controles fuera del análisis técnico** enumera los controles que
un análisis no puede mostrar, como la formación del personal o los contratos con proveedores. Su
organización los demuestra con documentos, registros o entrevistas. No son incumplimientos;
simplemente necesitan otro tipo de evidencia.

La parte **Puntos de esta lista de referencia pendientes de comprobar** señala las referencias que todavía debemos confirmar con la versión oficial más
reciente, por ejemplo cambios recientes en una ley.

<!-- section: translations -->
## Idiomas

Los títulos de sección y las explicaciones siguen el idioma del informe. Los números de control se
mantienen tal cual. En esta versión, nuestras breves descripciones de los controles están en inglés
en todos los idiomas; está previsto traducirlas. Cuando una traducción y el texto en inglés no
coincidan, el texto en inglés es la referencia.
