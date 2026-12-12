<!-- translation: lang=es source=docs/user/en/auditor-evidence-pack.md source-sha256=11594c482f8e status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# El paquete de evidencias para auditores

[Volver al índice de la guía](index.md)

*Estamos añadiendo las capturas de pantalla. Hasta entonces, es posible que las imágenes de esta página no se muestren.*

<!-- section: what-it-is -->
## Qué es

El paquete de evidencias para auditores es un único archivo zip que puede entregar a un auditor, a
un cliente o a una aseguradora. Contiene:

- el alcance y el registro del permiso por escrito;
- cómo se realizaron las comprobaciones y cuáles son sus límites;
- los hallazgos, relacionados con los marcos de referencia que usted eligió;
- hojas de preparación para que usted las complete;
- una huella (SHA-256) de cada archivo de evidencia, para poder detectar cualquier cambio posterior.

El paquete permite detectar manipulaciones: los cambios se pueden detectar, pero el paquete no
puede impedirlos. No es un dictamen de auditoría, ni una certificación, ni una Declaración de
Aplicabilidad (Statement of Applicability).

<!-- section: before-you-build -->
## Antes de generarlo

1. Ejecute una evaluación, para que haya un informe que empaquetar.
2. Elija los marcos de referencia que interesan a su auditor en **Marcos en el informe**. Consulte [Marcos en el informe](compliance-frameworks.md).
3. Si usó comprobaciones con credenciales, asegúrese de que el registro del permiso por escrito
   esté completo.

<!-- section: build -->
## Generar el paquete

1. Abra la tarjeta **04 · Entregables y centro ejecutivo** y busque **Paquete de evidencias para auditores**.
2. Elija el **Idioma del paquete**.
3. Decida si marca **Incluir los archivos de evidencia** (vea la sección
   siguiente). Está desmarcado de forma predeterminada.
4. Opcional: marque **Firmar el paquete con mi clave de operador**. Si su clave tiene
   una frase de contraseña, escríbala en **Frase de contraseña de la clave de firma (solo si su clave tiene una)**.
5. Pulse **Generar el paquete de evidencias para auditores**. La generación puede
   tardar un minuto.
6. Cuando el paquete esté listo, la página muestra su nombre de archivo, el número de archivos y su
   huella SHA-256. Pulse **Descargar el paquete**.

El paquete también se guarda en la carpeta `report` del encargo, como
`auditor-evidence-pack.zip`.

![Las opciones del paquete de evidencias para auditores en la tarjeta Entregables](../../../tools/axoltek/tutorial/img/es/auditor-pack.png)

<!-- section: evidence-files -->
## Archivos de evidencia y datos personales

Los archivos de evidencia sin procesar pueden contener datos personales: nombres, direcciones y
nombres de cuenta. Deje **Incluir los archivos de evidencia** sin marcar, salvo
que su auditor los necesite y usted tenga permiso para compartirlos. Si lo marca, la página le pide
que lo confirme.

Sin los archivos de evidencia, el paquete sigue enumerando cada archivo con su huella y el resultado
de la comprobación de integridad, de modo que el auditor puede ver que la evidencia existe y que no
se modificó.

<!-- section: inside -->
## Qué contiene

| Parte | Para qué sirve |
|---|---|
| `README` | Qué es el paquete y qué no es, y qué idioma es la referencia. |
| `00-pack-manifest.json` | Cada archivo del paquete con su huella SHA-256. |
| `01-scope-and-authorization` | El alcance y el registro del permiso por escrito. |
| `02-methodology` | Cómo se realizaron las comprobaciones y qué fuentes de datos se usaron. |
| `03-limitations.md` | Lo que la evaluación no pudo ver. |
| `04-control-evidence-matrix` | Cada control, su estado, y los hallazgos y evidencias en los que se basa. |
| `05-readiness` | Hojas de preparación por marco de referencia, con columnas en blanco para que usted las complete. |
| `06-findings.csv` | Todos los hallazgos, en una hoja de cálculo. |
| `07-evidence-verification.json` | El resultado de volver a comprobar cada archivo de evidencia. |
| `08-chain-of-custody` | Quién generó el paquete y cuándo, y una tabla para anotar cada entrega. |
| `09-attributions-and-notices.md` | Fuentes, licencias y atribuciones. |

Las hojas de preparación se parecen a una Declaración de Aplicabilidad, pero no lo son. Si un
control se aplica, por qué, y cómo se implementa son decisiones de su organización.

<!-- section: signing -->
## Firma

La firma añade una firma digital hecha con su clave de operador. Así, cualquier persona que tenga su
clave pública puede comprobar que el paquete procede de usted y que no se modificó. Sin firma, la
huella SHA-256 que se muestra después de generarlo sigue permitiendo que usted y su auditor
comparen copias.

<!-- section: hand-over -->
## Entregarlo

1. Envíe a su auditor la huella que se muestra después de generar el paquete por una vía distinta de
   la del paquete, por ejemplo por teléfono o en un mensaje aparte.
2. Envíe el paquete por un canal seguro. Describe debilidades de su red.
3. Rellene una fila de la tabla de entregas del registro de cadena de custodia cada vez que el
   paquete cambie de manos.

<!-- section: limits -->
## Límites

- El paquete muestra lo que Axoltek comprobó, en las fechas en que lo comprobó. No muestra nada que
  no se haya comprobado.
- Los títulos y los nombres de las columnas siguen el idioma elegido. Los números de control, las
  atribuciones y el aviso de licencia permanecen en inglés. La versión en inglés es la referencia.
- Las celdas de las hojas de cálculo están protegidas contra fórmulas, de modo que los archivos se
  abren de forma segura en Excel y programas similares.
