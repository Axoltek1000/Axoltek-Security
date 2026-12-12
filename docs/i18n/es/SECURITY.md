<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

> **Aviso de traducción.** Esta es una traducción asistida por máquina y un **resumen**, ofrecido para su
> comodidad. La versión en inglés de [`SECURITY.md`](../../../SECURITY.md) es la que prevalece. ¿Ha encontrado un
> error? Las correcciones de hablantes nativos son bienvenidas: consulte [`TRANSLATING.md`](../TRANSLATING.md).

# Política de seguridad (resumen)

## Cómo informar de una vulnerabilidad

Si encuentra un problema de seguridad en Axoltek (por ejemplo, una forma de saltarse la protección del alcance, una
debilidad de autenticación en la interfaz gráfica local o en el servicio de alertas, una vía para ejecutar acciones
no autorizadas o una forma de eludir un control de aprobación), infórmenos **de forma privada**. No abra nunca una
issue pública.

- **Vía preferida:** el informe privado de vulnerabilidades de GitHub en este repositorio (pestaña "Security" >
  "Report a vulnerability").
- **Correo electrónico:** `security@axoltek.net`.
- Indique el archivo afectado y la versión o el commit, los pasos para reproducirlo y el impacto. Si puede, sugiera
  una corrección.
- **No** incluya datos reales de evaluaciones, credenciales ni detalles que identifiquen a un cliente; use ejemplos
  sintéticos o anonimizados.
- Hay un archivo de contacto legible por máquina, en formato RFC 9116, en
  [`docs/security.txt`](../../security.txt).

## Qué ocurre después (objetivos, no garantías)

| Paso | Objetivo |
|---|---|
| Acuse de recibo de su informe | en un plazo de 5 días hábiles |
| Clasificación y gravedad (CVSS v3.1) | en un plazo de 10 días hábiles |
| Publicación de una corrección o mitigación | en un plazo de 90 días, o en una fecha acordada con usted |
| Aviso público | cuando se publica la corrección, mediante un GitHub Security Advisory (GHSA); se solicita un CVE a través de la CNA de GitHub cuando el problema lo justifica |

Si no vamos a cumplir un objetivo, se lo diremos. Mencionamos a quien informa en el aviso,
salvo que nos pida lo contrario. Solo la última versión de la rama por defecto recibe correcciones de seguridad. El
firmware del dispositivo no forma parte de este repositorio ni de esta política.

## Puerto seguro (safe harbour)

No emprenderemos ni apoyaremos acciones legales contra usted por una investigación de seguridad de buena fe que:

- se realice en **su propia instalación** de Axoltek (su propio equipo, laboratorio o dispositivo);
- siga esta política y nos dé un plazo razonable para corregir el problema antes de divulgarlo;
- evite vulnerar la privacidad, destruir datos o interrumpir servicios.

Solo podemos hablar en nombre de este proyecto. **No podemos autorizarle a probar ningún sistema que pertenezca a
otra persona**, incluidas las instalaciones de Axoltek de otras personas, el sitio web axoltek.net, GitHub o
cualquier servicio de terceros. Para probarlos necesita el permiso de sus propietarios.

*Este resumen no constituye asesoramiento jurídico; prevalece el texto en inglés de
[`SECURITY.md`](../../../SECURITY.md) y de [`LICENSE`](../../../LICENSE).*
