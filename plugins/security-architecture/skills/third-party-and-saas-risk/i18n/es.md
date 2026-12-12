<!-- translation: lang=es source=plugins/security-architecture/skills/third-party-and-saas-risk/SKILL.md source-sha256=7fdc068f3ef4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Riesgo de terceros y SaaS (`third-party-and-saas-risk`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

La seguridad de un organismo es tan sólida como el proveedor más débil que guarda sus datos o está
conectado a su tenant. Es un ámbito cada vez más auditado en el sector público, y el eslabón débil
suele ser una pequeña aplicación SaaS conectada o una integración con permisos excesivos de la que
nadie se responsabiliza. Esta skill construye el mapa de esa superficie de ataque externa y evalúa
lo bien que se gobierna cada dependencia.

**Requisitos previos:** el alcance está aprobado; los proveedores, SaaS e integraciones dentro del
alcance constan en `engagement/scope.md`, y se dispone de contratos, certificaciones y
exportaciones del tenant. Es una revisión de gobernanza y documentos (Tier 1) bajo
`safety-ruleset`: no toca ningún sistema de terceros.

## Inventaríe proveedores, SaaS e integraciones

- Enumere los proveedores, productos SaaS e integraciones, y los datos que cada uno guarda o a los
  que accede (clasificación, datos personales, si es crítico para el organismo).
- Enumere las concesiones a aplicaciones OAuth y las conexiones de entidades de servicio al tenant
  (tómelas de `entra-m365-review`) y señale los consentimientos con permisos excesivos, sin uso o
  sin responsable identificado.

## Evalúe la postura de seguridad de los proveedores

- **Certificaciones antes que cuestionarios.** Prefiera un informe SOC 2 Type II o un certificado
  ISO 27001 vigentes; use cuestionarios estructurados (por ejemplo, SIG) cuando no existan. Anote
  el alcance y la fecha: una certificación caducada o de alcance muy limitado es una carencia.
- **Contrato y obligaciones.** Compruebe las cláusulas de seguridad, los plazos de notificación de
  brechas, el derecho de auditoría y la divulgación de subencargados.
- **Residencia y soberanía de los datos.** Confirme dónde se almacenan y procesan los datos del
  sector público de NZ frente a las expectativas de soberanía y de NZ PSR.

## Evalúe el riesgo de concentración y dependencia

Identifique los puntos únicos de fallo críticos: un proveedor que sostiene muchos servicios, o un
proveedor común del que dependen varios proveedores. La concentración es un hallazgo por sí misma,
independiente de la postura de cualquier proveedor concreto.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde
(proveedor o integración y datos que guarda), evidencia (referencia de la certificación, registro
del consentimiento, cláusula del contrato), impacto en el negocio, remediación (revocar o ajustar
un consentimiento, obtener una certificación, añadir una cláusula contractual, reducir una
dependencia) y referencias de marcos (corresponde a NIST CSF Govern: gestión del riesgo de la
cadena de suministro, NIST SP 800-161, requisitos de proveedores de NZISM y NZ PSR, CIS Control 15
«Service Provider Management»). Puntúe con `risk-scoring`; ordene con `engagement-orchestrator`.

## Salvaguardas

- Nunca pruebe, analice ni sondee activamente los sistemas de un tercero sin la autorización de ese
  tercero: queda fuera de este alcance y corresponde a un encargo separado y autorizado. Esta skill
  revisa documentos, contratos y el propio tenant del organismo.
- Base las valoraciones en evidencias (certificaciones, contratos), no en el marketing del
  proveedor.
- Trate las listas de proveedores y el detalle de los datos que guardan según `safety-ruleset`;
  registre la revisión en `activity-log.md`.

## Ejecútelo con Axoltek

**Solo metodología, sin automatización integrada.** Axoltek no recopila certificaciones de
proveedores, no revisa contratos ni inventaría SaaS conectados. Haga esta revisión a mano y escriba
usted mismo los resultados como hallazgos. Dos partes de la plataforma ayudan:

- **La evidencia de OAuth y de entidades de servicio en el tenant** procede de
  `entra-m365-review` y `non-human-identity-and-oauth-review`. Tenga en cuenta el límite: la tarea
  Tier 2 `T2-NHI-OAUTH-01` solo cuenta las cuentas de servicio heredadas de Active Directory.
  Registra que las entidades de servicio y las concesiones de consentimiento OAuth **no** se
  evaluaron, así que nunca la presente como una revisión de consentimientos.
- **Mapeo a marcos en el informe.** Los hallazgos que escriba se mapean a controles según los
  marcos elegidos para el informe. Aquí resultan útiles `ISO-27001-2022` (relaciones con
  proveedores), `SOC2-TSC` y `NIST-CSF-2.0` (Govern, riesgo de la cadena de suministro).

**Ruta en la GUI.** En **«04 · Entregables y centro ejecutivo»** (`gui.card_deliverables`, ayuda
`deliverables`), abra **Frameworks in the report** (`wiz.fw_title`, ayuda `frameworks`), marque
los marcos y pulse **Save framework choice** (`wiz.fw_save`). El mapeo muestra cómo se relacionan
los hallazgos con los controles. No es una certificación ni una opinión de auditoría.

**CLI.** Ejecute desde la raíz del repositorio. Antes de los comandos `python -m axoltek...`,
defina `$env:PYTHONPATH='tools'` en PowerShell o `PYTHONPATH=tools` en bash.

| Tarea | Comando |
|---|---|
| Generar el informe con los marcos elegidos | `python -m axoltek.report.cli render <eng> --frameworks ISO-27001-2022,SOC2-TSC` |

**Dónde se guardan los resultados.** Escriba cada hallazgo de proveedor como un archivo Markdown en
`<eng>/findings/` con el esquema de `risk-scoring`; mantenga los contratos y las certificaciones
fuera de la carpeta del encargo salvo que el cliente lo permita, y cítelos por nombre y fecha. El
informe se genera en `<eng>/report/`.

**Nivel.** Tier 1: revisión de documentos y contratos más los datos del propio tenant del
organismo. Nunca se contacta con ningún sistema de terceros.

**Cómo verificar.** Regenere el informe y compruebe que cada hallazgo de proveedor aparece con su
referencia de evidencia y la fecha de la certificación en la que se basa. Cualquier proveedor sin
evidencia vigente debe figurar como una carencia, no como «conforme».

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `wiz.fw_save` | Save framework choice | Guardar la selección de marcos |
<!-- labels:end -->
