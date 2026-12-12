<!-- translation: lang=es source=plugins/ai-adversary-defense/skills/ai-governance-admin-pack/SKILL.md source-sha256=d53018a57df9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Paquete administrativo de gobernanza de la IA (`ai-governance-admin-pack`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Las plantillas para rellenar están en `docs/templates/` (índice: `docs/templates/ADMIN-PACK.md`).
Esta skill ayuda al usuario a elegirlas, adaptarlas y hacer su seguimiento. Solo redacta
documentos; nunca cambia sistemas.

## Reglas

- **Alineación, no certificación.** Todo documento y toda tabla de correspondencias que produzca
  deben decirlo. Nunca le diga al usuario que «cumple la normativa» o que está «certificado».
- Las plantillas son puntos de partida en lenguaje sencillo. Recomiende una revisión jurídica, de
  privacidad y de RR. HH. antes de adoptarlas, e indíquelo expresamente para las notificaciones a
  reguladores y clientes.
- Rellene los marcadores (`[[...]]`) solo con hechos que le dé el usuario. Deje como marcadores los
  datos desconocidos y lístelos al final; nunca invente nombres, cifras ni plazos.
- Los plazos de notificación son obligaciones legales: remita a las plantillas de plazos de
  notificación de brechas y pida al usuario que lo confirme con su asesoría jurídica.

## Elegir plantillas según el perfil de la organización

Use `tools/axoltek/profiles.py` (`get_profile(id)["adminPack"]`):

| Perfil | Empiece por |
|---|---|
| home | Uso aceptable de la IA, secretos, devolución de llamada ante deepfakes |
| small-office | + acceso de MSP/RMM, lista de comprobación frente a ClickFix |
| smb, msp, enterprise, regulated | El paquete completo: `policies/`, `tabletops/`, `comms/` |

## Relacionar carencias con documentos

| Hallazgo / carencia | Plantilla |
|---|---|
| Herramientas MCP con comodines, servidores MCP sin versión fijada, hooks de agentes en repositorios (C14) | `policies/ai-agent-mcp-governance.md`, ejercicio de simulación 3 |
| Claves de IA o de la nube filtradas, sin límites de gasto (C13) | `policies/secrets-and-api-key-management.md`, ejercicio de simulación 2 |
| Aplicación lenta de parches de KEV / equipos perimetrales (C02, C03) | `policies/vulnerability-sla-policy.md`, `policies/poc-handling-policy.md`, ejercicio de simulación 4 |
| Administradores sin MFA resistente al phishing (C06, C08) | `policies/privileged-access.md`, ejercicio de simulación 1 |
| Restablecimientos en el centro de soporte solo por la palabra de quien llama, riesgo de deepfakes (C15) | `comms/helpdesk-identity-verification.md`, `comms/deepfake-callback-protocol.md`, ejercicio de simulación 5 |
| Señuelos de ClickFix / de pegar comandos (C15) | `comms/clickfix-endpoint-controls-checklist.md` |
| Salida sin restricciones desde servidores, uso de API de IA por procesos desconocidos (C10, C12) | `policies/egress-policy.md` |
| Acceso de terceros / RMM (C06) | `policies/msp-rmm-third-party-access.md` |
| Copias de seguridad accesibles y sin probar (C19) | ejercicio de simulación 6 |
| Sin canal de divulgación | `policies/vulnerability-disclosure-policy.md`, `policies/security.txt.sample` |
| Tiempo de contención lento (C16) | ejercicio de simulación 1 y la puntuación de `tabletops/README.md` |

## Tabla de correspondencias de controles

Use `tools/axoltek/governance/crosswalk.py`: `controls_for_counter("C14")`,
`controls_for_check("F-INJECTION-PROBE")`, `build_ai_compliance_rows(report_model)`. Los catálogos
están en `data/controls/`; cada control tiene un `confidence` (`high`, `medium`, `unverified`).
Muestre las correspondencias `medium` y `unverified` con esa etiqueta.

## Realizar ejercicios de simulación

Siga `docs/templates/tabletops/README.md`: RACI, calendario de inyecciones, puntuación de 0 a 2,
tiempo para detectar / decidir / contener. Los ejercicios de simulación son solo de debate; nunca
tocan sistemas en producción.

## Marcos y el paquete de evidencias para auditores

Los catálogos de gobernanza de la IA (NIST AI RMF, ISO/IEC 42001, OWASP LLM Top 10, OWASP Agentic
Threats, MITRE ATLAS, Google SAIF, NZ PSR) alimentan las filas de cumplimiento de IA del informe a
través de `build_ai_compliance_rows`. Salvo NZ PSR, **no** son claves para las vistas de carencias
por marco del informe. Allí solo pueden elegirse los marcos generales (por ejemplo ISO-27001-2022,
SOC2-TSC, PCI-DSS-4.0.1, NIST-CSF-2.0, NZ-PSR, GDPR). Si el usuario pide una «vista de carencias de
ISO 42001», explíquelo y ofrezca en su lugar las filas de cumplimiento de IA junto con las
plantillas de políticas correspondientes.

Cuando un auditor pida pruebas, remita al usuario al paquete de evidencias para auditores. Contiene
el registro de alcance y permiso, cómo se hicieron las comprobaciones, los hallazgos relacionados
con los marcos elegidos y las huellas de los archivos de evidencia, para poder detectar cambios
posteriores. Es una entrega que permite detectar manipulaciones, **no una opinión de auditoría ni
una certificación**. Los archivos de evidencia (que pueden contener datos personales) se excluyen
por defecto; añádalos con `--include-evidence` (y el documento de permiso con
`--include-authorization-doc`) solo cuando el auditor los necesite y el usuario esté autorizado a
compartirlos.

## Ejecútelo con Axoltek

**Nivel:** Nivel 1. Elegir y rellenar plantillas y realizar ejercicios de simulación nunca toca
sistemas en producción. Ninguna tarjeta de la GUI rellena las plantillas por usted: esa parte es
**solo metodología, sin automatización integrada** (las plantillas están en `docs/templates/`).

**Ruta en la GUI** (inicie la GUI con `tools/easy-run.ps1`):

| Qué | Tarjeta > etiqueta | Help id (`data-help`) |
|---|---|---|
| Perfil de la organización (decide con qué plantillas empezar) | Defensa contra adversarios con IA > Perfil de la organización | `aad.profile` |
| Con qué marcos relaciona el informe los hallazgos | 04 · Entregables y centro ejecutivo > Marcos en el informe | `frameworks` |
| Generar el paquete para auditores | 04 · Entregables y centro ejecutivo > Marcos en el informe > Paquete de evidencias para auditores | `auditorpack` |
| Versiones del informe para la junta directiva y el regulador | Defensa contra adversarios con IA > Versiones del informe para distintos lectores | `aad.variants` |

**CLI** (desde la raíz del repositorio, tras `$env:PYTHONPATH='tools'` en PowerShell o
`PYTHONPATH=tools` en bash):

```
python -m axoltek.profiles show small-office
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NZ-PSR
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
python -m axoltek.governance.suggest_mappings --framework ISO-27001-2022 --only-new
```

`suggest_mappings` solo propone correspondencias candidatas para que las revise una persona; nunca
cambia el mapa de comprobaciones por sí mismo.

**Dónde quedan los resultados:** los documentos rellenados van donde el usuario guarde sus
políticas (sugiera una carpeta fuera del encargo, porque las políticas duran más que el encargo).
Las filas de cumplimiento de IA están en `report/posture-report.html`; el paquete es
`report/auditor-evidence-pack.zip`; la elección de perfil es `org-profile.json` en la carpeta del
encargo (nunca en `scope.json`).

**Cómo comprobarlo:** busque en cada documento rellenado los marcadores `[[...]]` que queden y
lístelos para el usuario. En el informe, compruebe que cada correspondencia `medium` o `unverified`
lleva esa etiqueta. Las pruebas de plantillas y correspondencias se ejecutan con
`python -m pytest tools/axoltek/tests/test_govern_admin_pack.py tools/axoltek/tests/test_govern_crosswalk.py -q`.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
<!-- labels:end -->
