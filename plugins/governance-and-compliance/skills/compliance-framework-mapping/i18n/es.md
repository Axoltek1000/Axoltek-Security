<!-- translation: lang=es source=plugins/governance-and-compliance/skills/compliance-framework-mapping/SKILL.md source-sha256=30ac705fe684 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Correspondencia con marcos de cumplimiento (`compliance-framework-mapping`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Esta skill explica, con palabras sencillas, con qué controles de un marco se relaciona un hallazgo
y sobre qué controles un análisis simplemente no puede decir nada. Nunca da un veredicto de
aprobado o suspenso sobre un marco ni dice nunca que se cumple un control. Solo un auditor
acreditado (y, para PCI DSS, un QSA o un ASV) puede dar ese tipo de opinión.

Toda salida lleva la etiqueta **«Alignment indicator, not certification»** (en los informes en
español: «Indicador de alineación, no certificación»). Mantenga esa redacción cuando resuma los
resultados para el usuario.

## Lo que puede decir con honestidad

- «Estos hallazgos se relacionan con estos controles» (una correspondencia).
- «Para este control, la evaluación observó una carencia» u «observó que no había carencias en lo
  que probó».
- «Un análisis no puede probar este control; su organización tiene que aportar evidencias de él».
- «Este control no se evaluó en este encargo».

## Lo que nunca debe decir

- «Conforme», «superado», «cumplido», «certificado», «atestado», «listo para auditoría», «informe
  SOC 2», «Declaración de Aplicabilidad», «análisis ASV» o «evaluación QSA».
- Un porcentaje de cumplimiento. La vista de carencias tiene una cifra de **cobertura técnica**: la
  proporción de controles técnicamente comprobables que se probaron realmente. Dela siempre con su
  etiqueta y explique que no es una puntuación.

## Los marcos incluidos

Los catálogos están en `data/controls/` (esquema `axoltek.control-catalog/2`, o `/1` para CIS v8,
Essential Eight, NZ PSR y los catálogos de IA). Cada uno contiene los identificadores de los
controles más **títulos breves redactados por Axoltek** (90 caracteres como máximo). No se incluye
ningún texto de ISO, AICPA, PCI SSC ni CIS. Si el usuario necesita la redacción oficial, debe
consultar su propia copia con licencia de la norma.

| Clave del marco (úsela exactamente) | Qué es | Notas |
|---|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022, los 93 controles del Anexo A más las cláusulas 4-10 | Las cláusulas son solo referencias (un análisis no puede probarlas) |
| `SOC2-TSC` | Criterios de servicios de confianza de AICPA SOC 2 (2017, puntos de enfoque revisados en 2022) | Evidencias de preparación, nunca un informe SOC 2 |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 | Muchos controles solo se aplican al entorno de datos de titulares de tarjetas (vea abajo). Algunos números de requisito están marcados como *(reference to be verified)* |
| `NIST-CSF-2.0` | NIST Cybersecurity Framework 2.0 | El **eje** al que apuntan todos los demás catálogos |
| `NZ-Privacy-Act-2020` | Ley de Privacidad de NZ de 2020: IPP1-13, IPP3A y las obligaciones ante brechas de la Parte 6 | Los identificadores de obligaciones ante brechas llevan `ref_status: "verify"` hasta que se confirmen los números de sección |
| `GDPR` | Artículos del RGPD de la UE sobre seguridad, responsabilidad proactiva, brechas y transferencias | El art. 32(1)(d) es solo `partial`: un encargo es una prueba, no un proceso periódico |
| `MX-LFPDPPP-2025` | LFPDPPP de México (DOF 2025-03-20), identificadores basados en principios | Los números de artículo aún deben verificarse. Cite siempre la fecha del DOF, porque la ley de 2010 tiene el mismo nombre |
| `NZISM-NZPA`, `NZ-PSR`, `HIPAA-Security`, `ASD-Essential-Eight`, `CIS-Controls-v8` | Otros marcos con vista de carencias | Las filas de CIS incluyen solo números y nuestros propios nombres breves |

`ISO-IEC-42001-2023`, `NIST-AI-RMF-1.0`, `OWASP-LLM-Top10-2025`, `OWASP-Agentic-Threats`,
`MITRE-ATLAS` y `Google-SAIF` son catálogos de gobernanza de la IA; para ellos, use la skill
`ai-governance-admin-pack`.

**Traducciones.** Hoy, los títulos de los controles son datos en inglés. Está previsto un mapa de
títulos por idioma para los archivos de catálogo en una versión posterior. Hasta entonces, traduzca
la explicación para el usuario, pero mantenga en inglés los identificadores de control y las claves
de los marcos.

## Cómo funciona la correspondencia

1. **Mapa de comprobaciones a controles** (`data/check-control-map.json`, esquema
   `axoltek.check-control-map/2`). Cada identificador de comprobación (exacto o un patrón como
   `vuln-osv-*`) lista los controles para los que aporta evidencias, por marco, como `direct` o
   `supporting`. Cada entrada se corresponde con NIST CSF 2.0 y con ISO, SOC 2 y PCI, o da un motivo
   `na` honesto.
2. **Solo las evidencias directas fijan un estado.** Las correspondencias `supporting`, y los
   controles que solo están «posiblemente relacionados (a través del eje NIST CSF)», se muestran
   como contexto y nunca cambian un estado.
3. **Los hallazgos sin correspondencia se listan como tales.** La herramienta nunca adivina un
   control.

### Estados de la vista de carencias (uno por control; se aplica la primera regla que coincida)

| Estado | Significado sencillo |
|---|---|
| `not_assessable` | Un análisis no puede probarlo (políticas, personas, contratos). La organización debe aportar evidencias. |
| `out_of_cde_scope` | Solo PCI: se aplica al entorno de datos de titulares de tarjetas y ningún host dentro del alcance está etiquetado como parte de él. |
| `gap_observed` | Un hallazgo (todavía abierto) o una comprobación fallida se corresponde directamente con este control. |
| `partial_evidence` | Una comprobación se superó, pero un análisis solo puede cubrir parte de este control. |
| `no_gap_observed` | Todas las comprobaciones con correspondencia directa que se ejecutaron se superaron. Esto **no** significa «conforme»: solo cubre lo que se probó. |
| `coverage_unknown` | Hay comprobaciones asignadas, pero ninguna dejó un registro de resultado. |
| `not_assessed` | No hay correspondencia directa, o las comprobaciones asignadas dieron error o se omitieron. |

### PCI DSS: entorno de datos de titulares de tarjetas (CDE)

Los controles marcados como solo CDE muestran `out_of_cde_scope` salvo que el archivo de alcance
etiquete como CDE hosts dentro del alcance. Pregunte al usuario qué hosts almacenan, procesan o
transmiten datos de tarjetas y pídale que lo registre en `scope.json`, en `reporting.cde.hosts`
(direcciones IP) o `reporting.cde.cidrs`. Un host CDE solo cuenta si además está dentro del alcance.
Nunca adivine qué hosts son CDE.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS), elija
el encargo y vaya a la tarjeta **Entregables** (clave de etiqueta `gui.card_deliverables`, ayuda
`deliverables`). En **Marcos en el informe** (`wiz.fw_title`, ayuda `frameworks`):

1. Marque los marcos que sigue el usuario. La lista muestra la versión de cada catálogo y cuántos
   controles puede probar un análisis.
2. Pulse **Guardar la selección de marcos** (`wiz.fw_save`). Esto solo escribe
   `reporting.frameworks` en el `scope.json` del encargo.
3. Genere el informe como siempre. Ahora tiene una sección de vista de carencias por cada marco
   elegido.

Si el usuario no guarda nada, el informe usa el valor por defecto de su perfil de organización
(`data/org-profiles.json`) o no muestra secciones de marcos.

**CLI.** Ejecute desde la carpeta `tools/` (es la raíz de importación de Python), o establezca
`PYTHONPATH=tools` desde la raíz del repositorio.

| Tarea | Comando |
|---|---|
| Informe con vistas de carencias de los marcos elegidos | `python -m axoltek.report.cli render <engagement> --frameworks ISO-27001-2022,SOC2-TSC,PCI-DSS-4.0.1` |
| Lo mismo, en otro idioma | añada `--lang de` (en, es, fr, de, it, pt, ja, ko, zh-Hans, zh-Hant) |
| También la vista para la junta directiva o el regulador | añada `--variant board` o `--variant regulator` |
| Mantenimiento: proponer correspondencias nuevas para revisar | `python -m axoltek.governance.suggest_mappings --framework PCI-DSS-4.0.1 --out review.csv --only-new` |

Las claves de `--frameworks` deben coincidir exactamente con un catálogo cargado (la tabla
anterior); cualquier otra se rechaza. `suggest_mappings` solo escribe un CSV de revisión con
candidatos encontrados a través del eje NIST CSF. Nunca edita `data/check-control-map.json`: una
persona revisa cada fila y edita el mapa a mano.

**Dónde quedan los resultados.** Las vistas de carencias están dentro de
`<engagement>/report/posture-report.html` y `.md` (y en cualquier archivo de versión). La elección
de marcos está en `scope.json`.

**Nivel.** Nivel 1. Solo lee archivos locales (catálogos, el mapa, el modelo del informe y los
resultados de las comprobaciones). Nunca toca la red ni un objetivo.

**Cómo comprobar el resultado.** Abra la sección de marcos del informe y confirme: está la etiqueta
«Indicador de alineación, no certificación»; los controles que un análisis no puede probar muestran
`not_assessable`; la cifra de cobertura lleva su etiqueta; y aparece una lista «Hallazgos no
asignados a ningún control del marco» si algún hallazgo no tiene correspondencia.

## Reglas

- La correspondencia es una orientación redactada por Axoltek. Dígalo siempre que los resultados
  vayan a un cliente, un auditor o una junta directiva.
- Nunca copie texto de una norma en un hallazgo, una correspondencia, un catálogo o una respuesta
  del chat, ni siquiera de una copia con licencia que tenga el usuario. Cite en su lugar el
  identificador del control.
- Trate *(reference to be verified)* con honestidad: dígale al usuario que el identificador aún
  puede cambiar.
- Para una opinión formal, remita al usuario a un auditor acreditado (un organismo de certificación
  ISO 27001, una firma de CPA para SOC 2, un QSA o un ASV para PCI DSS, o un abogado especializado en
  privacidad para las leyes de privacidad).
- Para entregar las evidencias a un auditor, use la skill `auditor-evidence-pack`.
- Para solicitudes de privacidad sobre los propios datos del encargo, use la skill
  `privacy-dsar-pii-retention`.

Más detalle: [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) y
[docs/COMPLIANCE-AND-CERTIFICATIONS.md](../../../../../docs/COMPLIANCE-AND-CERTIFICATIONS.md).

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
