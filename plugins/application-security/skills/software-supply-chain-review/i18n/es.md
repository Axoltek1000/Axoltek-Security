<!-- translation: lang=es source=plugins/application-security/skills/software-supply-chain-review/SKILL.md source-sha256=1386717a8f78 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Revisión de la cadena de suministro de software

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

La mayor parte del código que ejecuta la organización lo escribió otra persona. Log4Shell demostró cómo una sola dependencia transitiva enterrada se convierte en un riesgo sistémico para todos los servicios que la incorporan. Esta skill inventaría de qué dependen realmente las aplicaciones de la organización, compara esos componentes con las vulnerabilidades conocidas y revisa cómo se construye el software, para encontrar una dependencia comprometida o sin parches antes de que alguien la explote. Es un análisis de solo lectura.

**Requisitos previos:** alcance superado, los repositorios/artefactos/sistemas de compilación dentro del alcance listados en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. Generar SBOM, cotejar CVE y revisar la configuración de las canalizaciones son tareas de solo lectura y de Nivel 1. Aquí no hay ningún paso intrusivo; cualquier cosa que modifique una compilación o explote un componente queda fuera del alcance de esta skill (Nivel 2/3 en otras skills).

## Crear el inventario

1. **Genere un SBOM.** Produzca una lista de materiales CycloneDX o SPDX por aplicación/imagen para tener la lista completa de componentes, directos y transitivos, con versiones y licencias. No se puede evaluar lo que no se ha inventariado.
2. **Coteje las vulnerabilidades conocidas.** Compare el SBOM con bases de datos de vulnerabilidades para sacar a la luz los componentes con CVE publicados. Priorice según CISA KEV, la alcanzabilidad y la exposición, no según la puntuación CVSS sin más.
3. **Siga la profundidad transitiva.** La dependencia más arriesgada suele ser una que los desarrolladores nunca eligieron directamente. Trace el árbol de dependencias para que un componente del tipo de Log4j incorporado tres niveles más abajo sea visible y se pueda atribuir.
4. **Señale los componentes poco saludables.** Los paquetes obsoletos, sin mantenimiento, abandonados o con un único mantenedor, y los nombres parecidos a typosquatting, son un riesgo para la cadena de suministro aunque no tengan un CVE actual.

## Revisar la integridad de la compilación y de las canalizaciones

A nivel de revisión, evalúe la procedencia frente a SLSA: ¿hay un proceso de compilación verificable?, ¿los artefactos los produce una canalización de confianza y resistente a manipulaciones?, ¿las dependencias están fijadas y se comprueba su integridad?, ¿se puede rastrear cada artefacto hasta su origen? Anote el nivel SLSA actual y lo que falta para el siguiente.

## Herramientas (las ejecuta el equipo, a modo ilustrativo)

Syft (genera SBOM CycloneDX/SPDX), Grype y OWASP Dependency-Check (cotejan componentes con vulnerabilidades conocidas), Trivy (SBOM + vulnerabilidades + configuración) y OWASP Dependency-Track (supervisión continua de SBOM). Registre herramienta + versión + fecha de la fuente de avisos. Todo de solo lectura.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué (componente + versión), dónde (qué aplicación/imagen/servicio, directa o transitiva), evidencia (ID de CVE y ruta del SBOM, o estado de mantenimiento), impacto en el negocio, remediación (actualizar a la versión corregida, sustituir el paquete abandonado, fijar y verificar) y referencias de marcos: niveles de compilación SLSA, guía de elementos mínimos de SBOM de NTIA/EO 14028, CIS Controls v8 (16 seguridad del software de aplicaciones, 2 inventario de activos de software), NZISM, NIST CSF 2.0. Elimine duplicados por causa raíz; un componente vulnerable en 12 servicios es un solo hallazgo con un recuento de afectados.

## Salvaguardas

- Solo análisis de solo lectura: inventariar y evaluar; nunca modifique una compilación ni actualice en el sitio para «demostrar» una corrección.
- Los SBOM enumeran componentes; trate cualquier secreto incrustado que encuentre como un asunto de `secrets-and-exposure-scanning` y enmascárelo.
- Registre los artefactos analizados en `activity-log.md`. Tome el alcance de `asset-discovery`, coordine los problemas de imágenes/tiempo de ejecución con `container-and-kubernetes-security`, puntúe con `risk-scoring`, informe a `engagement-orchestrator` e instale herramientas con `tool-installer`.

## Ejecútelo con Axoltek

**Nivel:** Nivel 1. OSV-Scanner y Trivy se ejecutan a través del guard contra carpetas e imágenes locales dentro del alcance; no se envía nada a ningún sistema de compilación. La generación de SBOM con Syft, el cotejo con Grype y Dependency-Track son **solo metodología**: Axoltek los muestra en la tarjeta «Herramientas de seguridad», pero no los ejecuta ni analiza su salida. La revisión de procedencia SLSA es solo metodología.

**Ruta en la GUI:** todavía no hay una tarjeta específica. La tarjeta «Herramientas de seguridad» (`gui.card_tools`, ayuda `tools`) muestra si OSV-Scanner, Trivy, Syft y Grype están instalados. Ejecute los análisis con la CLI siguiente y explique al usuario que, por ahora, esta parte solo funciona desde la línea de comandos.

**CLI:** indique las carpetas en `inScopePaths` de `scope.json` (y las imágenes en `inScopeImages`) y después:
- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (o `-ToolArgs image`, o `-ToolArgs sbom` para un archivo SBOM existente).

**Dónde quedan los resultados:** el JSON en `evidence/defensive/osv-scanner/` y `evidence/defensive/trivy/`; los hallazgos en `findings/`; el informe en `report/posture-report.html`. Después de añadir evidencias, regenere los hallazgos y el informe: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` y luego `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre los resultados de herramientas ejecutadas por el guard (limitación conocida).** El guard guarda el JSON de cada herramienta en `evidence/defensive/<tool>/`, pero `tools/ConvertTo-Findings.ps1` actualmente solo lee el JSON de herramientas de la raíz de `evidence/`, y solo cuando el nombre del archivo contiene el nombre de la herramienta (por ejemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Hasta que se corrija, copie el archivo un nivel más arriba, mantenga el nombre de la herramienta en su nombre y después regenere los hallazgos y el informe. Dígale al usuario que lo ha hecho; no lo oculte. Copie, no mueva. El original en `evidence/defensive/<tool>/` sigue siendo la evidencia registrada en el manifiesto. Anote la copia, con su SHA-256 (`Get-FileHash`), en `activity-log.md`.

**Cómo comprobarlo:** OSV-Scanner genera un hallazgo por aviso (los 30 más graves por archivo); Trivy convierte las vulnerabilidades Critical y High en hallazgos y enumera el resto como nota de cobertura. Ambos empiezan como `candidate`, porque cotejan versiones declaradas, no código alcanzable. No los confunda con las comprobaciones de host con inicio de sesión de Axoltek, que sí pueden marcar como confirmada una actualización del sistema operativo que falta (consulte `vulnerability-content-and-correlation` en network-assessment). Los hallazgos de dependencias de esta skill nunca son «confirmados» por sí solos.

Para relacionar los hallazgos con ISO 27001, SOC 2, PCI DSS o una ley de privacidad, use «Marcos en el informe» (`wiz.fw_title`, ayuda `frameworks`) en la tarjeta «04 · Entregables y centro ejecutivo» (`gui.card_deliverables`, ayuda `deliverables`). Para un auditor, genere el «Paquete de evidencias para auditores» (`wiz.pack_title`, ayuda `auditorpack`) o ejecute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` desde la carpeta `tools`. La correspondencia es orientativa; nunca la describa como certificación ni como cumplimiento normativo.

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tools` | Security Tools | Herramientas de seguridad |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
