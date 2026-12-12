<!-- translation: lang=es source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Inteligencia de amenazas y priorización de vulnerabilidades (`threat-intel-and-vuln-prioritisation`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Una puntuación base de CVSS indica lo grave que podría ser un fallo en teoría; no dice nada sobre si
alguien lo está explotando. Esta skill enriquece los hallazgos del parque con inteligencia de
amenazas (si se sabe que se explota y la probabilidad de explotación) para que el organismo parchee
primero lo que importa en lugar de perseguir puntuaciones CVSS altas que ningún atacante usa.

**Requisitos previos:** el alcance está aprobado y los hallazgos de `vulnerability-scanning` y
`patch-and-eol-review` están disponibles en `engagement/findings/`. Es un análisis de solo lectura
de datos ya recopilados (Tier 1) bajo `safety-ruleset`.

## Enriquezca los hallazgos

1. **Primero CISA KEV.** Todo lo que figura en el catálogo de vulnerabilidades explotadas conocidas
   (Known Exploited Vulnerabilities) se está explotando activamente: parchéelo primero,
   independientemente de su CVSS.
2. **Añada EPSS.** El sistema EPSS de FIRST da la probabilidad de que una CVE se explote a corto
   plazo; úselo para ordenar el resto de casos que (todavía) no están en KEV.
3. **Datos de corrección del fabricante antes que las estimaciones de NVD.** Cuando los hosts se
   leyeron con credenciales, use los datos de corrección del propio fabricante: Microsoft Security
   Response Center (MSRC) para Windows, los avisos de distribución de OSV.dev para paquetes de
   Linux (nunca NVD para paquetes de Linux: las distribuciones retroportan correcciones, así que los
   rangos de versiones de NVD dan falsos positivos) y endoflife.date para los productos que ya no
   reciben correcciones.
4. **Intercambio de inteligencia opcional.** MISP puede ingerir y correlacionar IOC e inteligencia
   comunitaria cuando el organismo participa en una comunidad de intercambio. Las herramientas son
   gestionadas por el equipo y meramente ilustrativas.

## Valore la certeza de cada hallazgo

Priorice según la solidez de la evidencia además de la explotación. Axoltek etiqueta cada hallazgo
de CVE con su nivel de confianza:

- **confirmed (credentialed)** (confirmado, con credenciales): la versión instalada se leyó en el
  host y los datos del fabricante indican que es vulnerable. Actúe primero sobre estos.
- **likely (credentialed version)** (probable, versión con credenciales): la versión se leyó en el
  host, pero la correspondencia es menos exacta (por ejemplo, una instalación por usuario o una
  asignación de producto aproximada).
- **potential (version-based)** (potencial, por versión): deducido solo de un banner de red. Nunca
  lo llame confirmado. Una lectura posterior con credenciales lo confirma (se fusiona en un único
  hallazgo), lo descarta (aparece en el apéndice de descartados del informe; no se borra) o lo deja
  sin resolver.

Una CVE de KEV que solo es «potencial» sigue siendo urgente de *comprobar*, pero la acción es
«confirmar en el host», no «este host está comprometido».

## Decida con una lógica de tipo SSVC

Combine tres ejes en una decisión, no en un único número:

- **Explotación**: activa (KEV) / EPSS alto / no observada.
- **Exposición**: expuesto a internet, segmentado o solo interno.
- **Impacto en el negocio**: criticidad del sistema y de los datos afectados.

Asigne la combinación a **actuar ya / programar / aplazar**. Un fallo con explotación conocida en un
sistema crítico expuesto es de actuación inmediata aunque su CVSS sea moderado; un problema con CVSS
alto en un host aislado, de poco valor y con un EPSS casi nulo puede programarse o aplazarse.

## Registre los hallazgos

Escriba el enriquecimiento en `engagement/findings/` con el esquema de `risk-scoring`: añada a cada
hallazgo afectado el estado KEV, el percentil EPSS, la decisión de tipo SSVC y el razonamiento, y
ajuste la gravedad en consecuencia. Referencias de marcos: CISA KEV, FIRST EPSS, SSVC, NIST CSF
Identify, CIS Control 7 «Continuous Vulnerability Management». Esta skill complementa y alimenta
expresamente a `risk-scoring`: cambia gravedades y el orden de actuación, no crea un conjunto de
hallazgos aparte. Ordene con `engagement-orchestrator`.

## Salvaguardas

- Es solo un análisis de hallazgos existentes (Tier 1); no analiza, sondea ni explota nada para
  confirmar la explotabilidad.
- La inteligencia de amenazas envejece rápido: registre la fecha de la instantánea de KEV/EPSS para
  que un enriquecimiento antiguo nunca se tome por actual. La inteligencia de más de 7 días no debe
  describirse como actual.
- La existencia de una prueba de concepto pública nunca eleva por sí sola la prioridad ni acorta un
  plazo; base la decisión en KEV, EPSS, la exposición y el impacto.
- Trate como información sensible qué sistemas concretos tienen fallos explotados; manéjela según
  `safety-ruleset` y registre el análisis en `activity-log.md`.

## Ejecútelo con Axoltek

Casi todo ocurre automáticamente: cada generación del informe enriquece cada hallazgo de CVE con el
estado de CISA KEV, la puntuación EPSS y una decisión de tipo SSVC a partir de la caché de
inteligencia sin conexión (`data/intel-cache/`). Su tarea es mantener los datos actualizados y leer
el resultado con honestidad.

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. Revise la etiqueta **INTEL** de la tarjeta **«Defensa contra adversarios con IA»** (`aad.title`,
   ayuda `aad`). FRESH = menos de 24 horas, STALE = hasta 7 días, NOT CURRENT = más antigua.
   Cuando no sea FRESH, actualice antes de fiarse de la clasificación.
2. En el asistente de comprobaciones con credenciales, el paso 5 muestra **Vulnerability data on
   this computer** (`wiz.cw_vuln_title`, ayuda `vulndata`). **Download the latest vulnerability
   data** (`wiz.cw_vuln_download`) descarga los datos públicos de MSRC, OSV y endoflife.date. Solo
   se descargan datos públicos; no se envía nada sobre la red.
3. Tras una descarga, pulse **Volver a comprobar con datos recientes** (`wiz.cw_rematch_btn`) en
   **Resultados con credenciales** (ayuda `cred.results`). Vuelve a comparar sin conexión y sin un nuevo
   inicio de sesión.
4. Abra el informe desde **«04 · Entregables y centro ejecutivo»** (`gui.card_deliverables`, ayuda
    `deliverables`). Los hallazgos muestran KEV, EPSS, la decisión SSVC y la insignia de
   confianza.

Todavía no hay botón en la GUI para la vía rápida KEV ni para las fuentes de avisos
gubernamentales; use la CLI siguiente.

**CLI.** Ejecute desde la raíz del repositorio. Antes de los comandos `python -m axoltek...`,
defina `$env:PYTHONPATH='tools'` en PowerShell o `PYTHONPATH=tools` en bash.

| Tarea | Comando |
|---|---|
| Actualizar KEV, la lista de salida de Tor y abuse.ch Feodo | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Actualizar EPSS y el índice de productos de NVD | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| Actualizar MSRC, OSV y endoflife.date | `./tools/Update-Utilities.ps1 -UpdateVulnContent` o `python -m axoltek.intel.vuln_content_sync` |
| Mostrar la actualidad de los datos de vulnerabilidades (sin red) | `python -m axoltek.intel.vuln_content_sync --status` |
| Volver a comparar un encargo sin conexión | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Lista de emergencia KEV con plazos (sin conexión) | `python -m axoltek.intel.kev_fastlane <eng>`; añada `--delta-only` para las CVE añadidas desde la última instantánea de KEV |
| Descargar avisos gubernamentales y compararlos con el inventario | `python -m axoltek.intel.advisories --update` y después `python -m axoltek.intel.advisories --engagement <eng>` |
| Regenerar el informe con el nuevo enriquecimiento | `python -m axoltek.report.cli render <eng>` |

Las descargas son explícitas y necesitan acceso a internet. Las comparaciones y la generación de
informes se hacen sin conexión.

**Dónde se guardan los resultados.** Cachés de fuentes: `data/intel-cache/` (solo en tiempo de
ejecución, nunca se distribuyen; actualidad en `data/intel-cache/manifest.json`). Por encargo:
`<eng>/assets/host-vuln-status.json` (estado por host y por CVE), `<eng>/findings/f-vuln-cred-*.md`
(con credenciales), `<eng>/findings/f-vuln-*.md` (potenciales, por banner),
`<eng>/findings/f-eol-*.md` (fin de vida), `<eng>/intel/kev-emergency.json` y
`<eng>/intel/kev-version-checks.json` (vía rápida), `<eng>/intel/advisory-matches.json` (avisos).
La vista enriquecida está en `<eng>/report/`.

**Nivel.** Tier 1. Descargar fuentes públicas no toca ningún objetivo; toda la comparación es
local.

**Cómo verificar.** `vuln_content_sync --status` y la etiqueta INTEL indican la antigüedad de cada
fuente. La vía rápida muestra `KEV emergency items: N`; cada elemento tiene un plazo en horas (24 h
para KEV vinculadas a ransomware, 48 h para activos expuestos a internet y 7 días para internos, de
forma predeterminada). En el informe, compruebe que los hallazgos de KEV llevan la marca KEV y que
los hallazgos «potenciales» no se describen como confirmados. Si falta una fuente, indique que la
comprobación relacionada no se evaluó.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Defensa contra adversarios con IA |
| `help.aad.title` | AI-Adversary Defence | Defensa contra adversarios con IA |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Datos de vulnerabilidades en este equipo |
| `help.vulndata.title` | Vulnerability data | Datos de vulnerabilidades |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Descargar los datos de vulnerabilidades más recientes |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Volver a comprobar con datos recientes |
| `help.cred.results.title` | Credentialed results | Resultados con credenciales |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
<!-- labels:end -->
