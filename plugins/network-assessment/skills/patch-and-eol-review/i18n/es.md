<!-- translation: lang=es source=plugins/network-assessment/skills/patch-and-eol-review/SKILL.md source-sha256=ee3b94141c51 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisión de parches y fin de vida (EOL)

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Los sistemas sin parches y sin soporte son la debilidad que con más seguridad se explota en cualquier entorno: no porque sean sutiles, sino porque están por todas partes y son fáciles de encontrar. Esta skill convierte los datos de versiones en bruto en una imagen clara de qué está atrasado, qué ya no se puede corregir en absoluto y qué hay que remediar primero.

**Requisitos previos:** alcance superado, los objetivos figuran en `engagement/scope.md`, están disponibles los resultados de los análisis autenticados y el inventario de `asset-discovery`, y trabaja bajo `safety-ruleset` (esta revisión es de Nivel 1: análisis de solo lectura).

## Construya la imagen del estado de los parches

1. **Parta de los datos con credenciales.** Los análisis autenticados de `vulnerability-scanning` junto con el inventario de `asset-discovery` dan las versiones y niveles de parche realmente instalados, mucho más fiables que las suposiciones remotas.
2. **Compare lo actual con lo instalado.** Para cada sistema operativo y aplicación importante, compare la versión o nivel de parche instalado con la base de referencia actual con soporte. Agrupe por causa raíz: «falta la actualización acumulativa de este mes en 60 hosts» es un solo hallazgo con un recuento de afectados.

## Identifique lo que está en fin de vida o sin soporte

- **Sistemas operativos, software, firmware y dispositivos.** Señale todo lo que haya superado el fin de vida o el fin de soporte del fabricante: ya no recibe actualizaciones de seguridad, así que ningún parche cerrará nunca sus vulnerabilidades futuras. Incluya el equipamiento de red, los hipervisores y los dispositivos integrados u OT, que son fáciles de olvidar.
- **Distinga el fin de vida de un simple retraso.** Un sistema atrasado pero con soporte se puede parchear; un sistema en fin de vida necesita sustitución, aislamiento o una aceptación de riesgo documentada. La remediación es distinta, así que el hallazgo debe decir de cuál se trata.

## Mida la latencia y priorice

- **Latencia de parcheo frente al SLA.** Mida el tiempo hasta aplicar el parche frente al SLA de la organización y los plazos de Essential Eight. Una latencia sistémica es un hallazgo de proceso, distinto de cualquier parche concreto que falte.
- **Priorice por exposición y KEV.** Ordene por exposición real (expuesto a internet o segmentado) y por si el parche que falta corrige una CVE de CISA KEV o explotada activamente, no solo por CVSS. Un fallo explotado en un equipo en fin de vida y expuesto encabeza la lista.

## Confirmado frente a potencial, y actualidad de los datos

- **Diga cuán seguro es cada resultado.** Una versión leída de un banner de red es `potential`: el servicio puede estar corregido por una retroportación que el banner no muestra. Una versión leída iniciando sesión en el host es `likely (credentialed version)` o `confirmed (credentialed)`. Infórmelas así; nunca presente una coincidencia potencial como un parche que falta confirmado.
- **Los resultados con credenciales sustituyen a las suposiciones anteriores.** Cuando una comprobación con credenciales encuentra la misma CVE en el mismo host, el hallazgo potencial se integra en ella. Cuando los datos del fabricante muestran que la corrección está instalada, el hallazgo potencial se elimina y se enumera en «Ruled out by credentialed check». Los hosts en los que no se pudo iniciar sesión conservan sus hallazgos potenciales, con una nota que explica por qué.
- **El fin de vida necesita versiones con credenciales.** Axoltek solo genera hallazgos de fin de vida para los hosts en los que inició sesión (a partir de los datos de endoflife.date). Los hosts sin autenticación nunca se marcan como en fin de vida.
- **Compruebe primero la actualidad de los datos.** Las conclusiones sobre parches y fin de vida solo están tan al día como los datos de vulnerabilidades descargados (MSRC para Windows, OSV para distribuciones Linux, endoflife.date). Si faltan datos o son antiguos, dígalo en el informe en lugar de afirmar que el entorno está al día.

## Registre los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (recuentos de afectados enmascarados), evidencia (referencia del análisis, versión, fecha de fin de vida), impacto en el negocio, remediación (actualización concreta, ruta de actualización, sustitución o aislamiento) y referencias de marcos (corresponde a la madurez de Essential Eight «Patch Operating Systems» y «Patch Applications», CIS Control 7 «Continuous Vulnerability Management», parches de NZISM, NIST CSF Identify y Protect). Tome los datos de entrada de `asset-discovery` y `vulnerability-scanning`; puntúe con `risk-scoring`; coordine la secuencia mediante `engagement-orchestrator`.

## Salvaguardas

- Esta revisión es un análisis de solo lectura de datos ya recopilados (Nivel 1); no aplica parches, no cambia ni reinicia nada. La remediación corresponde al proceso de cambios de la organización.
- No confíe solo en los banners de versión remotos para declarar un fin de vida cuando existan datos con credenciales: confírmelo antes de declarar que un sistema no tiene soporte.
- Trate el detalle de fin de vida y de parches que faltan (que nombra hosts débiles concretos) según `safety-ruleset`; registre la ejecución del análisis en `activity-log.md`.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. **Este equipo.** En **Estado de parches y actualizaciones** (clave de etiqueta `gui.patch_title`, ayuda `patch`) pulse **Comprobar mi estado de parches ahora** (`gui.patch_check`). Lee el nivel de parches de este equipo y las actualizaciones pendientes. Solo lectura: no se instala nada.
2. **Otros equipos (Nivel 2).** Use **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`, ayuda `cred.wizard`); consulte `credentialed-host-collection`. Los hosts Windows indican su compilación, su última actualización y las actualizaciones pendientes; los hosts Linux indican las versiones de sus paquetes.
3. **Datos de vulnerabilidades.** En el paso 5 de ese asistente, **Datos de vulnerabilidades en este equipo** (`wiz.cw_vuln_title`, ayuda `vulndata`) muestra la antigüedad de los datos de MSRC, OSV y endoflife.date. **Descargar los datos de vulnerabilidades más recientes** (`wiz.cw_vuln_download`) los actualiza; **Comprobar de nuevo** (`wiz.cw_vuln_refresh`) vuelve a leer el estado. Consulte `vulnerability-content-and-correlation`.
4. **Volver a comprobar sin contactar con los hosts.** En **Resultados con credenciales** (`wiz.cw_res_title`, ayuda `cred.results`), **Volver a comprobar con datos recientes** (`wiz.cw_rematch_btn`) vuelve a ejecutar la correlación sin conexión y el informe.

**CLI.** Ejecute desde la raíz del repositorio; los módulos `python -m` se ejecutan desde la carpeta `tools`.

| Tarea | Comando |
|---|---|
| Estado de parches de este equipo | `python -m axoltek.patch.os_patch --engagement ../engagement` (opcional `--now YYYY-MM-DD`) |
| Descargar los datos de vulnerabilidades (red, solo fuentes públicas) | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| Mostrar la actualidad de los datos (sin red) | `python -m axoltek.intel.vuln_content_sync --status` |
| Comprobación de fin de vida (sin conexión) | `python -m axoltek.intel.eol ../engagement` (añada `--sync` para descargar antes los datos de endoflife.date) |
| Volver a ejecutar toda la correlación sin conexión y el informe | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**Dónde queda la salida (carpeta del encargo).**

- `assets/patch-posture.json` y `findings/F-PATCH-*.md`: este equipo.
- `assets/remote-patch-results.json` y `findings/f-patch-remote-*.md`: hosts Windows alcanzados mediante WinRM (check ids `credentialed-os-patch-age`, `credentialed-pending-updates`).
- `findings/f-eol-*.md`: fin del soporte del fabricante (check id `credentialed-eol`).
- `assets/host-vuln-status.json` y `findings/f-vuln-cred-*.md`: correcciones que faltan por host.
- Los datos descargados se quedan en `data/intel-cache/` en este equipo, fuera del encargo, y nunca se distribuyen.

**Nivel.** Leer este equipo y analizar los datos recopilados son de Nivel 1. Iniciar sesión en otros hosts es de Nivel 2 y requiere un registro de autorización por escrito. Nunca pida al usuario que escriba en el chat una contraseña o una clave; la GUI recoge los datos de inicio de sesión para una sola ejecución.

**Cómo verificarlo.** Cada hallazgo tiene una línea `confidence`: compruebe que los hallazgos potenciales no se describen como confirmados. Ejecute `python -m axoltek.intel.vuln_content_sync --status` y cite las fechas `as_of` en el informe. La lista «Ruled out by credentialed check» del informe explica cada hallazgo potencial que ha desaparecido.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Estado de parches y actualizaciones |
| `help.patch.title` | Patch & Update Status | Estado de parches y actualizaciones |
| `gui.patch_check` | Check my patch status now | Comprobar mi estado de parches ahora |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `help.cred.wizard.title` | Look inside your computers | Revisar el interior de sus equipos |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Datos de vulnerabilidades en este equipo |
| `help.vulndata.title` | Vulnerability data | Datos de vulnerabilidades |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | Descargar los datos de vulnerabilidades más recientes |
| `wiz.cw_vuln_refresh` | Check again | Comprobar de nuevo |
| `wiz.cw_res_title` | Credentialed results | Resultados con credenciales |
| `help.cred.results.title` | Credentialed results | Resultados con credenciales |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Volver a comprobar con datos recientes |
<!-- labels:end -->
