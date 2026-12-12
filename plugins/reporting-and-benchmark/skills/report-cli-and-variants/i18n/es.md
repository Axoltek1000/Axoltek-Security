<!-- translation: lang=es source=plugins/reporting-and-benchmark/skills/report-cli-and-variants/SKILL.md source-sha256=c7dc16b27bc8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# CLI de informes y versiones por público (`report-cli-and-variants`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Cada ejecución de Axoltek termina con un informe, pero a menudo se necesita de nuevo: en otro
idioma, para otro lector, con otros marcos o después de que un analista haya cambiado un hallazgo.
Volver a generarlo es seguro y rápido porque solo lee la carpeta del encargo. Nunca contacta con un
objetivo, así que no necesita ningún nivel ni un permiso nuevo.

Use `posture-report-generator` para saber qué debe decir un buen informe. Use esta skill para saber
**cómo producir los archivos**.

## Qué puede generar

| Salida | Para qué sirve | Archivo en la carpeta del encargo |
|---|---|---|
| Informe de postura | El entregable completo: resumen ejecutivo, registro de riesgos, rutas de ataque, madurez, hoja de ruta, cobertura | `report/posture-report.html`, `report/posture-report.md` |
| Plan de remediación | Pasos en lenguaje sencillo por orden de prioridad (Nivel 1 guiado, Nivel 2 asistido, revisar antes de ejecutar) | `report/remediation-report.html` |
| Modelo de datos | Todas las cifras que muestra el informe, en JSON; otras herramientas lo leen | `report/report-model.json` |
| Versión `board` | Una página para la junta directiva: las pocas cosas que importan | `report/variant-board.html` |
| Versión `regulator` | Para un regulador o auditor; elige los marcos a partir de `reporting.jurisdictions` y `reporting.sectors` de `scope.json` | `report/variant-regulator.html` |
| Versión `insurer` | Respuestas a las preguntas habituales de los seguros de ciberriesgo | `report/variant-insurer.html` |
| Versión `itadmin` | Una lista de tareas para el lunes por la mañana del administrador de TI | `report/variant-itadmin.html`, `report/variant-itadmin.md` |
| Versión `auditor` | La portada HTML del paquete de evidencias para auditores | `report/variant-auditor.html` |

Todas las versiones se generan a partir del mismo modelo de datos, así que sus cifras siempre
coinciden con las del informe principal. La GUI ofrece las versiones para la junta directiva, el
regulador/auditor, la aseguradora y el administrador de TI; la portada `auditor` se genera desde la
línea de comandos.

## Idiomas

El texto del informe puede generarse en `en`, `es`, `fr`, `de`, `it`, `pt`, `ja`, `ko`, `zh-Hans`
y `zh-Hant`. Los títulos, etiquetas y avisos proceden del catálogo de textos revisado. Los
identificadores de control, las atribuciones de marcos, los comandos y los nombres de archivo se
mantienen en inglés. Por ahora, los títulos de los controles de los marcos son datos en inglés (los
títulos por idioma están previstos en los archivos de datos de controles), así que un informe
traducido puede mostrar un título de control en inglés junto a títulos traducidos; explique al
lector que es lo esperado.

## Enmascaramiento (quién puede ver nombres)

Salvo que `scope.json` establezca `reporting.credentialDisclosure` en `full`, los nombres de
cuenta, los nombres de redes Wi-Fi y los nombres de host encontrados durante el encargo se
sustituyen por tokens estables como `ACCT-01`, `SSID-01` y `HOST-01` en todos los archivos del
informe y en todas las versiones. El mapa de tokens se escribe en `assets/report-mask-map.json`,
fuera de `report/`, para que no se comparta por error. Consérvelo junto al evaluador. No cambie a
`full` solo para que un informe sea «más fácil de leer»; eso necesita la aprobación descrita en
`posture-report-generator`.

## Ejecútelo con Axoltek

- **GUI:**
  - El informe se genera automáticamente al final de una ejecución (`gui.btn_run`, «Ejecutar
    evaluación de seguridad»; ayuda `run.controls`) en el idioma elegido en el menú de idioma de
    la GUI.
  - Abra los archivos en la tarjeta `gui.card_deliverables` («04 · Entregables y centro ejecutivo»;
    ayuda `deliverables`).
  - Genere las versiones para lectores en la tarjeta «Defensa contra adversarios con IA»
    (`aad.title`), sección `aad.var_title` «Versiones del informe para distintos lectores» (ayuda
    `aad.variants`): marque `aad.var_board`, `aad.var_regulator`, `aad.var_insurer` o
    `aad.var_itadmin` y pulse `aad.var_build`. Antes hace falta un informe terminado.
  - Elija las vistas de carencias por marco en `wiz.fw_title` «Marcos en el informe» (ayuda
    `frameworks`) y vuelva a generar el informe.
- **CLI** (PowerShell, desde la raíz del repositorio, tras `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Full rebuild in Spanish, plus board and IT-admin versions
  python -m axoltek.report.cli render ./engagement --lang es --variant board,itadmin
  # Every version at once
  python -m axoltek.report.cli render ./engagement --variant all
  # Gap views for chosen frameworks (exact keys; an unknown key stops with exit code 2)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1
  # Rebuild without updating the finding lifecycle (safe for a quick look)
  python -m axoltek.report.cli render ./engagement --no-lifecycle-write
  # Facts only
  python -m axoltek.report.cli model ./engagement
  # The PowerShell wrapper used by the runner (adds the dry-run file names)
  ./tools/build-report.ps1 -EngagementDir ./engagement -Lang fr -Variant board
  ./tools/build-report.ps1 -EngagementDir ./engagement -DryRun
  ```

  `--demo-mode` (o `-DemoMode`) es solo para los datos de ejemplo incluidos; añade el aviso DEMO
  DATA. Nunca lo use en un encargo real.
- **Dónde quedan los resultados:** vea la tabla anterior. Un simulacro escribe solo
  `report/posture-report.dryrun.md` y `.dryrun.html` y nunca sustituye al informe real. Los detalles
  de los hallazgos (títulos, descripciones, pasos para corregirlos) quedan en inglés en todos los
  idiomas, y cada informe traducido lo indica cerca del principio; dígale al lector que es lo esperado.
- **Nivel:** no hace falta ninguno. Volver a generar solo lee la carpeta del encargo.
- **Cómo comprobarlo:**
  1. El comando muestra una línea por cada archivo que escribió; abra cada uno.
  2. El recuento de hallazgos del resumen ejecutivo es igual al del registro de riesgos de
     `report/report-model.json`.
  3. Busque en una copia compartida un nombre de host o de cuenta real del encargo; con el
     enmascaramiento activado solo debería encontrar tokens.
  4. Los dominios que la ejecución no probó indican «No evaluado»; las vistas de carencias indican
     «Indicador de alineación, no certificación».

## Reglas

- Vuelva a generar; no edite a mano. Si una cifra es incorrecta, corrija el archivo del hallazgo o
  el estado del analista y vuelva a generar, para que el modelo de datos y todas las versiones
  sigan coincidiendo.
- Comparta la versión más corta que responda a la pregunta del lector. La junta directiva no
  necesita nombres de host; el administrador de TI sí.
- Todo informe contiene detalles sensibles sobre la red. Nunca suba informes a git y nunca pegue su
  contenido en un chat con un servicio en la nube salvo que el usuario lo haya aceptado.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `aad.title` | AI-Adversary Defence | Defensa contra adversarios con IA |
| `aad.var_title` | Audience versions of the report | Versiones del informe para distintos lectores |
| `help.aad.variants.title` | Report versions for different readers | Versiones del informe para distintos lectores |
| `aad.var_board` | Board | Junta directiva |
| `aad.var_regulator` | Regulator / auditor | Regulador / auditor |
| `aad.var_insurer` | Insurer | Aseguradora |
| `aad.var_itadmin` | IT admin | Administrador de TI |
| `aad.var_build` | Build selected versions | Generar las versiones seleccionadas |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
<!-- labels:end -->
