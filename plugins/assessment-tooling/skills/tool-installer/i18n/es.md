<!-- translation: lang=es source=plugins/assessment-tooling/skills/tool-installer/SKILL.md source-sha256=c18f91d172a1 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Instalador de herramientas

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Las skills del manual nombran herramientas concretas; esta skill las instala en el equipo del evaluador de forma reproducible. Se basa en datos: `tools/tools.json` es el único inventario, y los scripts de instalación lo leen para que la lista de herramientas y la lógica de instalación nunca se desincronicen.

**Instale herramientas solo en un equipo que controle el usuario y que esté autorizado a usar para evaluaciones.** Instalar herramientas de seguridad en un dispositivo corporativo puede requerir aprobación por sí mismo y puede disparar el EDR: confírmelo antes de ejecutar y prefiera una estación de trabajo dedicada a evaluaciones.

## Qué se instala automáticamente y qué no

- **Instalables automáticamente:** todas las herramientas marcadas `cost: free` (de código abierto o gratuitas) que tengan un método de paquete disponible para el sistema operativo.
- **Nunca se instalan automáticamente:** las herramientas comerciales o freeware con condiciones (Nessus, Qualys, Rapid7, Burp Pro, PingCastle, Purple Knight). En su lugar, el instalador muestra indicaciones y la URL; el usuario las obtiene por su cuenta con la licencia adecuada.

## Cómo ejecutarlo

Siempre **primero listar, después simular (dry-run) y luego instalar**, una categoría cada vez.

**Windows (PowerShell):**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # see everything
./install.ps1 -Category core -DryRun       # preview exact commands
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # preview the full set
```

**Linux / macOS (bash, necesita jq):**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

El instalador detecta automáticamente los gestores de paquetes (winget/scoop/choco/pipx/módulos de PowerShell/go en Windows; apt/brew/pipx/snap en Linux/macOS) y elige el primero disponible. Si no hay ninguno, le indica al usuario que instale uno (scoop o chocolatey en Windows) y vuelva a ejecutarlo; nunca termina en silencio sin hacer nada.

## Categorías (coinciden con las líneas de trabajo de la evaluación)

`core` (nmap + base) · `recon` · `vuln` · `web` · `cloud` · `container` · `identity` · `wireless` · `cred` · `phishing` · `emulation` · `detection` · `hardening` · `secrets` · `supplychain` · `dfir`. Use `all` para el conjunto gratuito completo.

Instale solo las categorías que el alcance del encargo necesite de verdad: no ponga herramientas de descifrado de credenciales ni de phishing en un equipo que no las vaya a usar.

## Salvaguardas

- **Simulación (dry-run) de forma predeterminada** cuando tenga dudas. Muestre al usuario los comandos antes de ejecutar cualquier instalación; las instalaciones cambian su sistema.
- Algunas herramientas son de **Nivel 2** por naturaleza (Hashcat, Gophish, CALDERA, aircrack-ng); instalarlas está bien, pero *usarlas* contra el entorno sigue estando controlado por `safety-ruleset` y requiere aprobación.
- Verifique los ID de paquete y las firmas de todo lo sensible; el manifiesto marca con una nota las entradas que requieren descarga manual (BloodHound, Gophish, Velociraptor): descárguelas de la versión oficial y compruebe las firmas.
- Mantenga `tools.json` como fuente de verdad: para añadir o corregir una herramienta, edite el manifiesto, no los scripts.
- Las entradas pip / pipx sin versión fijada (y las de módulos de PowerShell en Windows) se rechazan a menos que el operador pase `-AllowUnpinned` (`--allow-unpinned` en Linux/macOS), lo que acepta «la versión más reciente del registro público». Sugiéralo solo cuando el usuario entienda esa contrapartida.

## Las comprobaciones con credenciales no necesitan herramientas adicionales

Las comprobaciones de host con credenciales (iniciar sesión en equipos Windows o Linux para leer su inventario y sus ajustes) no usan agentes y emplean clientes que ya están en el equipo del evaluador, no nada de `tools.json`:

- **Objetivos Windows:** el cliente integrado de Windows PowerShell / WinRM.
- **Objetivos Linux:** el cliente OpenSSH del sistema, versión 8.0 o posterior. En Windows lo proporciona la característica opcional integrada `OpenSSH`. Si falta, el asistente de credenciales lo indica con palabras sencillas y muestra cómo añadirlo.

Nunca instale un asistente de contraseñas para «facilitar SSH» y nunca pida al usuario que escriba o pegue una contraseña en el chat. Los datos de inicio de sesión los introduce el usuario únicamente en el asistente de la GUI. Esa recopilación es de Nivel 2 y corresponde a las skills `credentialed-host-collection` y `safety-ruleset`, no a esta.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS) y vaya a la tarjeta **Herramientas de seguridad** (clave de etiqueta `gui.card_tools`, ayuda `tools`).

1. Pulse **Actualizar estado** (`gui.tools_refresh`) para ver qué herramientas están instaladas.
2. **Instalar** solo aparece cuando este equipo puede instalar realmente esa herramienta. Muestra el comando exacto y el gestor de paquetes, y pide confirmación antes de ejecutar nada.
3. Cada herramienta tiene un botón **i** con los pasos manuales para este sistema operativo. Las herramientas de pago solo enlazan a su sitio oficial.
4. Las herramientas marcadas como «solo uso autorizado» son herramientas de ataque de Nivel 2. Instálelas solo para encargos que el usuario esté autorizado a realizar.

La tarjeta **Verificación previa del entorno auditado** (`gui.card_preflight`, ayuda `preflight`) muestra de un vistazo si el conjunto básico de herramientas está listo.

**CLI.**

| Tarea | Comando |
|---|---|
| Listar el inventario | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| Previsualizar una categoría | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| Instalar una herramienta por su id | `./tools/install.ps1 -Tool nuclei -DryRun` y después sin `-DryRun` / `./tools/install.sh --tool nuclei --dry-run` |
| Usar otra carpeta de herramientas | `-ToolsHome <folder>` / `--tools-home <folder>` (debe estar fuera del repositorio) |
| Instalaciones con apt / snap en Linux | añada `--allow-sudo`; sin esa opción el comando solo se muestra como indicación |
| Comprobación de preparación de solo lectura | `./tools/check-prereqs.ps1` (no cambia nada) |
| Instalar las herramientas gratuitas que falten durante una ejecución guiada | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| Buscar actualizaciones de herramientas y plantillas | `./tools/Update-Utilities.ps1 -Check` y después `-UpdateTemplates` o `-UpgradeTool <name>` |

Los datos de vulnerabilidades (MSRC, OSV, endoflife.date) no son una instalación de herramientas. Se actualizan desde el paso «Review & run» del asistente de credenciales o con `./tools/Update-Utilities.ps1 -UpdateVulnContent`; consulte la skill `vulnerability-content-and-correlation`.

**Dónde queda todo.** Las instalaciones cambian este equipo, no la carpeta del encargo. Las instalaciones con gestores de paquetes van donde las pone cada gestor. Los clones de git fijados y las descargas de versiones verificadas van a `~/.axoltek-tools` (los binarios de las versiones en `~/.axoltek-tools/bin`, que los lanzadores añaden a `PATH`). No se escribe nada dentro del repositorio.

**Nivel.** Instalar no es una acción de evaluación y no toca ningún objetivo, así que no tiene un control de nivel propio, pero cambia el sistema del usuario: muestre siempre la simulación y obtenga antes un «sí». *Usar* una herramienta de Nivel 2 (Hashcat, Gophish, CALDERA, aircrack-ng) contra el entorno sigue estando controlado por `safety-ruleset`.

**Cómo verificarlo.** Pulse **Actualizar estado** en la tarjeta Herramientas de seguridad (la herramienta aparece como «installed»), o vuelva a ejecutar `./tools/install.ps1 -List` o `./tools/check-prereqs.ps1`. En Windows, abra un terminal nuevo para que se aplique el `PATH` actualizado. En el modo de lista o de categoría, ambos instaladores terminan con código 1 si alguna instalación falló. Con `-Tool` / `--tool` muestran una línea `AXOLTEK_RESULT {json}` y terminan con 0 (instalada o simulación), 1 (fallo), 2 (hacen falta pasos manuales, no se instaló nada) o 3 (rechazada, por ejemplo por no tener versión fijada). Trate cualquier código distinto de cero como «no instalada» y dígale al usuario con claridad qué herramienta y por qué, en lugar de decir que la configuración está completa. Un código 0 de una simulación también significa que todavía no se ha instalado nada; compruebe el campo `status` de la línea de resultado.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tools` | Security Tools | Herramientas de seguridad |
| `help.tools.title` | Security Tools | Herramientas de seguridad |
| `gui.tools_refresh` | Refresh status | Actualizar estado |
| `gui.card_preflight` | Audited Environment Pre-Flight | Verificación previa del entorno auditado |
| `help.preflight.title` | Environment pre-flight | Verificación previa del entorno |
<!-- labels:end -->
