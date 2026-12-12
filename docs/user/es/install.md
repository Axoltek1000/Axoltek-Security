<!-- translation: lang=es source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Instalación

Se "instalan" dos cosas: las **skills del manual de seguridad (playbook)** (en Claude Code) y las
**herramientas de evaluación** (en el equipo del operador). Puede usar cualquiera de ellas sin la
otra, pero juntas ofrecen la experiencia completa.

## Uso normal: el instalador y la aplicación

Instale Axoltek con su instalador, o haga doble clic en `easy-gui.bat` (Windows) o inicie `./easy-gui.sh` (macOS, Linux) en la carpeta de Axoltek. En la aplicación, la tarjeta **Herramientas de seguridad** instala las herramientas de escaneo con **Instalar** y muestra los pasos de cada herramienta en su botón **i**, y el paso 5 del asistente de comprobaciones con credenciales descarga los datos de vulnerabilidades. Las secciones marcadas como «Avanzado» más abajo sirven para instalar y comprobar desde una consola.

La sala de crisis, las nueve comprobaciones de aviso y la propia comprobación de seguridad de Axoltek no
necesitan nada más: forman parte de la aplicación (pestaña **Consola de defensa**). El **Ayudante de IA** opcional
necesita un servidor de modelos local (Ollama) y un modelo; la tarjeta **Ayudante de IA** de la aplicación muestra el
tamaño de modelo adecuado para este equipo y su política de IA, y lo instala con su confirmación. Sin modelo, todo
sigue funcionando con los textos integrados en lenguaje sencillo. Un teléfono o una tableta se une a la sala de crisis
por la misma red local a través del servicio de alertas (consulte [Servicio de alertas y aprobaciones por teléfono](../../GUIDE.md#alert-service-and-phone-approvals)
en la guía completa); no se instala ninguna aplicación en el teléfono.

## Avanzado: Requisitos previos <!-- advanced -->

- **Claude Code** (CLI, aplicación de escritorio o IDE) para usar las skills.
- **Windows PowerShell 5.1+** (se recomienda 7+), el shell principal de los scripts.
  Si trabaja en Linux/macOS, puede usar los equivalentes `.sh` (necesitan `jq`). Si Windows indica
  "running scripts is disabled on this system" (la ejecución de scripts está deshabilitada), ejecute
  `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` una vez (o inicie un script con
  `powershell -ExecutionPolicy Bypass -File <script>`) y aplique `Unblock-File` a los
  scripts si el repositorio procede de un ZIP descargado.
- **Python 3.11+** (probado con 3.11, 3.12 y 3.13) para la GUI web (`easy-gui`) y el motor de
  informes. El lanzador de la GUI arranca con Python 3.8+, pero el motor de informes no se ha probado
  con versiones anteriores a 3.11. En Windows, instálelo desde
  python.org o con `winget install Python.Python.3.12`; el alias `python` de Microsoft Store
  no es suficiente.
- Un **gestor de paquetes** para instalar herramientas automáticamente: winget (Win11), scoop o
  chocolatey; pip/git para algunas herramientas.
- **Paquetes de Python** para el motor de informes y los paneles de confianza e inteligencia de la GUI (jinja2,
  jsonschema, cryptography; con hashes fijados). Instálelos una vez, idealmente en un entorno virtual:

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  Los lanzadores (`easy-gui`, `check-prereqs`) usan el Python del entorno virtual activado
  cuando hay uno activo, de modo que la GUI se ejecuta con el intérprete en el que instaló los paquetes.
- Ejecute `tools\check-prereqs.ps1` para ver qué está presente y qué falta (también indica
  si se pueden importar los paquetes de Python anteriores).

### Opcional: comprobaciones con credenciales (leer dentro de sus equipos)

Solo es necesario si quiere que Axoltek inicie sesión en los equipos y lea el software instalado, las actualizaciones y la
configuración (Nivel 2 o superior, con un registro de autorización por escrito). No se instala nada adicional en los
equipos que se comprueban.

- **Equipos Windows (WinRM):** en los equipos que se comprueban, WinRM debe estar activado,
  preferiblemente con un **agente de escucha HTTPS** (puerto 5986) o accesible **por nombre con Kerberos** dentro
  del dominio. Cree una **cuenta de análisis dedicada** con permisos de administrador local solo en los
  equipos incluidos en el alcance (por ejemplo, con una directiva de grupos restringidos en esa OU), **no Domain Admin**;
  restrinja desde dónde puede iniciar sesión y deshabilítela cuando no esté realizando análisis. Axoltek nunca cambia
  TrustedHosts, la configuración de WinRM, el cortafuegos ni los servicios, y nunca usa CredSSP, Basic ni
  conexiones sin cifrar. En el equipo que ejecuta Axoltek, se usa Windows PowerShell 5.1 o PowerShell 7
  para conectarse.
- **Servidores Linux / Unix (SSH):** el **cliente OpenSSH, versión 8.0 o posterior**, en el equipo
  que ejecuta Axoltek (Windows 10/11: *Configuración > Sistema > Características opcionales > Cliente OpenSSH*;
  Linux: el paquete `openssh-client`; macOS lo trae integrado). Axoltek usa solo este cliente del sistema,
  sin ningún paquete de Python adicional. El inicio de sesión es **solo con clave** (su agente SSH, un archivo de clave o una clave
  de análisis que la GUI puede crear en `~/.ssh/axoltek_scan_ed25519`); entregue la clave pública correspondiente al
  administrador del servidor. **sudo es opcional y está desactivado de forma predeterminada**; si se usa, el administrador permite solo los cinco
  comandos de solo lectura que enumera la GUI.

Encontrará una guía paso a paso en la GUI y en [`docs/user/`](../README.md); el contrato
técnico es [`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md).

### Opcional: datos de vulnerabilidades

Los datos de vulnerabilidades de los fabricantes (Microsoft MSRC, OSV.dev para distribuciones Linux, endoflife.date)
**no se incluyen** con Axoltek. Descárguelos cuando los necesite, desde el botón de datos de vulnerabilidades
de la GUI o con:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

Se almacenan en `data/intel-cache/msrc/`, `data/intel-cache/osv/` y `data/intel-cache/eol/`
(ignorados por git, nunca incluidos en exportaciones ni instaladores) y se
descargan por HTTPS solo desde `api.msrc.microsoft.com`, `osv-vulnerabilities.storage.googleapis.com`
y `endoflife.date`. Si su red usa una lista de permitidos, permita esos hosts. Después de la
descarga, la comparación se ejecuta sin conexión.

### Plataformas compatibles

| Función | Windows | Linux | macOS |
|---|---|---|---|
| GUI y motor de informes | Sí | Sí | Sí |
| Ejecutor de evaluaciones (`easy-run`) | Sí (se recomienda PowerShell 7) | Sí (necesita `pwsh`) | Sí (necesita `pwsh`) |
| Dispositivo por USB serie | Sí (integrado) | Necesita el paquete opcional `pyserial` (`pip install pyserial`); sin él, el puente recurre al punto de acceso Wi-Fi de emparejamiento del dispositivo y muestra una advertencia | Igual que en Linux |
| Protección de los secretos almacenados en reposo | Windows DPAPI (por usuario) | Basada en frase de contraseña | Basada en frase de contraseña |
| Instalador nativo | `.exe` (Inno Setup) | `.deb` | `.pkg` |

Las variables de entorno que cambian el comportamiento se enumeran en
[docs/CONFIGURATION.md](../../CONFIGURATION.md); ninguna es necesaria para el uso normal.

## 1. Instale el manual de seguridad (skills)

Añada este repositorio como marketplace de plugins de Claude Code y luego instale primero el
router y después los plugins que necesite:

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

Instale primero `security-router`: dirige cada tarea a la skill adecuada y
aplica el control de autorización. Añada el resto según lo necesite (¿un encargo solo de identidad?
basta con router + orchestrator + identity-assessment + reporting).

## Avanzado: 2. Instale las herramientas de evaluación <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

Solo las herramientas libres/de código abierto se instalan automáticamente. Las herramientas comerciales o freeware (Nessus, Burp
Pro, PingCastle, Purple Knight) aparecen en la lista con indicaciones: obténgalas usted mismo con
la licencia adecuada. *(Linux/macOS: `tools/install.sh`.)*

Cómo eligen los instaladores (el botón **Instalar** de la GUI usa las mismas reglas):

- Orden en Windows: winget (`--version` fijada), una versión oficial publicada en GitHub (entradas `release`:
  se descarga en una carpeta temporal privada, la suma SHA-256 fijada se comprueba **antes** de abrir el archivo comprimido
  y a través del mismo identificador de archivo bloqueado, solo se extrae el binario indicado a
  `~/.axoltek-tools/bin` y no se ejecuta nada), el instalador oficial de un editor
  (entradas `installer`), Scoop, Chocolatey (solo desde una sesión de administrador), pipx, pip,
  PowerShell Gallery, Go (`@vX.Y.Z` fijada), git.
- **Nmap en Windows** usa el instalador oficial `nmap-7.993-setup.exe` de nmap.org (winget solo tiene
  Nmap 7.80, de 2019). El instalador comprueba la suma SHA-256 publicada en el archivo de resúmenes de nmap.org
  **y** la firma Authenticode (*Nmap Software LLC*), y después abre la ventana del propio instalador de
  Nmap. Esa ventana necesita sus clics y la **aprobación de administrador (UAC)**; mantenga marcado
  **Npcap**. Si cancela la solicitud de permiso o el instalador, se notifica como *cancelado*.
- **ZAP en Windows** se instala mediante winget (ZAP 2.17.0), que pide aprobación de administrador
  y también instala el entorno de ejecución Java 17 que necesita; la GUI lo indica antes de empezar.
  Sin permisos de administrador, use en su lugar el bucket Extras de Scoop
  (`scoop bucket add extras; scoop install extras/zaproxy`; necesita Java 17 o posterior). Axoltek
  nunca añade un bucket de Scoop por usted: hasta que usted mismo haya añadido `extras`, el plan indica
  *Needs Scoop extras bucket* (se necesita el bucket extras de Scoop) y muestra ese comando.
- Algunas herramientas de Python todavía no son compatibles con la versión más reciente de Python: `tools.json` indica la versión de Python
  que pipx usa para ellas (`pipx install --python 3.13 prowler==5.53.0`), así que tenga instalada esa
  versión de Python (python.org) antes de instalarlas.
- `~/.axoltek-tools/bin` se añade al final del PATH de la GUI, de `easy-run.ps1`,
  `run-engagement.ps1` y `check-prereqs.ps1`. Para usar esas herramientas en su propio terminal,
  añádala usted mismo, por ejemplo en PowerShell:
  `$env:PATH += ";$HOME\.axoltek-tools\bin"` (o añádala al PATH de su usuario en la Configuración
  de Windows).
- Linux/macOS: apt / snap solo cuando ya se es root (nunca se pide contraseña de sudo; en caso contrario se muestra el
  comando exacto `sudo apt install ...`), Homebrew, pipx, pip, Go, git.
- Una herramienta puede adelantar gestores al principio de ese orden para un sistema operativo con
  `"prefer"` en `tools.json` (solo cuentan los nombres del orden de ese sistema operativo; todo lo demás se
  ignora). **Nikto y testssl.sh en Linux** usan `"prefer": ["git"]`: el botón **Instalar**
  clona la etiqueta oficial fijada (Nikto 2.6.1, testssl.sh 3.2.5) en
  `~/.axoltek-tools/<tool>`, comprueba que el clon corresponde exactamente al commit fijado (`git_commit`;
  si no, el clon se elimina, de modo que una etiqueta movida o una rama con el mismo nombre no puede instalar otro
  código) y escribe un pequeño lanzador en `~/.axoltek-tools/bin` (`nikto`, `testssl.sh`).
  Ambos se verifican por identidad, así que tanto la GUI como los ejecutores de análisis buscan primero en esa carpeta.
  El paquete de la distribución (por ejemplo, Nikto 2.1.5 de Debian) solo se usa cuando git no
  está disponible. Durante la instalación no se ejecuta nada del clon. Las versiones de git necesitan sus
  componentes de ejecución: Perl con `XML::Writer` para Nikto (Debian / Ubuntu: `libxml-writer-perl`) y
  bash, OpenSSL y `hexdump` para testssl.sh (`bsdextrautils`); el instalador avisa cuando falta alguno
  y entonces el panel de herramientas indica que la herramienta "todavía no arranca" en lugar de informar de un
  programa distinto. Los lanzadores se niegan a ejecutarse como root mientras el clon pertenezca a un usuario
  normal. El lanzador de Nikto fija la carpeta del programa de Nikto, de modo que Nikto nunca carga plugins de la
  carpeta desde la que se inicia. macOS sigue usando Homebrew.
- **Lynis en Linux se instala solo desde el paquete de la distribución** (`apt`), nunca desde git:
  las auditorías de Lynis se ejecutan como root, y cualquier proceso que se ejecute con su usuario podría sustituir un clon o un lanzador
  que pertenezca a su usuario. La GUI nunca se ejecuta como root, por lo que muestra *Needs apt* (se necesita apt) y el
  comando exacto, `sudo apt-get install -y lynis` (`install.sh --tool lynis --allow-sudo` lo ejecuta por
  usted). Para la versión oficial más reciente (Lynis 3.1.7), la guía **i** ofrece pasos manuales
  opcionales: como root, `git clone --depth 1 --branch 3.1.7` en una carpeta nueva `/opt/lynis` (una carpeta que solo
  root puede modificar; deténgase si la clonación falla o si la carpeta ya existe), compruebe que solo root
  es propietario de ella y puede modificarla (`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print`
  no debe mostrar nada), compruebe que `git -C /opt/lynis rev-parse HEAD` muestra
  `2e99f92265760b73fd6b139868eb8d4116624030` y después ejecute `./lynis audit system` como root desde esa
  carpeta. No se escribe ningún lanzador para Lynis. La GUI detecta el paquete de la distribución (también en
  `/usr/sbin`, que Debian deja fuera del `PATH` de un usuario normal).
- **Las descargas con un clic de los archivos oficiales publicados en GitHub son solo para Windows** (Nuclei, Subfinder,
  httpx, naabu, TruffleHog, Amass, y Gitleaks en Linux). En macOS y Linux, **Instalar** usa Homebrew, apt, snap,
  pipx o Go cuando están en el equipo, y la tarjeta Herramientas de seguridad lo indica en la parte superior.
  Para esas herramientas, el botón **i** también muestra los archivos oficiales exactos para su procesador
  (amd64 o arm64) y una breve guía: descargue el archivo comprimido y el archivo de sumas de comprobación del editor
  con `curl`, compruébelo con `sha256sum -c` (Linux) o `shasum -a 256 -c`
  (macOS) tanto con la suma SHA-256 fijada como con el archivo de sumas de comprobación del editor (ambos deben mostrar
  `OK`), extraiga solo el binario y
  cópielo en `~/.local/bin`. Asegúrese de que `~/.local/bin` esté en su `PATH`.
- Un gestor de paquetes que falta **nunca se instala por usted**: la herramienta aparece como
  *Needs Go / Scoop* (se necesita Go / Scoop) y el botón **i** de la GUI muestra los pasos manuales.
- Una herramienta cada vez: `tools\install.ps1 -Tool nuclei` (o `tools/install.sh --tool nuclei`)
  muestra `AXOLTEK_RESULT {...}` y termina con 0 si se instaló, 1 si falló, 2 si no se instaló nada,
  3 si lo rechazó una regla de la cadena de suministro.

Los pasos manuales para cada herramienta y sistema operativo están en `tools/tool-install-guides.json`,
además de los métodos de instalación de `tools/tools.json`. Instale solo desde el editor
oficial o el id de paquete exacto que se muestra, verifique las sumas de comprobación o las firmas, lea los scripts
antes de ejecutarlos, nunca canalice una descarga directamente a un shell y evite usar una cuenta de administrador salvo que
el fabricante lo exija.

Los paquetes de registros abiertos (pip, pipx, PowerShell Gallery) solo se instalan cuando `tools.json`
fija su versión. Cada entrada incluida de winget, pip/pipx, PowerShell Gallery, Go, git, versión publicada e
instalador está fijada (todas las versiones se comprobaron frente a las versiones oficiales el
2026-11-27), así que ninguna instalación pide una confirmación adicional. apt, snap, brew, Chocolatey y
Scoop instalan la versión que ofrece su canal. En Linux, Nikto y testssl.sh
se instalan primero desde su etiqueta de git fijada, porque los paquetes de apt son más antiguos; apt solo es la
alternativa cuando git no está disponible, como indican las notas (i). Lynis en Linux usa solo el
paquete de la distribución (sus auditorías se ejecutan como root); su etiqueta de git fijada es una opción manual de (i).
Gophish no tiene un archivo oficial de sumas de comprobación, por lo que nunca se instala con un clic. Una entrada que usted
añada sin fijar se rechaza salvo que pase `-AllowUnpinned` (`install.ps1`) o
`--allow-unpinned` (`install.sh`, también en el modo `--category`); en su lugar, la GUI le pide que lo
confirme. Esa opción acepta la versión más reciente del registro.

Las versiones fijadas son una base revisada. Para pasar a una versión más reciente, consulte las notas de la
versión del editor, tome la nueva suma SHA-256 del archivo de sumas de comprobación del editor (o del resumen
del recurso en la API de GitHub) y actualice `tools/tools.json` de forma deliberada; las pruebas de
`tools/axoltek/tests/test_tool_pins_and_platforms.py` comprueban que cada entrada siga fijada.

Las herramientas son software de terceros con sus propias licencias (el campo `license` de
`tools/tools.json`; consulte `THIRD-PARTY-NOTICES.md`, sección 4). Axoltek no las
distribuye; usted las instala desde sus editores y debe cumplir sus licencias.

Es preferible usar una **estación de trabajo dedicada a las evaluaciones**: instalar herramientas de seguridad en un
dispositivo corporativo gestionado puede requerir aprobación y puede activar el EDR.

**Mantenga los datos del encargo fuera de las carpetas sincronizadas.** Es preferible un clon local, no sincronizado y
cifrado (por ejemplo `C:\work\security-playbook`). Si el clon está en OneDrive
(incluida la función "Known Folder Move" de Windows para Documentos/Escritorio), Dropbox, iCloud Drive o
Google Drive, la GUI guarda en su lugar los encargos en una carpeta privada por usuario
(`%LOCALAPPDATA%\Axoltek\engagements` en Windows) y bloquea cualquier ejecución cuya carpeta
de encargo esté sincronizada, con una corrección de un solo clic: **Usar una carpeta local**.
Consulte [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).

## Avanzado: 3. Verifique <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

Después, siga [QUICKSTART.md](quickstart.md) para ejecutar su primera evaluación. Las guías de usuario en lenguaje
sencillo están en [`docs/user/`](../README.md).

### Verificar un instalador descargado

> **Se aplica a futuras versiones binarias.** La primera versión comunitaria solo incluye el código fuente: todavía no hay
> instaladores precompilados ni archivos `SHA256SUMS-*` para descargar. Si necesita un instalador, genérelo usted mismo con
> `tools/packaging/`.

Cada versión binaria incluye un archivo de sumas de comprobación (`SHA256SUMS-windows.txt`, `SHA256SUMS-deb.txt`,
`SHA256SUMS-pkg.txt`). Compruebe el archivo que descargó antes de ejecutarlo:

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

No ejecute un instalador si su suma de comprobación o su firma no se verifican.

## Notas

- Este repositorio es público. Mantenga en privado cualquier clon o fork que contenga datos reales de encargos
  (consulte [SECURITY.md](../../../SECURITY.md)).
- Los datos de encargos en curso que hay en `engagement/` se ignoran en git y nunca deben confirmarse en el repositorio.
  Las normas de conservación, cierre y destrucción están en
  [docs/DATA-HANDLING.md](../../DATA-HANDLING.md).
- Para validar el propio repositorio (JSON + estructura de las skills) como mantenedor, las comprobaciones son
  simples `python -c "import json"` / búsquedas grep en el frontmatter: consulte la estructura de plugins en la
  [guía completa](../../GUIDE.md#-repository-structure).
