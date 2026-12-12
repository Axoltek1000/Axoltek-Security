<!-- translation: lang=es source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Inicio rápido: su primera evaluación

De cero a un primer informe. Este es el camino guiado; la [guía completa](../../GUIDE.md) es la
referencia completa, y las guías de usuario en lenguaje sencillo están en [`docs/user/`](../README.md). **No ejecute ningún paso activo sin autorización**: el paso 3 es el
control que lo garantiza.

El uso normal no necesita consola, archivos ni comandos. Haga doble clic en `easy-gui.bat` (Windows) o inicie `./easy-gui.sh` (macOS, Linux): las aprobaciones, los objetivos, la ventana de pruebas y las confirmaciones de Nivel 3 se introducen en la aplicación. La aplicación se abre con un enlace privado de inicio de sesión (`http://127.0.0.1:PORT/?auth=...`) que sirve una sola vez y caduca a los 5 minutos; para volver a iniciar sesión (se cerró el navegador, o el enlace ya se usó o caducó), haga doble clic de nuevo en `easy-gui.bat` (o inicie `./easy-gui.sh`): la aplicación se abre en su navegador con la sesión iniciada. Las secciones numeradas marcadas como «Avanzado» más abajo son el recorrido por consola para quienes automatizan Axoltek con scripts.

**Antes de empezar: dónde se guardarán los datos.** Los datos del encargo (análisis, evidencias,
informes) se escriben en la carpeta del encargo. Si este repositorio está dentro de OneDrive
(incluida la función "Known Folder Move" de Windows para Documentos/Escritorio), Dropbox, iCloud Drive o
Google Drive, la GUI usa en su lugar una carpeta local privada
(`%LOCALAPPDATA%\Axoltek\engagements\...` en Windows,
`~/Library/Application Support/Axoltek/engagements/...` en macOS,
`~/.local/share/axoltek/engagements/...` en Linux) y la muestra como *Local: ...* en
**Carpeta del encargo objetivo**. Si una ejecución se bloquea con *La carpeta del encargo se
sincroniza con la nube*, pulse **Usar una carpeta local** (un solo clic) o, solo si el contrato
permite esa nube, anule el bloqueo indicando un motivo, que queda registrado. Consulte
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md).

**Instalar herramientas de análisis desde la GUI.** La tarjeta **Herramientas de seguridad** muestra
**Instalar** solo cuando este equipo puede realmente instalar la herramienta (por ejemplo mediante
winget o, cuando la herramienta tiene una fijada en `tools/tools.json`, una versión oficial
verificada por suma de comprobación, que se prefiere a Scoop); el progreso, el resultado y un registro aparecen
debajo de la herramienta, y la herramienta se vuelve a detectar al terminar. Cada herramienta tiene un
botón **i** con pasos para copiar y pegar en su sistema operativo, la fuente oficial, la
licencia de la herramienta y una lista de comprobación de seguridad de la cadena de suministro. Axoltek nunca instala un gestor
de paquetes por usted. Los binarios de las versiones publicadas van a `~/.axoltek-tools/bin`, que los propios scripts de Axoltek
añaden a su PATH; añádalo a su propio PATH si quiere ejecutar esas herramientas en un terminal.
Cada entrada de winget, pipx/pip, PowerShell Gallery, Go, git y descarga oficial está fijada
a una versión revisada, así que ninguna instalación pide una confirmación adicional de "sin fijar" (apt, snap,
brew, Chocolatey y Scoop instalan la versión que ofrece su canal). En Windows, **Nmap** se instala desde su instalador oficial con firma verificada:
su ventana necesita sus clics y la aprobación de administrador (mantenga marcado Npcap), y **ZAP**
(winget) también pide aprobación de administrador; la GUI le avisa antes de ambos. Las descargas
de versiones publicadas con un clic son **solo para Windows**: en macOS y Linux la tarjeta lo indica, **Instalar**
usa Homebrew, apt, snap, pipx o Go, y el botón **i** ofrece pasos de descarga verificados
por suma de comprobación (consulte `INSTALL.md`). En Linux, Nikto y testssl.sh se instalan primero desde su etiqueta
de git fijada (con un lanzador en `~/.axoltek-tools/bin`); apt solo es la alternativa cuando git
no está disponible. Lynis en Linux se instala solo desde el paquete de la distribución, porque sus
auditorías se ejecutan como root: sin root, ejecute usted mismo `sudo apt-get install -y lynis` (el botón **i**
también muestra una instalación manual opcional de la versión más reciente como root en `/opt/lynis`).

---

## Uso normal: en la aplicación

1. **01 Alcance y encargo**: acepte la política de uso aceptable, añada las redes o equipos que probar en «Qué probar» (o acéptelos en «Propuestas de alcance pendientes»), añada lo que nunca se debe tocar, elija y confirme la «Ventana de pruebas», y después escriba el nombre del aprobador, marque la casilla y pulse **Aplicar autorización**.
2. **¿Listo para ejecutar?** muestra lo que aún falta. Cada elemento tiene un botón que le lleva al lugar correcto, y el botón de inicio sigue desactivado hasta que la lista esté completa.
3. **02 Nivel de ejecución**: mantenga el Nivel 1 en una primera ejecución. Para el Nivel 2, marque cada tarea que apruebe; el Nivel 3 necesita tres confirmaciones con nombre en la aplicación.
4. Pulse **Ejecutar evaluación de seguridad**. Si la evaluación pregunta antes de un paso de más riesgo, decida en **Aprobaciones pendientes** con su nombre.
5. **04 Entregables**: abra los informes. **Comparar dos ejecuciones** muestra lo que cambió desde una ejecución anterior.

Los comandos para otros equipos, por ejemplo para preparar un equipo Windows para las comprobaciones con credenciales, los crea la aplicación con sus valores ya rellenados y listos para copiar.

## Avanzado: 0. Compruebe su equipo <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
Informa de su versión de PowerShell, de los gestores de paquetes, de qué herramientas están instaladas y de si
se pueden importar los paquetes de Python que necesita el motor de informes (jinja2, jsonschema, cryptography).
Instale un gestor de paquetes (scoop o chocolatey) si no tiene ninguno, e instale los paquetes
de Python una vez (un entorno virtual es opcional, pero recomendable):

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **¿"running scripts is disabled on this system" (la ejecución de scripts está deshabilitada)?** Windows bloquea de forma
> predeterminada los scripts locales sin firmar. Puede permitirlos solo para su usuario:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, o ejecutar un único script
> sin cambiar la directiva: `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`.
> Si los archivos proceden de un ZIP descargado, ejecute además
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` una vez en esta carpeta.

## Avanzado: 1. Instale las herramientas que necesita <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
Añada categorías según lo que requiera su alcance (`recon`, `cloud`, `identity`, …). Solo
las herramientas libres/de código abierto se instalan automáticamente. *(Linux/macOS: `tools/install.sh --list`.)*

## Avanzado: 2. Obtenga la autorización y prepare la estructura del encargo <!-- advanced -->

Confirme que tiene una autorización firmada (consulte la skill `scope-and-authorization`) y luego:

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
Esto crea `engagement/` con `scope.json`, `scope.md`, `state.md`, carpetas y una
plantilla de hallazgo en blanco. **Ahora edite `engagement\scope.json`**: sustituya cada valor
de ejemplo por sus rangos reales y autorizados dentro y fuera del alcance, la ventana de tiempo, el límite de velocidad y la
política de divulgación.

> `engagement/` se ignora en git a propósito: sus datos nunca deben confirmarse en el repositorio.
> Rellene también el bloque "Data handling, retention & AI processing" (tratamiento de datos, conservación y procesamiento con IA) de `scope.md`.

## Avanzado: 3. Valide el alcance (el control de seguridad) <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
Corrija cada **FAIL** (fallo) antes de continuar (CIDR no válidos, una ventana de tiempo en el pasado, o un
modo de divulgación `values`/`full` sin un aprobador con nombre). Las advertencias son orientativas.

**Los objetivos públicos necesitan una prueba de propiedad** (los rangos privados / domésticos nunca la necesitan):

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
La prueba se guarda en caché durante 30 días. Para las comprobaciones fuera de banda de nuclei, ejecute su propio servidor
interactsh (`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` muestra
el plan) y añada `"oast": {"server": "https://oast.example.org"}` a `scope.json`;
sin él, la protección añade `-ni` para que nunca se use un servidor de devolución de llamada de terceros.

## Avanzado: 4. Planifique y luego ejecute el reconocimiento de solo lectura <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
Cada comando pasa por la protección de alcance, que rechaza objetivos fuera del alcance,
opciones destructivas, una ventana de tiempo caducada o un archivo `STOP`. Los resultados se guardan en
`engagement\assets\`; cada acción se registra en `engagement\activity-log.md`.

> **Freno de emergencia:** coloque un archivo llamado `STOP` en `engagement\` (o pulse
> **Parada de emergencia** en la GUI) para detenerlo todo. El indicador permanece hasta que una persona
> lo elimina; mientras exista, se rechazan las nuevas ejecuciones. Confirme que no queda nada en ejecución
> y luego elimínelo (o use **Borrar indicador STOP** en la GUI).

### Atajo: el lanzador guiado (`tools\easy-run.ps1`)

`easy-run.ps1` agrupa los pasos 2–7. Solo genera un `scope.json` *propuesto* cuando no
existe ninguno (nunca sobrescribe el suyo). Siempre que crea o reemplaza `scope.json` (por generación
o con `-ScopeTemplate`), se detiene antes de ejecutar nada, para que usted pueda revisarlo y rellenar
`authorizedBy`; después, vuelva a ejecutarlo sin `-ScopeTemplate`. Si ya existe un `scope.json`,
la generación escribe su sugerencia en `scope.proposed.json`; compárelos y
copie a mano lo que quiera. La síntesis con IA está **desactivada de forma predeterminada**
(`-AiProvider none`; `auto` = solo Ollama local; un proveedor en la nube también necesita
el consentimiento `scope.reporting.aiProcessing` y `-IAcknowledgeThirdPartyTransfer`).

Hacer doble clic en `easy-run.bat` (o ejecutar `./easy-run.sh`) sin argumentos abre la aplicación Axoltek, no este lanzador de consola: las aprobaciones, los objetivos, la lista de exclusión, la ventana de pruebas y las confirmaciones de nivel 3 se introducen allí, y su lista **¿Listo para ejecutar?** muestra lo que aún falta con un botón **Corregir**. Para usar el lanzador de consola descrito aquí, añada `--console` (por ejemplo `easy-run.bat --console -Tier 1`) o cualquier parámetro del lanzador, como `-Tier 2` (`tools\easy-run.bat` se comporta igual y se mantiene para accesos directos antiguos). Si una ejecución en consola se detiene por un problema, la ventana queda abierta para que pueda leer el mensaje; cada rechazo también imprime una línea `AXOLTEK-BLOCK: <rule-id>`, el mismo identificador que usa la lista de la aplicación.

Qué significa el código de salida del lanzador (y el estado en la GUI):

| Código de salida | Estado en la GUI | Significado / siguiente paso |
|---|---|---|
| `0` | `COMPLETED` | La ejecución terminó. Lea el resumen: las tareas denegadas y las áreas no probadas se enumeran, no se ocultan. |
| `2` | `FAILED` | Rechazada por la directiva antes de ejecutar nada, por ejemplo porque el encargo ha superado su fecha de destrucción de `retention.json`. Ciérrelo con `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>`; solo una persona puede mover `destroyBy`, y solo si el contrato lo permite. |
| `3` | `STOPPED` | Un indicador `STOP` detuvo la ejecución; se omitieron la síntesis con IA y la generación de informes. Borre el indicador solo después de confirmar que no queda nada en ejecución. |
| `4` | `NEEDS_REVIEW` (*REVISIÓN DE ALCANCE NECESARIA*) | `scope.json` se creó o se reemplazó (por generación o por plantilla). Revise los objetivos, las exclusiones y la ventana de tiempo, establezca `authorizedBy` y vuelva a ejecutar. |
| `5` | `FAILED` | La carpeta del encargo está dentro de una carpeta sincronizada con la nube (DOM-15). Use una carpeta de encargo local (GUI: **Usar una carpeta local**; línea de comandos: `-EngagementDir` dentro de la carpeta por usuario indicada en `docs/DATA-HANDLING.md`) o pase `-AllowCloudSync "<reason, 10+ characters>"` si el contrato permite esa nube. Un repositorio sincronizado por sí solo no bloquea la ejecución. |
| otro distinto de cero | `FAILED` | Falló un control o un paso; el mensaje indica cuál (por ejemplo, un aprobador de ejemplo o la falta de indicadores de Nivel 3). |

Dentro de una ejecución, una tarea que la protección de alcance rechaza aparece como `DENIED` (salida de la protección `2`); una
herramienta que terminó ella misma con 2 aparece como `FAILED (tool exit 2)` (salida de la protección `10`), de modo que un
error de uso nunca se notifica como una denegación por directiva.

Los Niveles 2 y 3 aprueban **solo tareas con nombre**. Planifique primero y luego pase los ID de tarea que el
aprobador confirmó, como una sola cadena separada por comas (`ALL` se rechaza; un ID desconocido
detiene la ejecución; el modo interactivo enumera los ID conocidos y pregunta):

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

Sin ID de tarea, no se aprueba nada nuevo y solo se ejecutan las tareas ya aprobadas y aún
vigentes en `approvals.json` (Nivel 2: 24 h, Nivel 3: 4 h).

El Nivel 3 no tiene valores predeterminados. Pase cada aprobación de forma explícita (el administrador y el CISO deben
ser personas distintas) y nombre las tareas de Nivel 3:

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
Antes de eso, una persona debe editar `engagement\scope.json` y establecer
`tier3Governance.enabled`, `socNotified` e `isolatedOrHardenedTargetConfirmed` en
`true`; el lanzador solo los comprueba y, si no están, falla de forma segura. El registro
imprimible que escribe es un registro de aprobación *declarado por el operador*, no una firma verificada ni
un certificado de cumplimiento, y solo se escribe después de que el ejecutor haya aceptado la
aprobación de Nivel 3 (una aprobación rechazada no deja ningún registro).

### Opcional: descargar datos de vulnerabilidades (mejor antes de una ejecución; después funciona sin conexión)

Para indicarle con certeza si a un equipo le falta una corrección, Axoltek usa datos de los fabricantes de
Microsoft (MSRC), OSV.dev (distribuciones Linux) y endoflife.date. No se incluyen con
Axoltek; usted los descarga cuando lo decide. En la GUI, pulse el botón de descarga de datos de vulnerabilidades
(la línea de estado muestra la antigüedad de cada fuente). En la línea de comandos:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
Los archivos se guardan en `data\intel-cache\msrc\`, `osv\` y `eol\` en este equipo y nunca se confirman en el repositorio ni se exportan. Solo se
descargan archivos completos, así que no se envía ninguna lista de sus equipos ni de su software. Después,
la comparación se ejecuta **sin conexión**. Para volver a comprobar un análisis anterior con datos más nuevos sin contactar con
ningún equipo, use la nueva comprobación de la GUI o `tools\runner\run-engagement.ps1 ... -RematchOnly`.

### Opcional: revisar el interior de sus equipos (comprobaciones con credenciales, Nivel 2 o superior)

Un análisis externo solo puede hacer suposiciones a partir de los banners de versión. Con una cuenta que usted proporcione, Axoltek puede
iniciar sesión y **leer** el software instalado, las actualizaciones y la configuración de seguridad. No cambia nada, y
cada comando figura en el registro de evidencias. En la GUI, siga los pasos de las comprobaciones con credenciales
(permiso, cuenta, identidad del servidor, sudo opcional, revisión). Necesita:

1. **Permiso por escrito** registrado como el registro de autorización del encargo (quién autorizó,
   la referencia y el SHA-256 del documento firmado, las fechas de validez, qué equipos). Plantilla:
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md).
   Sin un registro válido, no se contacta con nada.
2. **Equipos Windows:** WinRM activado, idealmente mediante **HTTPS** o por nombre con
   **Kerberos**, y una **cuenta de análisis dedicada** con permisos de administrador local solo en
   esos equipos (no Domain Admin). Axoltek nunca cambia TrustedHosts ni la configuración de WinRM.
3. **Servidores Linux:** el **cliente OpenSSH** en este equipo (Windows: *Configuración > Sistema >
   Características opcionales > Cliente OpenSSH*) y una **clave** (su agente SSH, un archivo de clave o una clave de análisis
   que la GUI crea para usted). No se usan contraseñas. Apruebe la huella de identidad de cada servidor
   una vez; si después cambia, ese servidor queda bloqueado hasta que usted la reemplace a propósito.
   **sudo está desactivado de forma predeterminada**; si lo activa, solo se usan cinco comandos fijos de solo lectura.

Las contraseñas y las claves nunca se almacenan. Más detalles: sección de la guía completa
[Credentialed checks, vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence) (comprobaciones con credenciales, datos de vulnerabilidades y evidencias de marcos de referencia).

## 5. Profundice (skills)

Pida a Claude que cargue las skills pertinentes para el trabajo más profundo y basado en el criterio profesional, por ejemplo
*"use the security playbook to review our Active Directory"* (use el manual de seguridad para revisar nuestro Active Directory), que abarcan identidad,
nube, seguridad de aplicaciones, WiFi, detección, etc. Todo lo intrusivo (explotación, pruebas de
credenciales, radiofrecuencia WiFi) se detiene hasta que usted lo apruebe (Nivel 2).

## 6. Registre los hallazgos

Copie `engagement\findings\_TEMPLATE.md` en un archivo nuevo por cada hallazgo (por ejemplo,
`F-0001-...md`) y rellénelo. Puntúe cada uno con la skill `risk-scoring`.

## Avanzado: 7. Genere el informe <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
Genera `engagement\report\posture-report.md` con los recuentos por gravedad y el
registro de riesgos ordenado ya completados. Añada `-Variant board,itadmin` (o `regulator`, `insurer`,
`all`) para obtener versiones para distintos lectores generadas a partir de los mismos datos (`report\variant-*.html`). Complete las secciones narrativas (resumen ejecutivo,
rutas de ataque, evaluación comparativa de madurez, hoja de ruta) con las skills `posture-report-generator` y
`maturity-benchmark`.

**¿Confirmado o potencial?** Cada hallazgo de vulnerabilidad lleva una insignia. *Confirmado
(con credenciales)* significa que Axoltek leyó el software instalado y que los datos del fabricante muestran que falta una corrección.
*Potencial (banner de versión)* es solo una suposición desde fuera. Cuando una comprobación con credenciales
demuestra que la corrección está instalada, el hallazgo potencial pasa al apéndice **"Descartado por la comprobación
con credenciales"** en lugar de desaparecer.

**Marcos de referencia y el paquete de evidencias para el auditor.** Elija los marcos (por ejemplo ISO 27001, SOC 2,
PCI DSS, la Ley de Privacidad de Nueva Zelanda) en la GUI o en `scope.json` `reporting.frameworks`. El informe
muestra entonces una vista de brechas por marco, y usted puede generar un zip para su auditor:

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
Esto es evidencia de alineación, **no** una certificación, un dictamen de auditoría ni una Declaración de
Aplicabilidad.

Los perfiles de organización (`data/org-profiles.json`: home, small-office, smb, msp, enterprise,
regulated) sugieren la profundidad del análisis y las versiones del informe; elija uno en la GUI o ejecute
`python -m axoltek.profiles recommend --help`. (Ejecute los módulos de Python desde la raíz del repositorio después de establecer `$env:PYTHONPATH='tools'` (PowerShell) o `PYTHONPATH=tools` (bash).) El plugin **ai-adversary-defense** añade una
comprobación de preparación frente a adversarios con IA, un paquete para administradores (`docs\templates\ADMIN-PACK.md`) y medidas de endurecimiento
para sus propias herramientas de IA.

## Avanzado: 8. Evaluación comparativa y cierre <!-- advanced -->

Use `maturity-benchmark` para puntuar los dominios frente a NZISM / NZ PSR / CIS v8 / Essential
Eight / NIST CSF, e indique con honestidad qué se probó y qué no. Mantenga el informe con
su clasificación; si la divulgación es superior a `masked`, es confidencial: restrinja el acceso
y nunca lo confirme en el repositorio.

### Opcional: alertas en su teléfono

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
El servicio de alertas permanece en este equipo salvo que usted elija una dirección de la red local. La contención siempre
necesita que **dos personas distintas** la aprueben desde los enlaces de sus propios teléfonos, y es una simulación hasta que
`alerting.json` establezca `execution.live: true`. La única acción automática es la respuesta a señuelos, **que usted debe activar
expresamente**: cuando se usa un señuelo registrado, ese señuelo se desactiva y la dirección IP de origen externa se
bloquea durante 1 hora. Las cuentas, los equipos y las direcciones internas reales nunca se tocan automáticamente.
Los detalles están en la guía completa: [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals) (servicio de alertas y aprobaciones por teléfono).

### Opcional: la sala de crisis (decidir juntos cuando algo parece ir mal)

En la aplicación, abra la pestaña **Consola de defensa**:

1. **Comprobaciones de avisos**: deje activadas las nueve comprobaciones y pulse **Comprobar ahora** después de importar
   registros. Un hallazgo abre un incidente en la tarjeta **Sala de crisis**.
2. **Sala de crisis**: elija el incidente, lea la tarjeta (qué está pasando, la comparación cotidiana, qué haría la
   aprobación, los riesgos) y escriba su nombre completo. Para incorporar a la segunda persona aprobadora, elíjala en
   **Enviar el enlace de la sala de crisis a un teléfono**; el enlace va solo a su propio canal de alertas y solo funciona en su teléfono
   registrado.
3. Cada persona pulsa **Aprobar** o **Rechazar** en su propio dispositivo. No se ejecuta nada hasta que
   dos personas distintas en dos dispositivos distintos lo hayan aprobado.
4. **Comprobación de seguridad propia de Axoltek**: pulse **Comprobar de nuevo** y corrija todo lo marcado como problema o como algo que revisar.
5. **Ayudante de IA** (opcional): marque **Usar el ayudante de IA en la sala de crisis** si hay un modelo local instalado. Explica y responde
   preguntas; nunca aprueba ni ejecuta nada.

La guía en lenguaje sencillo está en [`docs/user/en/user-guide.md`](user-guide.md) («Sala de crisis»).

### Opcional: dispositivo portátil Axoltek

LAN Tripwire, New-Device Watch, diagnósticos de red, WireGuard, router de viaje, voz sin conexión, espectro
Sub-GHz, mandos por infrarrojos y modos USB se explican paso a paso, en 10 idiomas, en el tutorial del
dispositivo: [`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md). Todo lo que cambia el
estado del dispositivo funciona solo a través del cable USB. El dispositivo y su firmware son propietarios y
no forman parte de este repositorio; el firmware no está publicado y no está cubierto por la Apache License 2.0.

Cada tarjeta de la GUI tiene un botón **?** con ayuda en lenguaje sencillo, y las etiquetas, la ayuda
y los mensajes de la GUI están traducidos a los 10 idiomas admitidos. Parte del texto sigue apareciendo en inglés:
los nombres de las herramientas y su salida, las indicaciones del chat de IA, las capturas de pantalla de la guía y el texto del cuerpo de los informes en los idiomas
que el modelo local no traduce.

---

### Todo el flujo de un vistazo

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

Consulte [`examples/sample-engagement/`](../../../examples/sample-engagement/) para ver un ejemplo completo
(ficticio) del estado final. Es de solo lectura: la GUI solo abre
su informe, y las herramientas solo aceptan sus registros ilustrativos con un
`-DemoMode` explícito. Nunca dirija una ejecución real a `examples/`.

## 9. Cierre

Cuando haya entregado el informe, siga el procedimiento de cierre de
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md): empaquete y calcule el hash de la carpeta
del encargo, entréguela, destruya la copia de trabajo (primero el material de credenciales) y conserve un
breve registro de la destrucción.
