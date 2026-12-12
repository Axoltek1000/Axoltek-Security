<!-- translation: lang=es source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Recopilación con credenciales en los hosts

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Analizar desde fuera supone adivinar las versiones a partir de los banners. Iniciar sesión en un host permite leer lo que está realmente instalado, qué parches hay y cómo está configurado. Eso convierte los hallazgos «potenciales» en confirmados, descarta falsas alarmas y hace posibles las comprobaciones de bastionado. También es lo más delicado que hace Axoltek, así que cada paso está controlado, es de solo lectura y queda registrado.

**Requisitos previos:** alcance superado, los hosts figuran en `engagement/scope.json`, la ejecución es de **Nivel 2**, un registro de autorización por escrito cubre todos los hosts y trabaja bajo `safety-ruleset`. Nunca se cambia nada en un objetivo: cada comando es de solo lectura y figura en el registro de evidencias.

## Reglas de oro para la conversación

- **Nunca pida una contraseña, una clave privada ni una frase de contraseña en el chat**, y nunca ponga ninguna en una línea de comandos, en un archivo ni en un hallazgo. El usuario escribe los datos de inicio de sesión de Windows solo en el asistente de la GUI. Se usan para una sola ejecución y nunca se guardan.
- **Linux usa solo claves.** Un agente SSH (recomendado) o un archivo de clave. Por diseño, no existe la opción de contraseña para Linux.
- **Diga al usuario qué se va a leer.** El asistente enumera cada sonda y cada comando. No se ejecuta nada que no esté en esa lista.
- **Explique los rechazos con claridad.** Si el control rechaza la ejecución (no hay registro de autorización, el periodo ha caducado, el host no está cubierto, el método de inicio de sesión es incorrecto, la identidad del servidor no es de confianza o está activada la señal STOP), no se ha contactado con nada. Ayude a corregir la causa; no busque la forma de saltárselo.

## Planifique la recopilación

1. **Consiga primero el permiso por escrito.** Rellene el registro de autorización: quién dio el permiso, como propietario o por delegación (con la referencia de la delegación), la referencia del documento firmado, su fecha y su huella SHA-256, las fechas de inicio y fin, los rangos de hosts Windows y Linux cubiertos, el nombre de la cuenta de análisis (nunca su contraseña) y el método de inicio de sesión. Los sistemas que gestiona otra parte (un proveedor de TI, una empresa de nube, el dispositivo personal de un empleado) necesitan también el consentimiento de esa parte.
2. **Use una cuenta dedicada con privilegios mínimos.** Una cuenta de análisis de solo lectura por plataforma, no una cuenta personal ni de administrador del dominio.
3. **Windows (WinRM).** Elija HTTPS cifrado (recomendado), Kerberos o Negotiate. Axoltek nunca usa Basic, WinRM sin cifrar, CredSSP ni cambios en TrustedHosts. En cada host se ejecutan tres sondas de solo lectura: nivel de parches, software instalado (claves de desinstalación del registro, identificadores de hotfix) y ajustes de seguridad (antivirus, cifrado de disco, cortafuegos, escritorio remoto, registro de PowerShell, administradores locales). La contraseña llega al proceso local de PowerShell por la entrada estándar, nunca por su línea de comandos.
4. **Linux/Unix (SSH).** Axoltek usa el cliente OpenSSH del sistema con exactamente una clave: la clave del agente que usted elija o un archivo de clave. El asistente puede crear una clave de análisis y proporciona la línea de `authorized_keys` (restringida a este equipo) para el administrador del servidor. Solo se ejecutan comandos de solo lectura de la lista de permitidos.
5. **Apruebe la identidad de cada servidor.** Antes de cualquier inicio de sesión en Linux, compruebe los servidores y compare cada huella de identidad con lo que ve el administrador en el servidor. Solo se contacta con servidores de confianza. Un servidor cuya identidad ha cambiado se detiene de inmediato y no puede volver a considerarse de confianza sin una sustitución explícita.
6. **Las comprobaciones de administrador son opcionales.** Algunos ajustes de Linux (configuración efectiva de SSH, reglas del cortafuegos, reglas de auditoría) necesitan sudo. Solo se ejecutan cuando el alcance permite sudo **y** la ejecución lo activa, y solo los comandos de solo lectura de la lista mediante `sudo -n`. Dejarlo desactivado es seguro: esos ajustes aparecen como «no evaluados».

## Lea los resultados

- **Por host:** cada equipo muestra cómo se llegó a él (WinRM, SSH, SSH+sudo) y un resultado: `ok`, `auth_failed`, `hostkey_mismatch`, `timeout`, `error` o `not_attempted`, con una indicación sencilla de «Qué hacer».
- **A qué alimentan los datos:** `vulnerability-content-and-correlation` compara el inventario de software con los datos de los fabricantes; `patch-and-eol-review` usa el nivel de parches y el fin de vida; las reglas de bastionado evalúan los ajustes recopilados. Los recopiladores no escriben hallazgos propios.
- **Un dato que falta no es un aprobado.** Un ajuste que no se pudo leer está «no evaluado», nunca «conforme». Informe de la cobertura con honestidad, incluidos los hosts en los que no se pudo iniciar sesión.

## Registre los hallazgos

Los hallazgos los generan los correladores, con el esquema de `risk-scoring`: `f-vuln-cred-*` (correcciones que faltan), `f-eol-*` (fin del soporte), `f-patch-remote-*` (antigüedad de los parches de Windows y actualizaciones pendientes) y `f-harden-*` (uno por cada regla de bastionado no superada), cada uno con `confidence: confirmed (credentialed)` o `likely (credentialed version)`. Las referencias de marcos incluyen CIS Control 4 «Secure Configuration» y Control 7 «Continuous Vulnerability Management», los parches de Essential Eight, NZISM y los marcos elegidos para el informe. Puntúe con `risk-scoring`; coordine la secuencia mediante `engagement-orchestrator`.

## Salvaguardas

- Solo Nivel 2. El nivel, el registro de autorización, la pertenencia al alcance, la ventana de pruebas, la retención, las exclusiones, la señal STOP y (para SSH) las identidades de servidor de confianza se vuelven a comprobar antes de cada host y de cada comando. Cualquier fallo detiene la ejecución antes del contacto.
- Siempre de solo lectura. Nada de instalar, cambiar servicios, reiniciar ni escribir en ningún objetivo.
- Los secretos se quedan fuera del registro: si alguna salida registrada contiene uno, ese archivo de evidencia se sustituye por `[redacted: secret detected]`.
- Los sistemas fuera del alcance y los que nunca se deben tocar no se tocan. Registre la ejecución en `activity-log.md`.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. En **02 · Nivel de ejecución y gobernanza** (clave de etiqueta `gui.card_tier`, ayuda `tier`) elija el Nivel 2.
2. Abra **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`, ayuda `cred.wizard`) y siga sus cinco pasos:
   - **Paso 1 de 5: Permiso** (`wiz.cw_s1_title`, ayuda `cred.permission`): marque los tipos de equipos permitidos, complete **Permiso por escrito (registro de autorización)** (`wiz.cw_auth_legend`, ayuda `cred.authrecord`) y pulse **Guardar el registro de permiso** (`wiz.cw_auth_save`).
   - **Paso 2 de 5: Datos de inicio de sesión** (`wiz.cw_s2_title`): **Equipos Windows** (`wiz.cw_2a_title`, ayuda `cred.windows_depth`; ayuda del dominio `cloud.domain`) y **Servidores Linux / Unix** (`wiz.cw_2b_title`, ayuda `cred.linux`). Use primero **Probar en un equipo** (`wiz.cw_test_btn`). Por seguridad, el cuadro de la contraseña de Windows se vacía después de una prueba.
   - **Paso 3 de 5: Confirme la identidad de sus servidores** (`wiz.cw_s3_title`, ayuda `cred.hostkeys`): **Comprobar servidores** (`wiz.cw_ks_btn`), compare las huellas y después **Guardar servidores de confianza** (`wiz.cw_pins_save`).
   - **Paso 4 de 5: Comprobaciones de administrador (opcional)** (`wiz.cw_s4_title`, ayuda `cred.sudo`).
   - **Paso 5 de 5: Revisar y ejecutar** (`wiz.cw_s5_title`, ayuda `cred.review`): revise los datos de vulnerabilidades (ayuda `vulndata`) y pulse **Ejecutar evaluación de seguridad** (`gui.btn_run`, ayuda `run.controls`).
3. Lea **Resultados con credenciales** (`wiz.cw_res_title`, ayuda `cred.results`).

**CLI.** La GUI es la ruta recomendada. Una ejecución por línea de comandos es `./tools/easy-run.ps1 -Tier 2`. Solo inicia los recopiladores en una ejecución de Nivel 2 o 3 que se lleve a cabo, y solo cuando estén definidas las variables de inicio de sesión de una sola ejecución descritas en `docs/CONFIGURATION.md`. El usuario define esas variables en su propio terminal; nunca las defina, lea ni muestre por el usuario. Linux necesita `AXOLTEK_SSH_USER` más `AXOLTEK_SSH_KEY` (la ruta de un archivo de clave) o `AXOLTEK_SSH_AGENT=1` con `AXOLTEK_SSH_AGENT_PUB`; no existe ninguna variable de contraseña para Linux. Los pasos sueltos se ejecutan desde la carpeta `tools`:

| Tarea | Comando |
|---|---|
| Solo recopilación de Linux | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Solo recopilación de Windows (el inicio de sesión lo define la ruta de ejecución de la GUI) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Evaluar las reglas de bastionado sobre los ajustes recopilados (sin conexión) | `python -m axoltek.patch.hardening_rules ../engagement` |
| Comprobar solo los archivos de reglas de bastionado | `python -m axoltek.patch.hardening_rules --validate-only` |

**Dónde queda la salida (carpeta del encargo).**

- `assets/software-inventory.json` y `assets/host-config.json` (combinados por dirección IP entre WinRM y SSH), y `assets/remote-patch-results.json` (Windows).
- `credentialed/ssh-host-keys.json` (identidades de servidor de confianza), con instantáneas en `evidence/credentialed/pins/`.
- `evidence/credentialed/<run_id>/commands.jsonl`: cada comando ejecutado, por host.
- `evidence/check-results.jsonl`: evidencia positiva de las comprobaciones superadas.
- `scope.json`: el registro de autorización y qué plataformas están permitidas.

**Nivel.** Nivel 2 para cualquier inicio de sesión. La evaluación de bastionado sin conexión es de Nivel 1.

**Cómo verificarlo.** En **Resultados con credenciales**, cada host dentro del alcance debe mostrar `ok` o un motivo. Abra `evidence/credentialed/<run_id>/commands.jsonl` y confirme que solo se ejecutaron comandos de solo lectura de la lista. Compruebe que ningún archivo del encargo contiene la contraseña.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `help.cred.wizard.title` | Look inside your computers | Revisar el interior de sus equipos |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | Paso 1 de 5: Permiso |
| `help.cred.permission.title` | Permission | Permiso |
| `wiz.cw_auth_legend` | Written permission (authorization record) | Permiso por escrito (registro de autorización) |
| `help.cred.authrecord.title` | Written permission record | Registro de permiso por escrito |
| `wiz.cw_auth_save` | Save the permission record | Guardar el registro de permiso |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | Paso 2 de 5: Datos de inicio de sesión |
| `wiz.cw_2a_title` | Windows computers | Equipos Windows |
| `help.cred.windows_depth.title` | Windows sign-in | Inicio de sesión en Windows |
| `help.cloud.domain.title` | Windows domain login | Inicio de sesión en el dominio de Windows |
| `wiz.cw_2b_title` | Linux / Unix servers | Servidores Linux / Unix |
| `help.cred.linux.title` | Linux sign-in | Inicio de sesión en Linux |
| `wiz.cw_test_btn` | Test on one computer | Probar en un equipo |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | Paso 3 de 5: Confirme la identidad de sus servidores |
| `help.cred.hostkeys.title` | Server identity | Identidad del servidor |
| `wiz.cw_ks_btn` | Check servers | Comprobar servidores |
| `wiz.cw_pins_save` | Save trusted servers | Guardar servidores de confianza |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | Paso 4 de 5: Comprobaciones de administrador (opcional) |
| `help.cred.sudo.title` | Administrator checks (sudo) | Comprobaciones de administrador (sudo) |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | Paso 5 de 5: Revisar y ejecutar |
| `help.cred.review.title` | Review before you run | Revisar antes de ejecutar |
| `help.vulndata.title` | Vulnerability data | Datos de vulnerabilidades |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `wiz.cw_res_title` | Credentialed results | Resultados con credenciales |
| `help.cred.results.title` | Credentialed results | Resultados con credenciales |
<!-- labels:end -->
