<!-- translation: lang=es source=plugins/security-architecture/skills/host-hardening-benchmark/SKILL.md source-sha256=fd8f0caa4d72 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Referencia de refuerzo de hosts (`host-hardening-benchmark`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Estar parcheado y con soporte no es lo mismo que estar reforzado. Un host con todos los parches
puede seguir teniendo valores predeterminados inseguros: servicios innecesarios, protocolos débiles,
administración local demasiado amplia, registro escaso. Esta skill mide la configuración frente a
referencias reconocidas y convierte la diferencia en hallazgos puntuados. Complementa a
`patch-and-eol-review` (que cubre la actualización de versiones, no la configuración).

**Requisitos previos:** el alcance está aprobado; los hosts objetivo y las líneas base constan en
`engagement/scope.md`; se dispone de acceso con credenciales o de la configuración exportada, y
usted trabaja bajo `safety-ruleset`. Puntuar la configuración que el organismo ya ha exportado y
volver a evaluar la evidencia ya recopilada es Tier 1. Iniciar sesión en los hosts para leer su
configuración (la recopilación con credenciales por WinRM/SSH de Axoltek) es **Tier 2**: necesita
el registro de autorización por escrito y una ejecución Tier 2 aprobada (vea
`credentialed-host-collection`). Cualquier cosa que cambie un ajuste queda fuera del alcance de
esta skill.

## Puntúe frente a una referencia

1. **Elija la línea base de referencia para cada plataforma.** CIS Benchmarks o DISA STIG para el
   sistema operativo o la función; la imagen de referencia propia del organismo si existe. Registre
   qué referencia, versión y perfil (por ejemplo, CIS Level 1 o Level 2) utilizó.
2. **Realice la evaluación en solo lectura.** Herramientas (gestionadas por el equipo,
   ilustrativas): CIS-CAT (Lite gratuita / Pro con membresía), Lynis para Unix/Linux, OpenSCAP con
   contenido SCAP y Microsoft Security Compliance Toolkit + Policy Analyzer para comparar las GPO de
   Windows con las líneas base de Microsoft.
3. **Informe una puntuación de referencia, no solo una lista de aprobado/suspenso.** Porcentaje de
   conformidad por clase de host, con los controles fallidos agrupados por causa raíz.

## Busque los ajustes débiles habituales

- Servicios innecesarios y protocolos heredados activados (SMBv1, TLS 1.0/1.1, LLMNR/NBT-NS).
- Derechos de administrador local excesivos o sin gestionar; sin gestión de contraseñas de
  administrador local al estilo LAPS.
- Directiva de registro o auditoría escasa o inexistente; sin registro de línea de comandos ni de
  PowerShell.
- Bloqueo de pantalla y tiempo de inactividad no impuestos; Secure Boot o arranque medido
  desactivados.
- Carencias de refuerzo de aplicaciones y del sistema operativo: hosts de scripts sin restricciones
  y macros de Office no bloqueadas o no limitadas a fuentes de confianza o firmadas.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde
(recuentos enmascarados por clase de host), evidencia (ID del control de la referencia + valor
medido), impacto en el negocio, remediación (el cambio de ajuste concreto o la línea base que se
debe aplicar) y referencias de marcos (corresponde a CIS Benchmarks y CIS Control 4 «Secure
Configuration», DISA STIG, ASD Essential Eight «User Application Hardening» / «Configure Microsoft
Office Macro Settings» / refuerzo del sistema operativo, refuerzo de sistemas de NZISM, NIST CSF
Protect). Envíe las puntuaciones de conformidad a `maturity-benchmark`; puntúe con `risk-scoring`.

## Salvaguardas

- Esta skill solo evalúa la configuración; no aplica, revierte ni prueba el efecto de ningún
  ajuste. Evaluar evidencia recopilada es Tier 1; recopilarla iniciando sesión en los hosts es
  Tier 2. La remediación se realiza mediante el proceso de cambios del organismo sobre su propia
  línea base.
- Prefiera lecturas locales con credenciales a deducciones remotas; indique cuándo no se pudo
  confirmar un ajuste en lugar de suponerlo.
- La salida de la referencia identifica hosts débiles concretos: trátela según `safety-ruleset` y
  registre cada análisis en `activity-log.md`.

## Ejecútelo con Axoltek

Axoltek incluye sus propias reglas de refuerzo de solo lectura (21 para Windows, 16 para Linux,
redactadas por Axoltek) en `data/hardening/windows.json` y `data/hardening/linux.json`. Se evalúan
sobre la configuración que leen los recopiladores con credenciales. Las referencias a benchmarks de
las reglas (`refs`) son solo identificadores y se distribuyen sin verificar: los hallazgos las
muestran como «(unverified cross-reference)» hasta que alguien las compruebe con una copia
licenciada del benchmark. No presente el resultado como una puntuación de CIS-CAT ni como un
resultado de benchmark certificado.

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. **«02 · Nivel de ejecución y gobernanza»** (`gui.card_tier`, ayuda `tier`): elija Tier 2.
   Iniciar sesión en los hosts es una acción Tier 2.
2. **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`, ayuda `cred.wizard`):
   siga los cinco pasos. El paso 1 registra el permiso por escrito (`cred.permission`,
   `cred.authrecord`). El paso 2 define la profundidad en Windows (`cred.windows_depth`) y el inicio
   de sesión en Linux (`cred.linux`). El paso 3 pide al usuario que confirme la huella de identidad
   de cada servidor Linux (`cred.hostkeys`). El paso 4 es la lista de permitidos de sudo, opcional y
   desactivada de forma predeterminada (`cred.sudo`). El paso 5 revisa la ejecución (`cred.review`).
3. Pulse **«Ejecutar evaluación de seguridad»** (`gui.btn_run`, ayuda `run.controls`).
4. Consulte el resultado por equipo en **Resultados con credenciales** (`wiz.cw_res_title`, ayuda
   `cred.results`). **Volver a comprobar con datos recientes** (`wiz.cw_rematch_btn`) vuelve a
   ejecutar las reglas de refuerzo sin conexión, sin un nuevo inicio de sesión.

Los datos de inicio de sesión se escriben solo en los campos de la GUI. Nunca pida al usuario que
escriba o pegue una contraseña, clave o frase de contraseña en el chat. En Linux se prefiere el
inicio de sesión con clave y no existe ninguna opción de contraseña.

**CLI.** Ejecute desde la raíz del repositorio. Antes de los comandos `python -m axoltek...`,
defina `$env:PYTHONPATH='tools'` en PowerShell o `PYTHONPATH=tools` en bash.

| Tarea | Comando |
|---|---|
| Recopilar la configuración durante una ejecución Tier 2 | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"` (una ejecución Tier 2 activa los recopiladores con credenciales; los datos de inicio de sesión proceden de variables de entorno que el operador define en su propia consola, nunca del chat ni de la línea de comandos) |
| Volver a evaluar las reglas sin conexión (sin contacto con el objetivo) | `python -m axoltek.patch.hardening_rules <eng>` |
| Usar otra carpeta de reglas | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| Comprobar solo los archivos de reglas | `python -m axoltek.patch.hardening_rules --validate-only` |
| Nueva comparación sin conexión de todo (vulnerabilidades, fin de vida, refuerzo); la forma con el ejecutor también regenera el informe | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` o `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| Generar el informe | `python -m axoltek.report.cli render <eng>` |

**Dónde se guardan los resultados.** Configuración recopilada: `<eng>/assets/host-config.json`.
Cada comando remoto que ejecutó el recopilador:
`<eng>/evidence/credentialed/<run_id>/commands.jsonl`. Un hallazgo agrupado por cada regla
fallida: `<eng>/findings/f-harden-NN-*.md` (`F-HARDEN-NN`, `confidence: confirmed
(credentialed)`). Un resultado por regla, incluidas las aprobadas:
`<eng>/evidence/check-results.jsonl`. El informe los muestra en la línea de trabajo de endpoints en
`<eng>/report/`.

**Nivel.** La recopilación es Tier 2 (autorización por escrito, ejecución aprobada, aprobación de
la clave de host en Linux, sudo solo con la doble aceptación). La evaluación de reglas es Tier 1 y
sin conexión.

**Cómo verificar.** El comando muestra `hardening: N finding(s)`. Abra
`evidence/check-results.jsonl` y confirme que cada regla tiene un resultado. Una regla muestra
`not_evaluated` cuando no se pudo leer el ajuste: indíquelo como «no comprobado», nunca como
aprobado. Si falta un host en `host-config.json`, su inicio de sesión falló; el motivo aparece en
**Resultados con credenciales**.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `help.cred.wizard.title` | Look inside your computers | Revisar el interior de sus equipos |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `wiz.cw_res_title` | Credentialed results | Resultados con credenciales |
| `help.cred.results.title` | Credentialed results | Resultados con credenciales |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | Volver a comprobar con datos recientes |
<!-- labels:end -->
