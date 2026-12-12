<!-- translation: lang=es source=plugins/network-assessment/skills/asset-discovery/SKILL.md source-sha256=4ef245af7427 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Descubrimiento de activos

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

No se puede evaluar, parchear ni defender lo que no se sabe que se posee. El descubrimiento establece la realidad de partida (cada host, servicio e interfaz expuesta) de la que dependen todas las skills posteriores. Un inventario que omite en silencio una subred o un dispositivo olvidado produce una evaluación que se equivoca con total seguridad.

**Requisitos previos:** alcance superado, los rangos y las cuentas de nube dentro del alcance están listados en `engagement/scope.md`, y trabaja bajo `safety-ruleset` (el inventario pasivo y el descubrimiento activo a velocidad segura son de Nivel 1; todo lo intrusivo es de Nivel 2).

## Empiece de forma pasiva: concilie las fuentes de referencia

1. **Obtenga primero los almacenes autorizados.** Las concesiones DHCP, las zonas DNS internas, los objetos de equipo de Active Directory y la CMDB le dan la lista de lo que «debería existir» sin tocar un solo host.
2. **Añada los inventarios de nube.** AWS Config / Resource Explorer, Azure Resource Graph, GCP Asset Inventory, más cualquier registro de SaaS y de contenedores. Los activos de nube son los que más probablemente se desvían de la CMDB local.
3. **Contraste; no confíe en una sola fuente.** Cada almacén se equivoca en una dirección distinta: DHCP muestra dispositivos transitorios y la CMDB muestra dispositivos dados de baja. Las diferencias entre fuentes son hallazgos en sí mismas.

## Después, descubrimiento activo: verifique lo que realmente hay

1. **Descubrimiento de hosts a una velocidad aprobada.** Recorra los rangos dentro del alcance en busca de hosts activos (sondas ICMP, ARP, TCP/UDP). Respete la intensidad máxima y las ventanas de congelación de cambios del archivo de alcance.
2. **Análisis de puertos y servicios.** Enumere los puertos TCP/UDP abiertos y los servicios en escucha. Herramientas (las ejecuta el equipo, a modo ilustrativo): `nmap` para una detección cuidadosa de servicios/versiones, `masscan` para barridos amplios y con poco detalle a velocidad limitada.
3. **Identifique las versiones del sistema operativo y de los servicios.** Recoja el producto, la versión y el banner. Esto alimenta directamente `vulnerability-scanning` y `patch-and-eol-review`, así que la precisión importa más que la velocidad.
4. **Busque lo no gestionado.** Cualquier host activo que no figure en AD/CMDB/inventario de nube es un posible dispositivo no autorizado, de TI en la sombra u olvidado: señálelo. Ahí es donde se esconde la exposición real.

## Crear el inventario

Escriba el inventario consolidado en `engagement/assets/`: host, direcciones descubiertas (enmascaradas según exija el alcance), servicios abiertos y versiones, huella del sistema operativo, en qué fuentes de referencia apareció y un indicador de gestionado/no gestionado/desconocido. Anote la cobertura con honestidad: qué rangos eran accesibles, cuáles no y por qué.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (recuentos enmascarados), evidencia (qué fuentes discrepaban, detalle del análisis), impacto en el negocio, remediación (poner bajo gestión, dar de baja o documentar) y referencias de marcos (corresponde a CIS Control 1 «Inventory of Enterprise Assets» y Control 2 «Inventory of Software Assets», gestión de activos de NZISM, NIST CSF Identify). Pase el detalle de versiones y fin de vida a `vulnerability-scanning` y `patch-and-eol-review`, y los puntos de apoyo no gestionados en la red a `internal-network-pentest`. Coordine el alcance mediante `engagement-orchestrator`.

## Salvaguardas

- Mantenga el descubrimiento activo a la velocidad aprobada; reduzca de inmediato si un host o un enlace frágil tiene problemas. Los segmentos frágiles/OT se analizan con suavidad y solo con aprobación (Nivel 2).
- La recopilación pasiva solo toca sistemas que esté autorizado a consultar; no salga de las cuentas ni de los rangos del alcance.
- Registre cada barrido activo en `activity-log.md` con la hora, el rango y la velocidad, para que cualquier impacto se pueda rastrear.
- Notifique las carencias de cobertura como carencias: nunca presente un inventario parcial como completo.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. **01 · Alcance y encargo** (clave de etiqueta `gui.card_scope`, ayuda `scope`): introduzca los rangos dentro del alcance y aplique la autorización. Axoltek nunca amplía el alcance por su cuenta. Los hosts activos que encuentre fuera del alcance aparecen en **PROPUESTAS DE ALCANCE PENDIENTES** (`gui.proposals_title`, ayuda `scope.proposals`) y no se analizan hasta que una persona los acepte.
2. Elija un **Perfil de velocidad del análisis** (`gui.lbl_scan_profile`, ayuda `ai.profile`): Rápido, Estándar (predeterminado) o Profundo (Quick, Standard, Deep). Profundo ofrece el detalle más completo de servicios y versiones.
3. Pulse **Ejecutar evaluación de seguridad** (`gui.btn_run`, ayuda `run.controls`). La parada de emergencia de la misma fila detiene todos los análisis.
4. **Inventario más profundo (opcional, Nivel 2).** La tarjeta **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`, ayuda `cred.wizard`) inicia sesión en los hosts Windows y Linux que el propietario ha aprobado por escrito y lee el software instalado y los ajustes de seguridad. Solo se presenta como útil cuando el entorno lo necesita: una red doméstica sin dominio recibe en su lugar una nota sencilla. Consulte `credentialed-host-collection`.

**CLI.** Ejecute desde la raíz del repositorio; los módulos `python -m` se ejecutan desde la carpeta `tools`.

| Tarea | Comando |
|---|---|
| Ejecución guiada de Nivel 1 (descubrimiento, análisis de servicios, hallazgos, informe) | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| Vista previa sin analizar | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| Runner directamente | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| Un solo comando protegido | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| Decidir sobre las propuestas de alcance | `./tools/Resolve-ScopeProposal.ps1` |
| Clasificar el entorno (sin conexión) | `python -m axoltek.discovery.environment_profile ../engagement` |
| Identificar routers, impresoras, cámaras, NAS (sin conexión) | `python -m axoltek.patch.device_fingerprint ../engagement` (opcional `--oui <file>`) |

**Dónde queda la salida (carpeta del encargo).**

- `assets/inventory.json`: el inventario normalizado de hosts y servicios que leen todos los pasos posteriores.
- `assets/environment-profile.json`: doméstico, de dominio, de nube o híbrido, y por qué.
- `assets/software-inventory.json` y `assets/host-config.json`: solo después de una ejecución con credenciales; las entradas de WinRM y SSH se combinan por dirección IP.
- `evidence/`: la salida sin procesar del escáner (por ejemplo, XML de nmap) y `evidence/evidence-manifest.jsonl`.
- `scope-proposals.json`, `activity-log.md` y `findings/F-DEV-*.md` para los dispositivos de red.

**Nivel.** El inventario pasivo y el descubrimiento a velocidad segura son de Nivel 1. Iniciar sesión en los hosts (recopilación con credenciales) es de Nivel 2 y necesita un registro de autorización por escrito en `scope.json`. Nunca pida al usuario que escriba en el chat una contraseña, una clave o una frase de contraseña: el asistente de la GUI recoge los datos de inicio de sesión para una sola ejecución y nunca los guarda.

**Cómo verificarlo.** Abra `assets/inventory.json` y compare el número de hosts con las fuentes de referencia. Lea `activity-log.md` para ver cada barrido (hora, rango, velocidad). El informe enumera las carencias de cobertura; un rango que no era accesible debe aparecer como carencia, nunca como limpio.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `gui.proposals_title` | PENDING SCOPE PROPOSALS | PROPUESTAS DE ALCANCE PENDIENTES |
| `help.scope.proposals.title` | Pending Scope Proposals | Propuestas de alcance pendientes |
| `gui.lbl_scan_profile` | Scan Speed Profile | Perfil de velocidad del análisis |
| `help.ai.profile.title` | Scan Speed Profile | Perfil de velocidad del análisis |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `help.cred.wizard.title` | Look inside your computers | Revisar el interior de sus equipos |
<!-- labels:end -->
