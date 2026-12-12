<!-- translation: lang=es source=plugins/resilience-and-response/skills/compromise-assessment/SKILL.md source-sha256=cc6c656afb98 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Evaluación de compromiso (`compromise-assessment`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Un análisis de vulnerabilidades limpio no demuestra que no haya nadie dentro. Esta skill busca lo
que deja un intruso: programas que llaman a casa a intervalos regulares, servicios y tareas
programadas nuevos, administradores nuevos, claves SSH nuevas, web shells y cuentas de nube o de IA
que gastan dinero que nadie aprobó. El resultado es un conjunto de pistas con un nivel de confianza
honesto, no un veredicto de que un sistema está «limpio» o «comprometido».

**Requisitos previos:** el alcance está aprobado; los hosts y las fuentes de registros dentro del
alcance constan en `engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. Recopilar
telemetría de solo lectura en el equipo que ejecuta Axoltek e importar registros que un
administrador ha exportado es Tier 1. Recopilar de otros equipos es Tier 2 y solo se hace mediante
el asistente de comprobaciones con credenciales o un paquete recopilador fijo y verificado por
hash. Eliminar malware, terminar procesos, bloquear tráfico o desactivar cuentas es contención, no
evaluación: delegue en `containment-and-dfir` (Tier 3, dos aprobadores).

## Recopile telemetría

- **Este equipo.** Sockets activos y el proceso detrás de cada uno (ruta, SHA-256, firma),
  persistencia (servicios, claves Run, tareas programadas) y la caché DNS.
- **Otros equipos.** Use `credentialed-host-collection` (Tier 2). El usuario escribe sus propios
  datos de inicio de sesión en el asistente de la GUI; Linux usa solo claves SSH y el usuario
  aprueba en la GUI la huella de la clave de host de cada equipo antes de la primera conexión. Una
  clave cambiada bloquea el host hasta que alguien compruebe el motivo. Nunca pida una contraseña
  en el chat y nunca ponga una en una línea de comandos.
- **Registros de red e identidad.** Importe exportaciones en lugar de entrar en los sistemas:
  `conn.log` de Zeek, `eve.json` de Suricata, registros DNS de Windows, EVTX de Windows guardados
  como XML o JSON, exportaciones de inicio de sesión de Entra, Unified Audit Log de Microsoft 365,
  AWS CloudTrail y registros de actividad de Azure. El contenido de los archivos se trata como
  información no confiable; se rechaza el XML con declaraciones DOCTYPE/ENTITY. Los
  identificadores pueden enmascararse con tokens estables antes de guardarlos.

## Analice

- **Clasificación de flujos.** Cada flujo saliente se etiqueta como MALICIOUS, SUSPICIOUS, UNKNOWN
  o LEGITIMATE. Una coincidencia con inteligencia de amenazas (abuse.ch, lista de salida de Tor)
  fija un mínimo de MALICIOUS que ninguna otra señal puede rebajar. Los binarios sin firmar en
  carpetas temporales y los procesos padre extraños aumentan la sospecha.
- **Beaconing (balizamiento).** Las conexiones regulares con poca variación (desviación típica
  dividida por el intervalo medio por debajo de 0,15 aproximadamente) parecen automatizadas. Muchos
  agentes de actualización también lo hacen, así que compruebe el proceso y el destino antes de
  calificarlo de hostil.
- **Categorías de salida.** Los destinos se clasifican en servicios de webhook, OAST, túnel y API
  de LLM, los canales que usa un intruso asistido por IA para exfiltrar o recibir órdenes.
- **Búsqueda posterior al parche.** Cuando un fallo con explotación conocida (KEV) se parchea tarde,
  busque entre la fecha de divulgación y el parche scripts nuevos en la raíz web, administradores
  locales o de AD nuevos, tareas, servicios y `authorized_keys` nuevos, y salidas sospechosas. Cada
  comprobación indica `pass`, `fail` o `not_assessed`, de modo que la falta de datos aparece como
  «No evaluado», nunca como aprobado.
- **Gasto en LLM.** A partir de exportaciones de uso de los proveedores (OpenAI, Anthropic, Azure
  OpenAI, Bedrock, LiteLLM): picos de gasto, claves nuevas, modelos nuevos, regiones nuevas y
  rotación de claves. Deliberadamente no se llama a las API de facturación.

**Las fuentes importan.** El clasificador y las listas de salida usan la caché local de
inteligencia. Compruebe primero su actualidad (`intel-feed-management`); unas fuentes
desactualizadas implican menos coincidencias, lo que no equivale a menos amenazas. Indíquelo en el
informe cuando la caché sea antigua.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (host
y proceso enmascarados), evidencia (registro del flujo, hash, entrada de persistencia, referencia a
la línea del registro), impacto en el negocio, remediación y referencias de marcos (técnica de
MITRE ATT&CK, NIST CSF 2.0 Detect DE.CM / DE.AE, CIS Control 13). La confianza es explícita:

- **Confirmado** solo cuando una persona ha revisado la evidencia; por ejemplo, el hash es malware
  conocido, la entrada de persistencia no tiene un responsable de negocio o el administrador nunca
  se aprobó.
- **Potencial** (`candidate`) para todo lo demás, incluida una etiqueta MALICIOUS del clasificador
  que nadie ha revisado todavía y balizas que pueden ser actualizadores legítimos.

Si encuentra indicios de una intrusión activa, deténgase y dígaselo claramente al usuario. Pase al
plan de respuesta a incidentes (`incident-response-readiness`) y a `containment-and-dfir`; ponga
en marcha allí los plazos de notificación de brechas.

## Salvaguardas

- Solo lectura. Nunca borre archivos, termine procesos, bloquee direcciones ni desactive cuentas
  desde esta skill. La contención es Tier 3 con dos aprobadores humanos identificados.
- Nunca ejecute el recopilador en modo demostración en un encargo real y nunca presente como
  resultados los flujos de ejemplo integrados.
- Nunca pegue en el chat registros en bruto, tokens, claves de API ni datos personales; enmascárelos
  según `safety-ruleset`. Registre cada paso en `activity-log.md`.
- Combínela con `detection-and-logging-coverage` (¿podrían haberlo visto?),
  `threat-intel-and-vuln-prioritisation` (KEV), `attack-graph-and-tempo` (con qué rapidez se
  movió) e informe a `engagement-orchestrator`.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS). Una
ejecución normal con **«Ejecutar evaluación de seguridad»** (`gui.btn_run`), seguida en la tarjeta
**«Secuenciador de ejecución y estado en vivo»** (`gui.card_stepper`, ayuda `stepper`), recopila
telemetría de llamadas a casa del equipo Windows que ejecuta Axoltek durante la fase de auditoría
del host. Después, el informe muestra la sección de flujos salientes y los flujos en el grafo de
ataque. Para otros equipos, use **Revisar el interior de sus equipos (comprobaciones con credenciales)**
(`wiz.cw_title`, ayuda `cred.wizard`, Tier 2).

Todavía no hay una tarjeta específica de compromiso. La GUI tiene un punto de datos de solo lectura
para los flujos, pero cuando no existe ningún archivo de telemetría devuelve flujos de ejemplo
integrados: nunca los cite como hallazgos. Use el informe o los archivos indicados más abajo.

**CLI.**

| Tarea | Comando |
|---|---|
| Recopilar la telemetría de este equipo (Windows, PowerShell 7) | `pwsh -File tools/runner/Invoke-CompromiseCollector.ps1 -EngagementDir ./engagement` (nunca añada `-DemoMode` en un trabajo real) |
| Regenerar el informe con los flujos | `python -m axoltek.report.cli render ../engagement` (desde la carpeta `tools`) |

La búsqueda posterior al parche y el análisis del gasto en LLM todavía no tienen comando propio;
llame a las funciones de Python desde la carpeta `tools`:

```
python -c "from axoltek.compromise import post_patch_hunt as h; b=h.load_collection('hunt-bundle.json'); assert b, 'hunt-bundle.json missing or empty'; print(h.write_hunt(h.run_post_patch_hunt(b, '2026-01-15', cve='CVE-YYYY-NNNNN'), '../engagement'))"
python -c "from axoltek.compromise import llm_spend as s; r=s.analyse_spend(s.import_usage('usage-export.csv')); print(s.write_spend_findings(r, '../engagement'))"
```

`hunt-bundle.json` contiene los datos que recopiló de cada equipo: un objeto por host (un único
objeto o una lista) o `{"hosts": [...]}`. Cada objeto de host tiene `hostname`, `collected_at`,
`web_root_files`, `local_admins` y/o `ad_admins`, `scheduled_tasks` y `services` (o una instantánea
`persistence`), `authorized_keys`, `connections` y `dns_cache`. Cualquier campo que omita deja esa
comprobación en `not_assessed`. Sustituya `2026-01-15` por la fecha en que se hizo pública la
debilidad y `CVE-YYYY-NNNNN` por su número CVE.

`hunt_for_kev_items` ejecuta la búsqueda para cada elemento KEV de
`engagement/intel/kev-emergency.json` marcado como parcheado, y solo propone actualizaciones de
estado.

**Dónde se guardan los resultados.** `engagement/assets/call-home-telemetry.json` y
`engagement/assets/persistence-inventory.json` (con `"synthetic": false` para datos reales),
entradas encadenadas por hash en `engagement/evidence/evidence-manifest.jsonl`,
`engagement/findings/post-patch-hunt.json`, `engagement/findings/llm-spend-anomalies.json` y el
informe en `engagement/report/`.

**Nivel.** Tier 1 para este equipo y para los registros importados. Tier 2 para la recopilación en
otros equipos (asistente con credenciales, aprobación de la clave de host, sin contraseñas en el
chat). La contención no forma parte de esta skill.

**Cómo verificar.** Compruebe `"synthetic": false` en el archivo de telemetría. En el informe, los
recuentos de flujos salientes deben coincidir con el archivo. Cada comprobación de la búsqueda debe
ser `pass`, `fail` o `not_assessed`; informe con honestidad de cada `not_assessed` como una carencia
en lo que se examinó. No presente `summary.verdict: clean` como «todo en orden» cuando
`summary.not_assessed` sea mayor que 0: indique cuántas comprobaciones no pudieron evaluarse y por
qué (normalmente, porque no se recopilaron los datos).

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_stepper` | Execution Stepper & Live Status | Secuenciador de ejecución y estado en vivo |
| `help.stepper.title` | Live status | Estado en vivo |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `help.cred.wizard.title` | Look inside your computers | Revisar el interior de sus equipos |
<!-- labels:end -->
