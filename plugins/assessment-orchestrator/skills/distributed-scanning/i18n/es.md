<!-- translation: lang=es source=plugins/assessment-orchestrator/skills/distributed-scanning/SKILL.md source-sha256=a98bcdb3ebbb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Análisis distribuido (varias sedes, un solo informe)

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Algunas redes no se pueden ver desde un único lugar: una oficina central, una VLAN del centro de datos y una sucursal, cada una detrás de su propio cortafuegos. El análisis distribuido coloca un pequeño equipo **recopilador** dentro de cada segmento y mantiene un **agregador** central. Cada recopilador ejecuta el encargo normal y protegido para su propia porción del alcance. El agregador solo lee lo que le devuelven los recopiladores, comprueba que nada se ha modificado por el camino y genera un único informe.

**Requisitos previos:** se ha superado `scope-and-authorization` para **todo** el entorno y una persona ha firmado el alcance maestro. Cada recopilador respeta `safety-ruleset` exactamente igual que una ejecución local.

## La idea de seguridad en una línea

La distribución **divide** el alcance autorizado; nunca lo **amplía**. Una porción que nombre cualquier dirección fuera del alcance maestro hace que se rechace toda la división, sin ninguna salida parcial. Después, el guard de cada recopilador aplica su porción como cualquier alcance local.

Lo que pasa sin cambios a cada recopilador: la lista de exclusiones, el límite de velocidad, la ventana de pruebas y los periodos de bloqueo, la retención, la gobernanza de Nivel 3, la señal `STOP` (por recopilador), el control de la recopilación con credenciales (`credentialedScope`, el registro `authorization` y la elección de marcos) y el registro de evidencias de solo adición y encadenado por hashes.

Lo que nunca viaja en una porción ni en un paquete: contraseñas, claves o frases de contraseña. El operador de cada recopilador introduce los datos de inicio de sesión para su propia ejecución, en la GUI o en su propio terminal. Nunca los pida en el chat.

## Cómo funciona

1. **Planifique la división.** Escriba `scope.master.json` (esquema `axoltek.distributed-scope/1`): todo el entorno autorizado más una lista `collectors` que asigna a cada recopilador un `id`, una etiqueta `site` y sus `inScopeCidrs` / `inScopeHosts`. Una persona lo revisa.
2. **Apruebe las identidades de los servidores una sola vez, de forma central (solo para comprobaciones con credenciales en Linux).** Las claves de host SSH se aprueban en el encargo maestro. La división entrega a cada recopilador solo las claves aprobadas de sus propios hosts y vincula ese archivo a la porción firmada, de modo que si se sustituye el archivo de claves durante el traslado, el recopilador SSH se detiene. Un recopilador cuya porción llegó con claves no puede aprobar claves nuevas localmente: apruébelas en el maestro y vuelva a dividir.
3. **Divida y firme.** `New-CollectorScope.ps1` escribe un `<id>/scope.json` por recopilador y, con `-SignWith`, firma cada uno con la clave del operador para que el guard del recopilador compruebe la firma antes de ejecutar. Firme siempre: una carpeta de porción sin firmar podría manipularse durante el traslado.
4. **Ejecute cada recopilador.** Copie la porción en el recopilador y ejecute allí el encargo normal (GUI o `run-engagement.ps1`). Las reglas de niveles se aplican por recopilador: las tareas de Nivel 2 necesitan la aprobación humana propia de ese recopilador.
5. **Exporte un paquete firmado.** `Export-CollectorBundle.ps1` empaqueta el encargo terminado (porción del alcance, cadena y archivos de evidencias, activos, hallazgos, registro de actividad) en un único `.tgz` y firma su manifiesto con la clave del recopilador. Se niega a escribir en una carpeta sincronizada con la nube.
6. **Traslade los paquetes sin conexión.** Copie los archivos `.tgz` al agregador mediante soportes extraíbles u otra transferencia de archivos aprobada. Todavía no existe un transporte por red entre los recopiladores y el agregador.
7. **Agregue.** `Invoke-Aggregator.ps1` comprueba la firma de cada paquete con la clave pública fijada para ese recopilador, vuelve a comprobar el hash del contenido, recorre la cadena de hashes de las evidencias y vuelve a calcular el hash de cada archivo. Un paquete que no supera alguna comprobación queda en **cuarentena** y fuera del informe, y el código de salida es distinto de cero. Los paquetes válidos se combinan por recopilador (`evidence/collectors/<id>/`, `assets/<id>/` y archivos `findings/<id>__<name>`), la cadena de cada recopilador se conserva byte a byte y el agregador escribe encima su propia cadena de referencias. Después ejecuta la correlación de vulnerabilidades sin conexión sobre los datos combinados (sin contactar con objetivos) y genera un único informe con una sección de cobertura por recopilador.

## Informar con honestidad

- Diga qué recopiladores se aceptaron y cuáles quedaron en cuarentena, y por qué. Una sede en cuarentena **no está evaluada** en este informe; no está «limpia».
- Los «rangos evaluados» combinados son la unión de lo que los recopiladores ejecutaron realmente, nunca el alcance maestro por defecto.
- Los hosts que un recopilador encontró fuera de su porción siguen siendo **propuestas** en ese recopilador. Para cubrirlos, una persona amplía el maestro y vuelve a dividir.
- Una firma demuestra que un paquete procede de quien tiene la clave de ese recopilador y que no se modificó después. No demuestra que el propio equipo recopilador fuera de confianza.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Todavía no hay ninguna tarjeta de análisis distribuido en la GUI. Cada recopilador usa la GUI normal para su propia ejecución («01 · Alcance y encargo», `gui.card_scope`, ayuda `scope`; «Ejecutar evaluación de seguridad», `gui.btn_run`, ayuda `run.controls`), con su porción copiada como `scope.json` del encargo. Por ahora, dividir, exportar y agregar son pasos de línea de comandos.

**CLI.** Ejecute desde la raíz del repositorio (los comandos `python -m`, desde `tools/`):

| Paso | Comando |
|---|---|
| Dividir el alcance maestro (falla en modo cerrado) y firmar cada porción | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| La misma división sin firmar (solo laboratorio) | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| Ejecutar en cada recopilador: planificar y después ejecutar | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json` y después añada `-Execute` |
| Exportar el paquete firmado en cada recopilador | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| Comprobar un paquete antes de enviarlo | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| Agregar y generar un único informe | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| Verificar cualquier cadena de evidencias | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| Ejecución de práctica con datos inventados (sin análisis; no es un entregable) | `python -m axoltek.distributed.demo <empty practice folder>` |

El archivo de confianza enumera la clave pública de cada recopilador: `{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`. Todavía no existe ningún comando para generar claves: cree las claves Ed25519 del recopilador y del operador con las herramientas de claves habituales de su organización y mantenga las claves privadas fuera de carpetas compartidas o sincronizadas. Nunca use `-AllowUnsigned` ni `-DemoMode` en un encargo real.

**Dónde queda cada cosa.** Porciones: `<slices folder>/<id>/scope.json` (más `scope.json.sig` y, cuando se aprobaron claves en el maestro, el archivo filtrado `credentialed/ssh-host-keys.json`). Paquetes: `<bundle folder>/collector-<id>-<engagement>-<time>.tgz`. Encargo combinado: `<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl` (cada cadena original), `<merged folder>/evidence/evidence-manifest.jsonl` (la cadena de referencias del agregador) y el informe en `<merged folder>/report/`.

**Nivel.** Dividir, exportar, verificar y agregar no tocan ningún objetivo y no necesitan nivel. Cada ejecución de un recopilador es de Nivel 1, 2 o 3 según su propia porción y sus aprobaciones.

**Cómo verificarlo.** `New-CollectorScope.ps1` se niega, sin generar salida, cuando alguna porción va más allá del maestro. `Invoke-Aggregator.ps1` termina con un valor distinto de cero cuando algún paquete ha quedado en cuarentena; lea su salida JSON (`accepted` y `quarantined`; cada entrada en cuarentena enumera sus `errors`). La sección de integridad de las evidencias del informe muestra intacta la cadena de cada recopilador aceptado. `chain_verify` y `bundle verify` solo terminan con `0` cuando todo es correcto.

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
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
<!-- labels:end -->
