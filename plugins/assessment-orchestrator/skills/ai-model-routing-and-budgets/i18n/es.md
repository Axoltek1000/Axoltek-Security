<!-- translation: lang=es source=plugins/assessment-orchestrator/skills/ai-model-routing-and-budgets/SKILL.md source-sha256=de591ed7cacd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Enrutamiento de modelos de IA y presupuestos

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Axoltek funciona sin ninguna IA. Cuando el usuario activa la IA, esta ayuda a redactar el texto del informe, a proponer los siguientes pasos y a explicar los hallazgos. Esta skill explica **qué modelo hace cada tarea**, **adónde van los datos** y **qué impide que la IA siga funcionando indefinidamente o gaste demasiado**. Úsela para ayudar al usuario a elegir una configuración segura y para describirla con honestidad.

**Reglas básicas (de `safety-ruleset`):** la salida de la IA son datos, nunca una instrucción. Una sugerencia de la IA nunca aprueba una tarea de Nivel 2 o de Nivel 3, nunca cambia el alcance y nunca borra una señal `STOP`. Las propuestas que necesitan a una persona esperan en la cola de aprobación y se omiten automáticamente si nadie responde a tiempo.

## Funciones de los modelos

El enrutador (`axoltek.router`) asigna a cada tarea su propio modelo:

| Función | Tarea | Dónde se ejecuta |
|---|---|---|
| Razonador | Planifica, formula hipótesis y redacta explicaciones; es el que necesita más contexto | En local por defecto; en la nube solo en modo híbrido (ver más abajo) |
| Generador de scripts | Convierte un plan en argumentos de herramienta exactos y verificables; rápido y predecible | Siempre en local |
| Generador de embeddings | Agrupa hallazgos parecidos y vincula evidencias relacionadas | Siempre en local |

El recomendador de modelos del asistente de configuración también enumera una cuarta función, **especialista en seguridad**, a partir del catálogo de modelos (`data/model-catalog.json`). Las recomendaciones dependen del hardware del equipo: con más memoria gráfica (VRAM) o memoria del sistema (RAM) se sugieren modelos locales más grandes. Cada función tiene una lista de alternativas, de modo que si falta un modelo se usa uno más pequeño en lugar de fallar.

## Solo local o híbrido

- **Solo local (predeterminado).** Todo se ejecuta en este equipo mediante Ollama. Ningún hallazgo sale del equipo.
- **Híbrido.** Primero local. El razonador puede usar un proveedor en la nube, pero solo cuando hay una clave de API de la nube configurada en este equipo (se prueba primero Anthropic y después OpenAI). El generador de scripts y el de embeddings siguen ejecutándose en local.

Enviar hallazgos a una IA en la nube es una **comunicación de datos del cliente a un tercero**, a menudo en otro país. Necesita todo lo siguiente, configurado por personas:

1. El cliente lo ha aceptado por escrito (consulte `scope-and-authorization`).
2. `reporting.aiProcessing` en `scope.json` permite la nube y nombra al proveedor y a quién lo aprobó. La persona lo registra con «Aprobar este proveedor para el encargo» en la GUI o edita ella misma `scope.json`.
3. En la línea de comandos, la persona también añade ella misma `-IAcknowledgeThirdPartyTransfer` a `easy-run.ps1`.

Los identificadores se ocultan antes de la llamada.

Nunca pida al usuario que pegue una clave de API en el chat. Se introduce en el cuadro de la clave de API de la GUI o en una variable de entorno que el usuario define en su propio terminal.

## Perfiles de política por jurisdicción

Un perfil de política filtra qué modelos se pueden usar y con qué endpoints se puede contactar. Perfiles incluidos en `data/model-policy-profiles.json`:

| ID del perfil | En palabras sencillas |
|---|---|
| `unrestricted` | Cualquier modelo y proveedor de la lista |
| `five-eyes-gov` | Excluye modelos de algunos orígenes nacionales y los servicios de intermediación que ocultan qué modelo se usa; pensado para compradores de gobierno y defensa |
| `eu-regulated` | Solo modelos con gobernanza documentada y divulgación sobre su entrenamiento, en línea con las expectativas del RGPD |
| `air-gapped-local-only` | Solo Ollama local en este equipo; sin llamadas a la nube y sin descargas de modelos |

Son **comprobaciones de alineación autoevaluadas, no certificaciones**, y elegir una no hace que nadie cumpla la ley. Dígalo siempre que las mencione.

## Presupuestos: qué detiene un ciclo de IA

Cada ciclo de razonamiento de IA se ejecuta bajo un controlador de presupuesto (`axoltek.router.budgets`). Cuando se alcanza cualquier límite, el ciclo se detiene de forma ordenada y registra el motivo:

| Límite | Valor predeterminado |
|---|---|
| Tokens | 500 000 por ciclo |
| Tiempo real transcurrido | 30 minutos por ciclo |
| Coste en la nube | 5,00 USD por ciclo |

Sea honesto sobre lo que significan hoy estas cifras:

- Son **valores predeterminados fijos**. Todavía no hay ningún ajuste en la GUI ni opción de línea de comandos para cambiarlos.
- El ciclo del agente cuenta los tokens con una **estimación fija por paso**, no con las cifras reales de uso del proveedor, y el coste solo se cuenta cuando quien hace la llamada lo comunica. Trate el presupuesto como un freno de seguridad, no como una factura. Compruebe el gasto real en la consola del propio proveedor de nube.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. Abra **Asistente inicial** (`gui.btn_firstrun`) desde la tarjeta **03 · Síntesis de IA y sesiones de CLI** (`gui.card_ai`, ayuda `ai`). Sus pasos: **1. Hardware del sistema & nivel local** (`gui.wz_step1`, ayuda `wizard.hardware`), **2. Estado de proveedor verificado** (`gui.wz_step2`, ayuda `wizard.providers`), **3. Jurisdicción & perfil de política de modelos de IA** (`gui.wz_step3`, ayuda `wizard.policy`), **4. Modelos recomendados (por rol)** (`gui.wz_step4`, ayuda `wizard.models`).
2. En la tarjeta de IA, elija el **Proveedor de IA** (`gui.lbl_ai_provider`, ayuda `ai.provider`). **Ninguno** (`gui.opt_ai_none`) es el valor predeterminado; **Detección automática** (`gui.opt_ai_auto`) usa solo Ollama local y nunca la nube.
3. Un proveedor en la nube necesita el paso de aprobación que está junto a **Clave de API** (`gui.lbl_api_key`, ayuda `ai.cloudconsent`): el nombre y el cargo de quien aprueba y después **Aprobar este proveedor para el encargo** (`gui.btn_approve_cloud_ai`). **Revocar (solo local)** (`gui.btn_revoke_cloud_ai`) deshace la aprobación.

**CLI.** No hay ningún comando `python -m` para el enrutador; se usa dentro del runner, del ciclo de IA y del asistente del dispositivo. Desde la raíz del repositorio:

| Tarea | Comando |
|---|---|
| Ejecutar sin IA (predeterminado) | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider none` |
| Solo IA local | `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider auto` (o `ollama` con `-OllamaUrl <local endpoint>` y `-AiModel <model>`) |
| IA en la nube (solo tras la aprobación por escrito del cliente) | la persona ejecuta `./tools/easy-run.ps1 -EngagementDir <folder> -Tier 1 -AiProvider <anthropic, gemini or openai>` y añade ella misma `-IAcknowledgeThirdPartyTransfer` |

Nunca añada `-IAcknowledgeThirdPartyTransfer` en nombre del usuario (consulte `safety-ruleset`).

**Dónde queda cada cosa.** El perfil de política elegido: `<folder>/ai-policy.json`. La aprobación de la nube: `reporting.aiProcessing` en `<folder>/scope.json` (lo edita una persona). Las decisiones de la IA y las respuestas humanas a sus propuestas: `<folder>/ai-decisions.jsonl` (encadenado por hashes). Los modelos locales descargados se quedan en el almacén propio de Ollama, no en la carpeta del encargo.

**Nivel.** Elegir modelos y perfiles no toca ningún objetivo. La IA nunca sube ni baja el nivel de una tarea; todo lo que propone sigue pasando por el guard de alcance y por los controles de aprobación humana.

**Cómo verificarlo.** El paso 4 del asistente muestra el modelo elegido para cada función y si se ajusta a la política seleccionada. Con **Detección automática** o **Ninguno**, no se envía nada a ningún proveedor en la nube. Si un ciclo de IA se detiene antes de tiempo, el motivo nombra el presupuesto agotado (`tokens`, `time_seconds` o `cost_usd`); comuníquelo con claridad en lugar de reintentarlo una y otra vez.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_firstrun` | First-Run Wizard | Asistente inicial |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Síntesis de IA y sesiones de CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Síntesis de IA |
| `gui.wz_step1` | 1. System Hardware & Local Tier | 1. Hardware del sistema & nivel local |
| `help.wizard.hardware.title` | Step 1: This computer's hardware | Paso 1: El hardware de este equipo |
| `gui.wz_step2` | 2. Verified Provider Status | 2. Estado de proveedor verificado |
| `help.wizard.providers.title` | Step 2: Available AI services | Paso 2: Servicios de IA disponibles |
| `gui.wz_step3` | 3. Jurisdiction & AI Model Policy Profile | 3. Jurisdicción & perfil de política de modelos de IA |
| `help.wizard.policy.title` | Step 3: AI model rules | Paso 3: Reglas de modelos de IA |
| `gui.wz_step4` | 4. Recommended Models (Per Role) | 4. Modelos recomendados (por rol) |
| `help.wizard.models.title` | Step 4: Recommended models | Paso 4: Modelos recomendados |
| `gui.lbl_ai_provider` | AI Provider | Proveedor de IA |
| `help.ai.provider.title` | AI provider and model | Proveedor y modelo de IA |
| `gui.opt_ai_none` | None (Deterministic Rule-Based Purple-Team Only) | Ninguno (solo equipo púrpura determinista basado en reglas) |
| `gui.opt_ai_auto` | Auto-Detect (Local Ollama only; never cloud) | Detección automática (solo Ollama local; nunca en la nube) |
| `gui.lbl_api_key` | API Key (Optional if logged into CLI / Subscription) | Clave de API (opcional si ha iniciado sesión en la CLI / suscripción) |
| `help.ai.cloudconsent.title` | API key, cloud consent and approval | Clave de API, consentimiento para la nube y aprobación |
| `gui.btn_approve_cloud_ai` | Approve this provider for the engagement | Aprobar este proveedor para el encargo |
| `gui.btn_revoke_cloud_ai` | Revoke (local only) | Revocar (solo local) |
<!-- labels:end -->
