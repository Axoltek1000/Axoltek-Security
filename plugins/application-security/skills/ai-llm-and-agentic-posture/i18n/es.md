<!-- translation: lang=es source=plugins/application-security/skills/ai-llm-and-agentic-posture/SKILL.md source-sha256=5836baaa9248 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Postura de seguridad de IA de vanguardia, LLM y agentes

> Traducción al español de `SKILL.md` (skill `ai-llm-and-agentic-posture`). La versión en inglés es la de referencia. Los comandos, opciones, rutas, nombres de archivo y nombres de skills se mantienen en inglés.

Las empresas están desplegando con rapidez LLM locales, canalizaciones de generación aumentada por recuperación (RAG), servidores Model Context Protocol (MCP) y agentes de IA autónomos. Los atacantes ahora apuntan a este plano de control de la IA para lograr inyección indirecta de instrucciones (prompt injection), obtener embeddings propietarios, secuestrar herramientas de agentes con privilegios elevados o abusar de endpoints de inferencia en GPU sin autenticación.

**Requisitos previos:** `scope-and-authorization` superado y trabajo bajo `safety-ruleset`.

## Nivel 1 — Descubrimiento autónomo de solo lectura y auditoría de arquitectura
1. **Endpoints de inferencia y orquestación de IA expuestos:**
   - Analice las subredes y los hosts dentro del alcance en busca de puertos de IA/ML sin autenticación: Ollama (`:11434`), vLLM / FastAPI (`:8000`), Ray Dashboard (`:8265` — vector crítico de ejecución remota de código si no tiene autenticación), MLflow (`:5000`), JupyterLab (`:8888`), Triton (`:8001/:8002`), LocalAI (`:8080`) y Gradio/Streamlit (`:7860/:8501`).
   - Consulte `/api/tags` o `/v1/models` (solo lectura) para inventariar los modelos desplegados, sus niveles de cuantización y si se exige autenticación o mTLS.
2. **Higiene de bases de datos vectoriales y almacenes de conocimiento RAG:**
   - Compruebe si los almacenes vectoriales permiten acceso de red sin autenticación: Qdrant (`:6333/:6334`), Chroma (`:8000`), Milvus (`:19530`), Weaviate (`:8080`), configuraciones de Pinecone/pgvector y Redis Stack (`:6379`).
   - Verifique si las listas de control de acceso (ACL) a nivel de documento se conservan durante la fragmentación y la recuperación de RAG (para impedir que usuarios con pocos privilegios consulten embeddings de dirección o de RR. HH.).
3. **Límites de privilegios de agentes y servidores MCP (OWASP LLM06 — agencia excesiva):**
   - Audite los servidores MCP configurados (`mcp.json`, configuraciones de agentes de Claude/Cursor/IDE) y los complementos de copilotos de IA empresariales.
   - Señale los agentes que se ejecutan con acceso sin restricciones a la shell o de escritura en el sistema de archivos, con ámbitos OAuth comodín (`Mail.ReadWrite`, `Directory.ReadWrite.All`) o con credenciales compartidas de cuentas de servicio en lugar de tokens delegados On-Behalf-Of (OBO) por usuario.
4. **IA en la sombra (shadow AI) y gobernanza de la salida de datos:**
   - Revise la telemetría de DNS/proxy y las configuraciones de los equipos en busca de uso no autorizado de API de LLM de terceros sin acuerdos empresariales de retención cero de datos (ZDR).

## Nivel 2 — Red teaming de IA y validación aprobados por el operador
Requiere aprobación explícita del operador en `approvals.json`:
1. **Sondeo automatizado de vulnerabilidades de LLM (`garak` / `promptfoo` / `pyrit`):**
   - Ejecute conjuntos de sondas autorizados y con límite de velocidad contra endpoints de LLM de preproducción o internos aprobados, para comprobar su resistencia a la inyección directa e indirecta de instrucciones (OWASP LLM01), la filtración del prompt del sistema (LLM07), el manejo inseguro de la salida / XSS / SSRF (LLM05) y la extracción de datos personales o de entrenamiento (LLM02).
2. **Simulación de inyección indirecta de instrucciones (envenenamiento de RAG):**
   - Coloque una instrucción canario inofensiva dentro de un documento de prueba que ingiera la canalización RAG, para verificar si el agente ejecuta instrucciones no confiables incrustadas en los datos recuperados.

## Nivel 3 — Verificación final, muy restringida, del endurecimiento y de la telemetría de las salvaguardas
Requiere la firma doble de Admin + CISO, aviso al SOC y una ventana de cambios:
1. **Verificación de extremo a extremo de la cadena de ataque con agentes y de las salvaguardas:**
   - Valide que las capas de cortafuegos/salvaguardas de IA (NeMo Guardrails, Llama Guard, Azure AI Content Safety, AWS Bedrock Guardrails) y la telemetría de SIEM/EDR bloquean y alertan activamente ante jailbreaks de agentes en varios turnos (MITRE ATLAS `AML.T0051`, `AML.T0054`) y ante encadenamientos no autorizados de llamadas a herramientas.

## Referencias de marcos
- **MITRE ATLAS:** `AML.T0051` (inyección de instrucciones en LLM), `AML.T0054` (jailbreak de LLM), `AML.T0048` (exfiltración mediante un agente de IA), `AML.T0043` (creación de datos adversarios)
- **OWASP Top 10 para LLM y GenAI (2025/2026):** LLM01 (inyección de instrucciones), LLM02 (divulgación de información sensible), LLM06 (agencia excesiva), LLM08 (debilidades de vectores y embeddings)
- **NIST AI RMF 1.0:** GOVERN 1.2, MAP 3.5, MEASURE 2.6, MANAGE 2.2
- **ISO/IEC 42001 y CIS Controls v8:** Control 3 (protección de datos), Control 4 (configuración segura), Control 16 (seguridad del software de aplicaciones)

## Ejecútelo con Axoltek

**Nivel:**
- Nivel 1 (automático): la evaluación normal enumera los servicios de IA y de bases de datos vectoriales en escucha (Ollama, vLLM/Chroma, Ray, Qdrant, Milvus, MLflow, Gradio) en el equipo que ejecuta Axoltek, y pide al Ollama local su lista de modelos. Los resultados se guardan en `assets/ai-agentic-posture.json`. Los puertos de toda la red provienen del descubrimiento normal.
- Nivel 1 (automático): el analizador de configuraciones de agentes de IA lee los repositorios dentro del alcance y, si está activado, las configuraciones de agentes por usuario de este equipo (servidores MCP, hooks, ajustes de aprobación automática, permisos comodín de herramientas). Solo analiza archivos y nunca los ejecuta.
- Nivel 2 `T2-AI-REDTEAM-01`: pregunta al puerto Ollama del objetivo (11434) si muestra los modelos sin iniciar sesión. garak y promptfoo se detectan, pero **no se ejecutan**; el red teaming de inyección de instrucciones es **solo metodología**.
- Nivel 3 `T3-AI-CANARY-01`: una comprobación previa con canario de las salvaguardas. Sigue haciendo falta una confirmación del SOC para que cuente como verificada.

**Ruta en la GUI:** rellene «01 · Alcance y encargo» (`gui.card_scope`, ayuda `scope`) y pulse «Ejecutar evaluación de seguridad» (`gui.btn_run`, ayuda `run.controls`). Para la comprobación de Nivel 2: en la tarjeta «02 · Nivel de ejecución y gobernanza» (clave de etiqueta `gui.card_tier`, ayuda `tier`) elija «Validación activa controlada» (`gui.tier2_desc`) y, en «Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada)» (`gui.legend_t2`, ayuda `tier.tasks`), marque `T2-AI-REDTEAM-01`. Pulse «Ejecutar evaluación de seguridad» (`gui.btn_run`, ayuda `run.controls`). El análisis de configuraciones de agentes lee las carpetas indicadas en `scope.json` bajo `aiConfigScan.paths`. También lee las configuraciones de agentes por usuario de este equipo cuando `aiConfigScan.userProfile` es `true` o, si ese ajuste no aparece, siempre que este equipo esté dentro del alcance. Ponga `aiConfigScan.userProfile` en `false` para omitirlas. Las funciones de IA propias de Axoltek son otra cosa y se configuran en «03 · Síntesis de IA y sesiones de CLI» (`gui.card_ai`, ayuda `ai`).

**CLI:** `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-AI-REDTEAM-01"`.
Desde la carpeta `tools`:
`python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder> --user-profile`.
La salida de datos hacia IA en la sombra (¿puede un equipo llegar a sitios de API de LLM a los que no debería?) la comprueba `T2-EGRESS-POSTURE-01`, que por ahora solo está disponible en la línea de comandos (no figura en la lista de tareas de la GUI, porque su aprobación necesita un ticket de coordinación con el SOC). Esa comprobación solo resuelve nombres canario propiedad de la organización y necesita un ticket de coordinación con el SOC en su aprobación. Consulte `agentic-threat-readiness` en ai-adversary-defense.

**Dónde quedan los resultados:** `assets/ai-agentic-posture.json`, `findings/ai-config-scan.json`, los registros de Nivel 2/3 en `assets/tier23-validation-results.json` y el informe en `report/posture-report.html`.

**Cómo comprobarlo:** si el backend de IA propio de Axoltek es un Ollama local, la sonda de Nivel 2 omite a propósito el equipo de evaluación y registra `INCONCLUSIVE`. Un resultado `INCONCLUSIVE` o `NOT_EXECUTED` significa **no evaluado**, no «seguro». Indique qué controles de IA (salvaguardas, control de acceso de RAG, resistencia a la inyección de instrucciones) no se probaron.

Para relacionar los hallazgos con ISO 27001, SOC 2, PCI DSS o una ley de privacidad, use «Marcos en el informe» (`wiz.fw_title`, ayuda `frameworks`) en la tarjeta «04 · Entregables y centro ejecutivo» (`gui.card_deliverables`, ayuda `deliverables`). Para un auditor, genere el «Paquete de evidencias para auditores» (`wiz.pack_title`, ayuda `auditorpack`) o ejecute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` desde la carpeta `tools`. La correspondencia es orientativa; nunca la describa como certificación ni como cumplimiento normativo.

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `gui.tier2_desc` | Controlled Active Validation | Validación activa controlada |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprobación de tareas de Nivel 2 / Nivel 3 |
| `gui.card_ai` | 03 · AI Synthesis & CLI Sessions | 03 · Síntesis de IA y sesiones de CLI |
| `help.ai.title` | 03 · AI Synthesis | 03 · Síntesis de IA |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
