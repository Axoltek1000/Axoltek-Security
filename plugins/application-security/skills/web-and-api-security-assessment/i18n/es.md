<!-- translation: lang=es source=plugins/application-security/skills/web-and-api-security-assessment/SKILL.md source-sha256=6f8d8ba8c3ca status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Evaluación de seguridad de aplicaciones web y API

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Las aplicaciones web y las API son la superficie de ataque más expuesta de la organización y, para una organización de datos y geoespacial, las API *son* el producto: los endpoints de datos masivos, los servicios de mapas/teselas y las fuentes de integración conllevan más riesgo que cualquier interfaz por separado. Esta skill prueba las aplicaciones y servicios propios frente a las clases de ataque que realmente usan los atacantes y luego pasa cada carencia a remediación. Son pruebas internas autorizadas, no hacking oportunista.

**Requisitos previos:** alcance superado, las aplicaciones/API dentro del alcance y sus entornos (mejor de prueba/preproducción que reflejen producción) listados en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. La revisión pasiva, el rastreo (spidering), la inspección de TLS y el DAST en modo seguro son de Nivel 1. El fuzzing/inyección activos contra aplicaciones en producción son de Nivel 2 (aprobación humana): prefiera pruebas no destructivas y de solo lectura; nunca envíe cargas destructivas y nunca exfiltre datos. La denegación de servicio y las acciones destructivas están Prohibidas en todos los niveles.

## Diseñar la evaluación

1. **Primero, trace el mapa.** Siga OWASP WSTG: enumere endpoints, métodos, parámetros, flujos de autenticación y roles. Para las API, obtenga la especificación OpenAPI/Swagger y el esquema GraphQL; los endpoints que no se prueban son los que acaban vulnerados.
2. **Pruebe con y sin autenticación.** Ejecute sin autenticación para ver hasta dónde llega un atacante anónimo y después con autenticación, con cuentas de prueba de mínimo privilegio en los distintos roles, para sacar a la luz fallos de control de acceso (un usuario con pocos privilegios que llega a datos de privilegios altos).
3. **Cubra los Top 10.** OWASP Top 10: inyección, control de acceso roto, configuración de seguridad incorrecta, SSRF, fallos criptográficos. OWASP API Security Top 10: en especial BOLA/autorización rota a nivel de objeto (cambie un ID de objeto y confirme si se devuelve el registro de otro cliente), autenticación rota y autorización rota a nivel de propiedad de objeto.
4. **Compruebe TLS y la lógica de negocio.** Valide las versiones de TLS, los cifrados, la cadena de certificados y HSTS. Después pruebe los fallos de lógica que las herramientas no detectan: elusión de flujos de trabajo, asignación masiva, abuso de límites de velocidad y de cuotas en los endpoints de exportación de datos.

## Herramientas (las ejecuta el equipo, a modo ilustrativo)

OWASP ZAP (rastreo + análisis activo en modo seguro), Nikto (configuraciones incorrectas del servidor), nuclei (comprobaciones con plantillas) y testssl.sh (postura de TLS). Burp Suite es comercial: compruebe la licencia antes de depender de él. Registre herramienta + versión + fecha del conjunto de reglas/plantillas para el informe. Filtre el ruido; la salida de un escáner es una lista de pistas, no de hallazgos.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (endpoint/host enmascarado), evidencia (extracto de la solicitud/respuesta con los datos sensibles enmascarados, más su nota de validación), impacto en el negocio, remediación (control concreto: consultas parametrizadas, comprobación de autorización a nivel de objeto, cambio de cabecera/configuración) y referencias de marcos: ID de OWASP Top 10 y de API Security Top 10, ID de prueba de OWASP WSTG, CIS Controls v8 (16 seguridad del software de aplicaciones), NZISM, NIST CSF 2.0. Elimine duplicados por causa raíz; marque los resultados no verificados como `candidate` (plausible) hasta que se confirmen.

## Salvaguardas

- La inyección/fuzzing activos son de Nivel 2: deténgase para pedir aprobación, prefiera prueba/preproducción y demuestre con solo lectura (recupere un registro; no modifique ni vuelque la tabla).
- Nunca envíe cargas destructivas (DROP, DELETE masivo, XSS almacenado dirigido a usuarios reales) y nunca exfiltre datos para demostrar un hallazgo (Prohibido).
- Vigile si hay degradación; reduzca la intensidad si una aplicación tiene problemas. Registre cada sesión de pruebas en `activity-log.md`.
- Tome el alcance de `asset-discovery`, coordine los problemas de infraestructura con `vulnerability-scanning`, puntúe con `risk-scoring`, informe a `engagement-orchestrator` e instale herramientas con `tool-installer`.

## Ejecútelo con Axoltek

**Nivel:** la comprobación web integrada es un análisis de exposición con nuclei de cada host dentro del alcance que responde en un puerto web o TLS. De forma predeterminada es de Nivel 1 y se ejecuta automáticamente; el guard siempre elimina las etiquetas de plantilla `dos`, `intrusive`, `fuzz` y `brute` y rechaza las plantillas que envían cargas de explotación. El runner puede, en cambio, ponerlo en cola como Nivel 2 (`-NucleiTier 2` en `tools/runner/run-engagement.ps1`), con una tarea `T2-NUCLEI-<host>` por host que solo se ejecuta después de que una persona la apruebe. `T2-APPSEC-SCAN-01` es una tarea resumen de Nivel 2: cuenta lo que encontró nuclei. No ejecuta ZAP, Nikto ni ninguna prueba autenticada. El DAST autenticado, las pruebas de lógica de negocio y las comprobaciones BOLA/IDOR son **solo metodología**; Axoltek no tiene automatización integrada para ellas.

**Ruta en la GUI:** rellene la tarjeta «01 · Alcance y encargo» (`gui.card_scope`, ayuda `scope`) y pulse «Ejecutar evaluación de seguridad» (`gui.btn_run`, ayuda `run.controls`). El análisis web de Nivel 1 se ejecuta como parte de la evaluación normal. Para la tarea resumen de Nivel 2: en la tarjeta «02 · Nivel de ejecución y gobernanza» (clave de etiqueta `gui.card_tier`, ayuda `tier`) elija «Validación activa controlada» (`gui.tier2_desc`) y, en «Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada)» (`gui.legend_t2`, ayuda `tier.tasks`), marque `T2-APPSEC-SCAN-01`. Pulse «Ejecutar evaluación de seguridad» (`gui.btn_run`, ayuda `run.controls`).

**CLI:** `tools/easy-run.ps1` ejecuta la misma evaluación. Para el Nivel 2 añada `-Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-APPSEC-SCAN-01"`. La postura de TLS se puede comprobar a través del guard (Nivel 1):
`tools/runner/Invoke-SafeScan.ps1 -Tool testssl.sh -Target <in-scope host> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`.
Añadir `--phone-out` lo eleva a Nivel 2 (contacta con servidores CRL/OCSP de terceros). `-ToolArgs --phone-out` necesita `-Tier 2 -TaskId <task id>` y una aprobación para esa tarea en `<engagement>/approvals.json`. Sin ellos, el guard rechaza la ejecución. Los objetivos públicos (expuestos a internet) necesitan antes un registro de propiedad (`tools/Test-Ownership.ps1`).

**Dónde quedan los resultados:** la salida de nuclei en `evidence/nuclei_<host>.jsonl`; el JSON de testssl.sh en `evidence/defensive/testssl.sh/`; los resultados de Nivel 2 en `assets/tier23-validation-results.json`; los hallazgos en `findings/`; el informe en `report/posture-report.html`. Después de añadir evidencias, regenere los hallazgos y el informe: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` y luego `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre los resultados de herramientas ejecutadas por el guard (limitación conocida).** El guard guarda el JSON de cada herramienta en `evidence/defensive/<tool>/`, pero `tools/ConvertTo-Findings.ps1` actualmente solo lee el JSON de herramientas de la raíz de `evidence/`, y solo cuando el nombre del archivo contiene el nombre de la herramienta (por ejemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Hasta que se corrija, copie el archivo un nivel más arriba, mantenga el nombre de la herramienta en su nombre y después regenere los hallazgos y el informe. Dígale al usuario que lo ha hecho; no lo oculte. Copie, no mueva. El original en `evidence/defensive/<tool>/` sigue siendo la evidencia registrada en el manifiesto. Anote la copia, con su SHA-256 (`Get-FileHash`), en `activity-log.md`.

**Cómo comprobarlo:** cada hallazgo web del informe indica su plantilla de nuclei o su comprobación de testssl. Los resultados del escáner empiezan como `candidate`; confirme cada uno a mano (una solicitud de solo lectura) antes de llamarlo confirmado. Si ningún host expuso un puerto web, el informe dice que el análisis web no se ejecutó. Eso significa «no evaluado», no «seguro». Dígaselo al usuario. Un resultado `CONTROL_VERIFIED` para `T2-APPSEC-SCAN-01` solo significa que no se encontraron líneas de nuclei en ningún `evidence/nuclei_*.jsonl`. Muestra el mismo resultado cuando nuclei nunca se ejecutó, y cuenta el archivo de cada host, no solo el del objetivo. Antes de dar un host por verificado, compruebe que existe `evidence/nuclei_<host>.jsonl` para él. Si no existe, informe del host como no evaluado.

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
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
