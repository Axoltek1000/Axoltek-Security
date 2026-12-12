<!-- translation: lang=es source=plugins/application-security/skills/secrets-and-exposure-scanning/SKILL.md source-sha256=fc4147f7ca04 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Análisis de secretos y exposición

> Traducción al español de `SKILL.md` (skill `secrets-and-exposure-scanning`). La versión en inglés es la de referencia. Los comandos, opciones, rutas, nombres de archivo y nombres de skills se mantienen en inglés.

Una sola clave de AWS o contraseña de base de datos subida al repositorio puede anular todos los demás controles. Los secretos se filtran al historial de git, a archivos de configuración olvidados, a los registros de CI y a capas de contenedores, y siguen ahí mucho después de que el archivo visible se haya «arreglado». Esta skill recorre los repositorios y almacenes propios de la organización para encontrarlos y poder rotarlos antes de que otra persona los use.

**Requisitos previos:** alcance superado, los repositorios/recursos compartidos/registros/sistemas de CI dentro del alcance listados en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. Analizar código, recursos compartidos e imágenes propios es de Nivel 1 y autónomo. Validar que una credencial descubierta sigue activa (hacer una llamada autenticada con ella) es de Nivel 2 (aprobación humana). Usar una credencial descubierta para acceder a datos o moverlos más allá de una comprobación mínima de que está activa está Prohibido en todos los niveles.

## Analizar las fuentes

1. **Analice el historial, no solo HEAD.** Un secreto eliminado del archivo actual sigue en el historial de git y sigue siendo válido hasta que se rote. Analice el historial completo y todas las ramas. Cubra recursos compartidos de archivos, repositorios de configuración, IaC, variables y registros de CI/CD e imágenes de contenedores.
2. **Dé prioridad a lo verificado frente a lo que solo coincide con un patrón.** Los resultados por entropía y expresiones regulares generan mucho ruido. Prefiera herramientas que verifiquen si un secreto está activo, para ordenar la exposición real por delante de valores caducados o de ejemplo.
3. **Clasifique por alcance del daño.** Una clave de nube de producción, una cuenta de servicio del dominio o una clave de firma pesan más que un token de desarrollo antiguo. Anote a qué da acceso el secreto y si sigue siendo válido.

## Herramientas (las ejecuta el equipo, a modo ilustrativo)

TruffleHog (analiza el historial y verifica credenciales activas frente a los proveedores), Gitleaks (detección rápida por patrones y entropía en todo el historial) y Trivy en modo secret (repositorios, sistemas de archivos e imágenes de contenedores). Registre herramienta + versión + fecha del conjunto de reglas. Pase los hallazgos de imágenes a `container-and-kubernetes-security`.

## Tratamiento de los secretos descubiertos

Según `safety-ruleset`: enmascare cada secreto en las notas y los informes (p. ej., `AKIA****`, solo los cuatro últimos caracteres), nunca pegue un secreto completo en ningún sitio y demuestre un hallazgo con la ubicación y el tipo en lugar del valor. Confirmar que está activo es de Nivel 2 y debe ser mínimo: una sola llamada autenticada de metadatos/identidad, nada más. Escale de inmediato cualquier clave de producción activa y válida al responsable del encargo para que se rote por un canal aparte; no espere al informe.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué (tipo de secreto, enmascarado), dónde (repositorio + ruta + commit, o recurso compartido/imagen), evidencia (nombre del detector, verificado/no verificado, coincidencia enmascarada), impacto en el negocio (qué desbloquea), remediación (primero rotar la credencial, después purgar el historial y trasladarla a un gestor de secretos) y referencias de marcos: CIS Controls v8 (3 protección de datos, 5 gestión de cuentas, 6 control de acceso), gestión de claves/credenciales de NZISM, NIST CSF 2.0 Protect. Elimine duplicados por causa raíz; una clave rotada solo se cierra cuando se ha invalidado.

## Salvaguardas

- La solución es rotar, no borrar: eliminar el archivo deja intactos el historial y el acceso activo.
- Nunca guarde, pegue ni transmita un secreto activo en texto claro; enmascárelo en todos los artefactos. La validación de que está activo es de Nivel 2; cualquier cosa más allá está Prohibida.
- Registre cada fuente analizada en `activity-log.md`. Tome el alcance de `asset-discovery`, puntúe con `risk-scoring`, informe a `engagement-orchestrator` e instale herramientas con `tool-installer`.

## Ejecútelo con Axoltek

**Nivel:** analizar con gitleaks, trufflehog o Trivy (modo secret) las carpetas y repositorios dentro del alcance es de Nivel 1 a través del guard. El guard desactiva la comprobación de secretos activos añadiendo `--no-verification` a trufflehog. Para comprobar si un secreto encontrado sigue activo hacen falta las tres cosas: Nivel 2, `liveSecretVerification.enabled = true` en `scope.json` y una aprobación vinculada al comando exacto. Nunca pida al usuario que escriba o comparta un secreto o una contraseña en este chat. Informe solo del valor enmascarado y de dónde se encontró.

**Ruta en la GUI:** todavía no hay ninguna tarjeta de la GUI para el análisis de secretos. La GUI solo ejecuta la evaluación normal («Ejecutar evaluación de seguridad», `gui.btn_run`, ayuda `run.controls`). Use la CLI siguiente y explique claramente al usuario que, por ahora, esta parte solo funciona desde la línea de comandos.

**CLI:** indique las carpetas que puede analizar en `scope.json`, en `inScopePaths` (solo rutas locales; se rechazan las URL y los recursos compartidos de red). Después ejecute a través del guard:
- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (el guard añade `--redact` y la salida JSON).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (trufflehog escribe líneas JSON en la consola, así que `-OutputFile` las deja donde las lee el paso de hallazgos; el guard vacía los campos secretos `Raw` y `RawV2`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json` para archivos, o `-ToolArgs image` con una imagen incluida en `inScopeImages`.

**Dónde quedan los resultados:** el JSON de gitleaks y Trivy en `evidence/defensive/<tool>/`; el archivo de trufflehog donde indique `-OutputFile`; cada ejecución queda registrada en `activity-log.md` y en la cadena de hashes `evidence/evidence-manifest.jsonl`. Los hallazgos solo registran la regla o el detector, el archivo y la línea. El valor del secreto nunca se guarda. Después de añadir evidencias, regenere los hallazgos y el informe: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` y luego `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre los resultados de herramientas ejecutadas por el guard (limitación conocida).** El guard guarda el JSON de cada herramienta en `evidence/defensive/<tool>/`, pero `tools/ConvertTo-Findings.ps1` actualmente solo lee el JSON de herramientas de la raíz de `evidence/`, y solo cuando el nombre del archivo contiene el nombre de la herramienta (por ejemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Hasta que se corrija, copie el archivo un nivel más arriba, mantenga el nombre de la herramienta en su nombre y después regenere los hallazgos y el informe. Dígale al usuario que lo ha hecho; no lo oculte. Copie, no mueva. El original en `evidence/defensive/<tool>/` sigue siendo la evidencia registrada en el manifiesto. Anote la copia, con su SHA-256 (`Get-FileHash`), en `activity-log.md`.

**Cómo comprobarlo:** cada hallazgo de secreto indica la herramienta, la regla y la ubicación, y si la herramienta lo notificó como activo. Un hallazgo sigue abierto hasta que la credencial se ha rotado y el valor antiguo ya no funciona; borrar el archivo no es una solución. Escale de inmediato cualquier credencial de producción activa al responsable del encargo, fuera del informe.

Para relacionar los hallazgos con ISO 27001, SOC 2, PCI DSS o una ley de privacidad, use «Marcos en el informe» (`wiz.fw_title`, ayuda `frameworks`) en la tarjeta «04 · Entregables y centro ejecutivo» (`gui.card_deliverables`, ayuda `deliverables`). Para un auditor, genere el «Paquete de evidencias para auditores» (`wiz.pack_title`, ayuda `auditorpack`) o ejecute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` desde la carpeta `tools`. La correspondencia es orientativa; nunca la describa como certificación ni como cumplimiento normativo.

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
