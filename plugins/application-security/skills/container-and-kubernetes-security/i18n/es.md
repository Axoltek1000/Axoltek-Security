<!-- translation: lang=es source=plugins/application-security/skills/container-and-kubernetes-security/SKILL.md source-sha256=e747d3bd4405 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Seguridad de contenedores y Kubernetes

> Traducción al español de `SKILL.md` (skill `container-and-kubernetes-security`). La versión en inglés es la de referencia. Los comandos, opciones, rutas, nombres de archivo y nombres de skills se mantienen en inglés.

La revisión de la postura en la nube se detiene en el plano de control; la capa de contenedores y Kubernetes es donde realmente se ejecutan las cargas de trabajo de la organización, y falla a su manera: un pod privilegiado, un rol RBAC comodín, una red de pods plana, un secreto incrustado en una imagen. Esta skill revisa las imágenes y los clústeres propios frente a referencias reconocidas para que esas carencias en tiempo de ejecución salgan a la luz antes de que un atacante las aproveche para moverse. Es una revisión de solo lectura, no un ataque al clúster.

**Requisitos previos:** alcance superado, los registros/clústeres/espacios de nombres dentro del alcance listados en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. La revisión de solo lectura mediante una cuenta de auditoría con mínimo privilegio (análisis de imágenes, `get`/`list` de objetos del clúster, comprobaciones de referencia) es de Nivel 1 y autónoma. Desplegar una carga de trabajo de prueba, cambiar un recurso o explotar una configuración incorrecta es de Nivel 2 (aprobación humana). La denegación de servicio, las acciones destructivas y la exfiltración de datos están Prohibidas en todos los niveles.

## Revisar las imágenes

1. **Vulnerabilidades y configuraciones incorrectas.** Analice las imágenes en busca de CVE del sistema operativo y de bibliotecas, y de malas prácticas: ejecución como root, digests sin fijar, imágenes base sobredimensionadas, secretos incrustados. Pase el análisis en profundidad de dependencias a `software-supply-chain-review`.
2. **IaC.** Revise los Dockerfiles, los manifiestos de Kubernetes y los charts de Helm como código: `securityContext` con mínimo privilegio, capacidades eliminadas, sistema de archivos raíz de solo lectura, límites de recursos.

## Revisar el clúster

1. **RBAC con mínimo privilegio.** Enumere roles y vinculaciones en busca de verbos o recursos comodín, proliferación de `cluster-admin` y cuentas de servicio con más permisos de los que necesitan.
2. **Postura peligrosa de los pods.** Señale los contenedores `privileged`, `hostPath`, `hostNetwork`/`hostPID` y la escalada de privilegios permitida; aplíquelo mediante Pod Security Standards / control de admisión.
3. **Políticas de red.** Confirme que hay denegación predeterminada entre espacios de nombres en lugar de una red de pods plana y totalmente accesible.
4. **Secretos y control de admisión.** Compruebe cómo se guardan y montan los secretos (gestor de secretos externo frente a Secrets simples de Kubernetes), el cifrado de etcd y que un controlador de admisión (p. ej., OPA/Gatekeeper, Kyverno) aplica las políticas.

## Herramientas (las ejecuta el equipo, solo lectura, a modo ilustrativo)

Trivy (análisis de imágenes, IaC, Kubernetes, KBOM y secretos; sustituye al obsoleto kube-hunter), kube-bench (comprobaciones del CIS Kubernetes Benchmark) y Falco (detección en tiempo de ejecución, en modo de supervisión). Registre herramienta + versión + versión de la referencia. Evalúe frente a los CIS Kubernetes y CIS Docker Benchmarks y la guía de endurecimiento de Kubernetes de NSA/CISA.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (clúster/espacio de nombres/imagen enmascarados), evidencia (ruta del manifiesto o lectura con `kubectl`/API + qué comprobación de la referencia falló), impacto en el negocio, remediación (cambio concreto de manifiesto, RBAC o política) y referencias de marcos: ID de control de los CIS Kubernetes/Docker Benchmarks, guía de endurecimiento de Kubernetes de NSA/CISA, CIS Controls v8 (4 configuración segura, 6 control de acceso), NZISM, NIST CSF 2.0. Elimine duplicados por causa raíz (una imagen base defectuosa en 30 pods es un solo hallazgo con un recuento de afectados); marque los resultados no verificados como `candidate` (plausible) hasta que se confirmen.

## Salvaguardas

- Solo lectura de forma predeterminada: nunca despliegue un pod de prueba, cambie RBAC ni explote una configuración incorrecta para demostrar el impacto; deténgase para pedir el Nivel 2 y prefiera pruebas de solo lectura.
- Nunca copie datos reales fuera de un contenedor o volumen para demostrar una exposición (Prohibido); descríbala a partir de la configuración.
- Enmascare cualquier secreto encontrado y páselo a `secrets-and-exposure-scanning`. Trate las credenciales de auditoría según `safety-ruleset` y nunca las pegue.
- Registre cada clúster/registro consultado en `activity-log.md`. Enlace con `cloud-posture-review` para el plano de control de nube que lo rodea, puntúe con `risk-scoring`, informe a `engagement-orchestrator` e instale herramientas con `tool-installer`.

## Ejecútelo con Axoltek

**Nivel:** analizar con Trivy las imágenes y las carpetas IaC dentro del alcance es de Nivel 1 a través del guard. `T2-K8S-BENCH-01` es una tarea de Nivel 2, pero todavía no ejecuta ninguna referencia: solo anota si kubescape o Trivy están instalados y registra `TOOL_MISSING` o `NOT_EXECUTED`, nunca un aprobado o un suspenso. kube-bench, los análisis de clúster con kubescape, la revisión de RBAC y Falco son por ahora **solo metodología**. `T3-K8S-CANARY-01` (Nivel 3) no tiene sonda automática: el operador ejecuta la prueba aprobada y registra el resultado del SOC.

**Ruta en la GUI:** para el registro de Nivel 2: en la tarjeta «02 · Nivel de ejecución y gobernanza» (clave de etiqueta `gui.card_tier`, ayuda `tier`) elija «Validación activa controlada» (`gui.tier2_desc`) y, en «Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada)» (`gui.legend_t2`, ayuda `tier.tasks`), marque `T2-K8S-BENCH-01`. Pulse «Ejecutar evaluación de seguridad» (`gui.btn_run`, ayuda `run.controls`). Los análisis de imágenes e IaC todavía no tienen tarjeta; use la CLI siguiente.

**CLI:**
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (incluya antes la imagen en `inScopeImages` de `scope.json`).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json` para Dockerfiles, YAML de Kubernetes y charts de Helm (carpeta incluida en `inScopePaths`).
- Nivel 2: `tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`.

**Dónde quedan los resultados:** el JSON de Trivy en `evidence/defensive/trivy/`; los registros de Nivel 2/3 en `assets/tier23-validation-results.json`; los hallazgos en `findings/`; el informe en `report/posture-report.html`. Después de añadir evidencias, regenere los hallazgos y el informe: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` y luego `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre los resultados de herramientas ejecutadas por el guard (limitación conocida).** El guard guarda el JSON de cada herramienta en `evidence/defensive/<tool>/`, pero `tools/ConvertTo-Findings.ps1` actualmente solo lee el JSON de herramientas de la raíz de `evidence/`, y solo cuando el nombre del archivo contiene el nombre de la herramienta (por ejemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Hasta que se corrija, copie el archivo un nivel más arriba, mantenga el nombre de la herramienta en su nombre y después regenere los hallazgos y el informe. Dígale al usuario que lo ha hecho; no lo oculte. Copie, no mueva. El original en `evidence/defensive/<tool>/` sigue siendo la evidencia registrada en el manifiesto. Anote la copia, con su SHA-256 (`Get-FileHash`), en `activity-log.md`.

**Cómo comprobarlo:** los hallazgos de Trivy muestran la imagen o el archivo y el ID de la comprobación. Un resultado `NOT_EXECUTED` o `TOOL_MISSING` para `T2-K8S-BENCH-01` significa que el clúster **no se evaluó**. Dígalo con claridad y no presente el clúster como endurecido.

Para relacionar los hallazgos con ISO 27001, SOC 2, PCI DSS o una ley de privacidad, use «Marcos en el informe» (`wiz.fw_title`, ayuda `frameworks`) en la tarjeta «04 · Entregables y centro ejecutivo» (`gui.card_deliverables`, ayuda `deliverables`). Para un auditor, genere el «Paquete de evidencias para auditores» (`wiz.pack_title`, ayuda `auditorpack`) o ejecute `python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` desde la carpeta `tools`. La correspondencia es orientativa; nunca la describa como certificación ni como cumplimiento normativo.

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `gui.tier2_desc` | Controlled Active Validation | Validación activa controlada |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprobación de tareas de Nivel 2 / Nivel 3 |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
<!-- labels:end -->
