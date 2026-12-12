<!-- translation: lang=es source=plugins/application-security/skills/cicd-and-iac-security-review/SKILL.md source-sha256=129b9f7eea06 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisión de seguridad de canalizaciones CI/CD, IaC y entornos de desarrollo

> Traducción al español de `SKILL.md` (skill `cicd-and-iac-security-review`). La versión en inglés es la de referencia. Los comandos, opciones, rutas, nombres de archivo y nombres de skills se mantienen en inglés.

Los atacantes actuales apuntan a las canalizaciones de ingeniería y a los equipos de los desarrolladores, porque una sola GitHub Action comprometida, el envenenamiento de un archivo de estado de Terraform o un token de `.kube/config` robado dan control administrativo total sobre la infraestructura de nube de producción.

**Requisitos previos:** `scope-and-authorization` superado y trabajo bajo `safety-ruleset`.

## Nivel 1 — Auditoría autónoma de solo lectura de canalizaciones, IaC y equipos
1. **Postura de los flujos de trabajo y canalizaciones CI/CD (OWASP CI/CD Top 10):**
   - Revise las definiciones `.github/workflows/*.yml`, `.gitlab-ci.yml`, `azure-pipelines.yml` y `Jenkinsfile`.
   - Señale los flujos `pull_request_target` que descargan código no confiable de forks (`actions/checkout` con la referencia head del PR) o que pasan entradas no confiables directamente a bloques de shell `run:` (inyección de comandos).
   - Señale las GitHub Actions de terceros fijadas a etiquetas mutables (`@main`, `@v3`) en lugar de a SHA de commit inmutables completos de 40 caracteres.
   - Verifique que los bloques `permissions:` de los flujos aplican el mínimo privilegio (`contents: read` de forma predeterminada, en lugar de un `GITHUB_TOKEN` con escritura total).
   - Audite los runners autohospedados: señale los runners autohospedados persistentes compartidos entre repositorios públicos y privados.
2. **Postura estática de la infraestructura como código (IaC) (`trivy config` / `checkov` / `semgrep`):**
   - Analice Terraform (`.tf`), Bicep, ARM, CloudFormation, Dockerfile y manifiestos YAML de Kubernetes en busca de buckets de almacenamiento públicos, políticas IAM comodín, discos sin cifrar, políticas de red ausentes y contenedores que se ejecutan como `root` (`privileged: true`).
   - Verifique que los backends de estado de Terraform (`terraform.tfstate`) se guardan en almacenamiento remoto cifrado con bloqueo de estado, y que nunca se suben a Git ni los pueden leer los desarrolladores en general.
3. **Higiene de credenciales en los equipos de los desarrolladores:**
   - Audite la postura del entorno local de desarrollo (comprobación de metadatos de solo lectura): detecte credenciales en texto plano guardadas en `~/.aws/credentials`, `~/.azure/`, `~/.config/gcloud/`, `~/.kube/config`, `~/.npmrc`, `~/.pypirc`, archivos `.env` o claves privadas SSH sin cifrar (`id_rsa`, `id_ed25519` sin frase de contraseña).

## Nivel 2 — Validación de canalizaciones aprobada por el operador
Requiere aprobación explícita del operador en `approvals.json`:
1. **Verificación de la protección de ramas y del enmascaramiento de secretos:**
   - Consulte la configuración del repositorio por API (token de solo lectura) para verificar que las ramas de despliegue a producción exigen revisiones de pull request, commits firmados, comprobaciones de estado y puertas de aprobación de entorno.

## Nivel 3 — Verificación, muy restringida, de la telemetría de canalizaciones y de canarios
Requiere la firma doble de Admin + CISO, aviso al SOC y una ventana de cambios:
1. **Verificación de secretos canario y honeytokens de CI/CD:**
   - Provoque una lectura inofensiva de un token canario en un flujo de prueba aislado para verificar que las alertas de SIEM/GitGuardian/Defender se disparan dentro del SLA.

## Referencias de marcos
- **OWASP Top 10 CI/CD Security Risks:** CICD-SEC-1 (control de flujo insuficiente), CICD-SEC-2 (gestión de identidades y accesos inadecuada), CICD-SEC-4 (ejecución de canalización envenenada, PPE), CICD-SEC-6 (higiene de credenciales insuficiente), CICD-SEC-8 (uso no gobernado de servicios de terceros)
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 y NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## Ejecútelo con Axoltek

**Nivel:** Nivel 1 para la lectura estática. Hay dos partes automatizadas:
1. El analizador de configuraciones de agentes de IA lee los repositorios en busca de ajustes arriesgados de agentes y editores (por ejemplo `.claude/settings*.json`, configuraciones MCP, `.vscode/tasks.json`, `.github/copilot*`, archivos devcontainer y compose). Solo analiza archivos y nunca ejecuta nada de lo que lee.
2. El modo `config` de Trivy revisa Terraform, CloudFormation, Dockerfiles, YAML de Kubernetes y Helm a través del guard.

La revisión de flujos de trabajo (`pull_request_target`, acciones sin fijar, `permissions:`), Checkov, Semgrep y las comprobaciones de protección de ramas son **solo metodología**. `T2-APPSEC-SCAN-01` informa de resultados web de nuclei; no revisa canalizaciones. `T3-APPSEC-CANARY-01` solo planifica un honeytoken en `deception/`. Se queda en `NOT_EXECUTED` hasta que el operador lo coloca y registra el resultado del SOC.

**Ruta en la GUI:** todavía no hay ninguna tarjeta para analizar repositorios. El análisis de configuraciones de agentes se ejecuta durante una evaluación normal («Ejecutar evaluación de seguridad», `gui.btn_run`, ayuda `run.controls`) cuando `scope.json` indica carpetas en `aiConfigScan.paths` o este equipo está dentro del alcance. El análisis lee las carpetas indicadas en `aiConfigScan.paths`. También lee las configuraciones de agentes por usuario de este equipo cuando `aiConfigScan.userProfile` es `true` o, si ese ajuste no aparece, siempre que este equipo esté dentro del alcance. Ponga `aiConfigScan.userProfile` en `false` para omitirlas. En los demás casos, use la CLI.

**CLI** (ejecute Python desde la carpeta `tools`):
- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>` (repita `--path` para cada repositorio; añada `--user-profile` para leer también las configuraciones de agentes por usuario de este equipo).
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json` (carpeta incluida en `inScopePaths`).

**Dónde quedan los resultados:** `findings/ai-config-scan.json` para el análisis de configuraciones de agentes (las credenciales en texto plano solo aparecen como nombre de clave y una huella corta); el JSON de Trivy en `evidence/defensive/trivy/`; el informe en `report/posture-report.html`. Después de añadir evidencias, regenere los hallazgos y el informe: `tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>` y luego `tools/build-report.ps1 -EngagementDir <engagement>`.

**Sobre los resultados de herramientas ejecutadas por el guard (limitación conocida).** El guard guarda el JSON de cada herramienta en `evidence/defensive/<tool>/`, pero `tools/ConvertTo-Findings.ps1` actualmente solo lee el JSON de herramientas de la raíz de `evidence/`, y solo cuando el nombre del archivo contiene el nombre de la herramienta (por ejemplo `evidence/gitleaks-repo.json`, `evidence/trivy-image.json`, `evidence/osv-scanner.json`, `evidence/testssl-host.json`). Hasta que se corrija, copie el archivo un nivel más arriba, mantenga el nombre de la herramienta en su nombre y después regenere los hallazgos y el informe. Dígale al usuario que lo ha hecho; no lo oculte. Copie, no mueva. El original en `evidence/defensive/<tool>/` sigue siendo la evidencia registrada en el manifiesto. Anote la copia, con su SHA-256 (`Get-FileHash`), en `activity-log.md`.

**Cómo comprobarlo:** abra `findings/ai-config-scan.json`. Cada elemento indica la ruta, el problema y una línea breve de evidencia censurada. Una carpeta que no estaba en la lista no se analizó, y el registro de la ejecución dice «not assessed» (no evaluado). Comuníquelo así, sin dar a entender que la cobertura fue completa.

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
