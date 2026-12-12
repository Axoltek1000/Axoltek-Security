<!-- translation: lang=es source=plugins/reporting-and-benchmark/skills/remediation-plans-and-change-tickets/SKILL.md source-sha256=2c7affae17b9 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Planes de remediación y tickets de cambio (`remediation-plans-and-change-tickets`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Encontrar problemas es la mitad del trabajo. Esta skill explica cómo Axoltek convierte los
hallazgos en un plan y en solicitudes de cambio que su equipo de TI puede aprobar. **Axoltek nunca
aplica una corrección por sí mismo.** Todo lo que aparece aquí es un consejo, un archivo para que
lo revise una persona o una solicitud que espera la aprobación de una persona con nombre y
apellidos.

## Los tres niveles

| Nivel | Qué recibe el usuario | Quién actúa |
|---|---|---|
| **Nivel 1, guiado** | Pasos en lenguaje sencillo («abra Configuración, active ...») por orden de prioridad | El usuario, a mano |
| **Nivel 2, asistido** | Un comando fijo del catálogo firmado, con una comprobación previa, un simulacro, una comprobación posterior y una reversión, mostrado para su revisión | Una persona lo aprueba y después lo ejecuta la vía con intervención humana |
| **Nivel 3** | Igual que el Nivel 2, más una referencia de ticket de cambio y la firma del CISO | El comité de cambios |

Reglas que aplica la herramienta:

- **Los comandos solo salen del catálogo** (`data/remediation-commands.json`), nunca de un modelo
  de IA. Un modelo local solo puede reformular los pasos del Nivel 1, y solo cuando se ha
  establecido `AXOLTEK_REMEDIATION_LLM=1` y hay un Ollama local en ejecución.
- **El catálogo debe estar firmado.** Si no está firmado o la firma no es válida, se rechaza la
  ejecución de Nivel 2 y solo se ofrecen las indicaciones de Nivel 1.
- **La aprobación está vinculada al comando exacto.** Cada solicitud guarda el SHA-256 de la lista
  exacta de argumentos, de la reversión y del catálogo. Si cualquiera de ellos cambia después de la
  aprobación, no se ejecutará.
- **Los activos que nunca deben tocarse automáticamente** (controladores de dominio, servidores de
  copias de seguridad, hipervisores, OT) siempre se elevan a Nivel 3 y se excluyen de cualquier
  automatización.
- **Solo personas con nombre.** Las solicitudes y las aprobaciones necesitan un nombre real; se
  rechazan marcadores como «admin». Quien aprueba debe confirmar que ha revisado el comando y su
  reversión.

## Tickets de cambio (solo para revisión)

Para cada elemento de remediación se genera un ticket con: resumen, gravedad, indicador KEV (KEV lo
convierte en un cambio de emergencia), CVE, activo, fecha límite según el SLA, la entrada del
catálogo y el SHA-256 de su argv, plan de implantación, plan de pruebas, plan de reversión y campos
de aprobación vacíos (solicitante, aprobador técnico, aprobador del cambio; además del CISO y la
referencia del ticket de cambio para el Nivel 3). Todos los tickets llevan el aviso
**REVIEW-BEFORE-RUN**.

La salida es CSV (para importación masiva) y JSON para **Jira**, **ServiceNow** o **TheHive**.
Axoltek nunca llama a esos sistemas; el usuario importa el archivo con sus propias herramientas.
Las celdas están protegidas contra la inyección de fórmulas en hojas de cálculo.

## Exportaciones de configuración (solo para revisión)

A partir de los elementos respaldados por el catálogo, Axoltek también puede escribir: un playbook
de **Ansible** (se niega a ejecutarse hasta que se pasa `-e axoltek_review_ack=true` tras la
revisión), una línea base de registro de **GPO / Intune** (texto `.reg` y JSON), definiciones de
**Azure Policy** (primero auditar, después denegar), una **AWS SCP** y una lista de aprobación de
**WSUS**. No se envía ni se aplica nada.

## Ejecútelo con Axoltek

- **GUI:** después de una ejecución (`gui.btn_run`; ayuda `run.controls`), abra
  `gui.deliv_remediation` «Plan de remediación (Nivel 1 y 2)» en la tarjeta `gui.card_deliverables`
  (ayuda `deliverables`). Las exportaciones de tickets y de configuración, y las solicitudes de
  aprobación de Nivel 2, todavía no tienen botón en la GUI (el servidor local de la GUI tiene los
  puntos de acceso `/api/remediation/catalogue`, `/api/remediation/approval-request` y
  `/api/remediation/approve`, a los que pueden llamar otras herramientas).
- **CLI** (PowerShell, desde la raíz del repositorio, tras `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the remediation plan together with the report
  python -m axoltek.report.cli render ./engagement
  # Inspect the command catalogue
  python -m axoltek.remediation list
  python -m axoltek.remediation validate
  # Is Tier 2 allowed? Prints the signature status; exit code 1 means Tier 1 only
  python -m axoltek.remediation verify --engagement ./engagement
  ```

  Para exportar tickets de cambio, escriba los elementos que desee como una lista JSON (cada uno con `id`, `title`, `asset`, `asset_os`, `entry_id`, `params`, `severity`, `kev`, `cve`, `finding_id`) y ejecute el comando `tickets`. Solo escribe dos archivos para revisar (`tickets-<system>.csv` y `tickets-<system>.json`) y nunca contacta con Jira, ServiceNow ni TheHive:

  ```powershell
  # Review-only change tickets: writes tickets-jira.csv and tickets-jira.json, sends nothing
  python -m axoltek.remediation tickets --items ./items.json --system jira --out-dir ./engagement/report
  ```

  Para rellenar los campos de aprobadores, añada `--approvers ./approvers.json` (un objeto JSON con `requester`, `technical_approver`, `change_approver`, `ciso_approver` y `change_ticket_ref`). Sin esa opción quedan en blanco para que los rellenen las personas.

  Use `servicenow` o `thehive` en lugar de `jira` para los otros sistemas. Las exportaciones de
  configuración están en `axoltek.remediation.exporters` (`export_ansible`, `export_gpo_baseline`,
  `export_azure_policy`, `export_aws_scp`, `export_wsus`).
- **Dónde quedan los resultados:** `report/remediation-report.html` (el plan), scripts solo para
  revisión por hallazgo en `assets/remediation/`, solicitudes y aprobaciones de Nivel 2 en
  `approvals.json`, y cualquier archivo de tickets o de exportación donde usted lo escriba
  (manténgalo dentro de `report/`).
- **Nivel:** leer el plan y generar tickets no necesita ningún nivel. Ejecutar una corrección
  asistida es de Nivel 2 (Nivel 3 para los activos que nunca deben tocarse automáticamente) y
  siempre necesita una aprobación nominativa dentro de la ventana autorizada.
- **Cómo comprobarlo:** cada fila de ticket empieza por `REVIEW-BEFORE-RUN`;
  `python -m axoltek.remediation verify` indica si se permite el Nivel 2; ninguna solicitud de
  `approvals.json` figura como aprobada salvo que la haya aprobado una persona con nombre; tras una
  corrección, vuelva a ejecutar la evaluación y confirme que el hallazgo pasó a `retest_passed`
  (vea `posture-drift-monitoring`).

## Reglas

- Nunca pegue un comando generado en un terminal en nombre del usuario y nunca sugiera saltarse el
  aviso de revisión ni la confirmación de Ansible.
- Incluya siempre la reversión. Una corrección sin una forma probada de deshacerla no está lista.
- No prometa que una corrección cierra un hallazgo hasta que una nueva prueba lo demuestre.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Plan de remediación (Nivel 1 y 2) |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
<!-- labels:end -->
