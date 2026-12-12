<!-- translation: lang=es source=plugins/network-assessment/skills/remote-patch-and-rollout-rings/SKILL.md source-sha256=769266c94f31 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Parcheo remoto y anillos de despliegue

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Saber qué falta es la mitad del trabajo. La otra mitad es aplicar los parches sin romper el negocio: primero un grupo pequeño, esperar, comprobar y después ampliar, dentro de ventanas de mantenimiento acordadas y con una vía de vuelta atrás. Esta skill elabora ese plan. Nunca lo ejecuta.

**Requisitos previos:** alcance superado, existen hallazgos de parches (de `patch-and-eol-review`, `vulnerability-scanning` o `credentialed-host-collection`) y trabaja bajo `safety-ruleset`. La planificación es de Nivel 1. Cualquier cambio en un sistema es de Nivel 2 (Nivel 3 para los activos que nunca se tocan automáticamente) y pasa por la ruta de aprobación humana.

## Mida

1. **Este equipo:** nivel de parches del sistema operativo local, días desde la última actualización y actualizaciones pendientes.
2. **Otros hosts Windows:** la recopilación con credenciales por WinRM lee la compilación, el último hotfix y las actualizaciones de Windows pendientes (en Windows Update solo se *buscan*, nunca se instalan). Nivel 2; consulte `credentialed-host-collection`. Los hosts Linux informan de las versiones de sus paquetes de la misma forma, por SSH.

## Priorice con la vía rápida de KEV

- Las CVE explotadas conocidas (CISA KEV) en activos dentro del alcance se convierten en elementos de emergencia con un reloj de SLA: 24 horas si se conoce su uso por ransomware, 48 horas si el activo está expuesto a internet, 7 días si es interno (se aplica el plazo más corto; el propietario puede cambiarlos). El reloj empieza cuando se detecta el elemento por primera vez y se mantiene entre ejecuciones.
- Una prueba de concepto pública nunca aumenta la prioridad por sí sola.
- Los activos que nunca se tocan automáticamente (controladores de dominio, servidores de copias de seguridad, hipervisores, OT) se señalan en cada elemento.

## Planifique el despliegue

- **Anillos.** Los anillos predeterminados son `pilot` (24 h de observación, sin fallos permitidos), `broad` (48 h de observación, 95 % de éxito) y `prod`. Un activo entra en un anillo por elección explícita, por etiqueta, por clase de activo o, si no, en el último anillo.
- **Ventanas de mantenimiento.** Cada anillo tiene una ventana (por defecto, todos los días a las 02:00 UTC durante 3 horas). Una zona horaria que falta o es desconocida cuenta como ventana cerrada.
- **Decisión por elemento.**
  - `auto_eligible` solo cuando se da **todo** lo siguiente: es KEV o crítico, la clase del activo está en la lista de permitidos del operador (vacía por defecto, así que nada es apto para automatización hasta que alguien nombre clases de bajo riesgo), la ventana está abierta y el activo no es de los que nunca se tocan automáticamente. Aun así, solo se ejecuta mediante el runner de Nivel 2 con una aprobación de política firmada, nunca por decisión de una IA.
  - `approval_required`: todo lo demás; una persona nombrada aprueba en el Nivel 2, o en el Nivel 3 con un ticket de cambio y una segunda firma para los activos que nunca se tocan automáticamente.
  - `blocked`: el comando del catálogo elegido no se puede usar de forma segura (el catálogo no está firmado o ha sido alterado, un parámetro no es válido o no se puede preparar el paso de reversión); se indica el motivo. Los elementos sin comando de catálogo reciben en su lugar una guía escrita basada en el aviso del fabricante.
- **Cada paso está escrito de antemano.** La instantánea o el punto de restauración, la comprobación previa, la prueba en seco, el comando, la comprobación posterior y la reversión proceden del catálogo de remediación firmado. Si la comprobación posterior falla, se revierte; un anillo solo se promueve tras su tiempo de observación y su tasa de éxito.

## Registre los hallazgos y traspase el trabajo

Los parches que faltan siguen siendo hallazgos con el formato de `risk-scoring`. El plan de despliegue es un anexo que usa el proceso de cambios del propietario: indique el anillo, la ventana y el aprobador de cada elemento, y diga con claridad que no se ha instalado nada. Pase los cambios aprobados a `remediation-plans-and-change-tickets`; relaciónelos con Essential Eight «Patch Applications» y «Patch Operating Systems» y con CIS Control 7.

## Salvaguardas

- La planificación nunca cambia un sistema. Instalar, reiniciar o revertir es de Nivel 2, con una aprobación nominal vinculada al comando exacto; los activos que nunca se tocan automáticamente necesitan el Nivel 3.
- Las aprobaciones caducan (24 horas; 4 horas en el Nivel 3) y dejan de ser válidas si el comando o el catálogo cambian después de la aprobación.
- Un catálogo sin firmar o alterado sigue ofreciendo una guía escrita, pero todas las rutas de ejecución se niegan a actuar.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

- **Estado de parches y actualizaciones** (clave de etiqueta `gui.patch_title`, ayuda `patch`): **Comprobar mi estado de parches ahora** (`gui.patch_check`) para este equipo.
- **Revisar el interior de sus equipos (comprobaciones con credenciales)** (`wiz.cw_title`, ayuda `cred.wizard`) para otros hosts (Nivel 2).
- **04 · Entregables y centro ejecutivo** (`gui.card_deliverables`, ayuda `deliverables`): **Plan de remediación (Nivel 1 y 2)** (`gui.deliv_remediation`) muestra los pasos de corrección.
- **Todavía no hay ningún botón de la GUI para el plan de anillos.** El servidor de la GUI tiene un endpoint de solo lectura para ello, pero ninguna tarjeta lo usa; use la CLI siguiente.

**CLI.** Ejecute desde la raíz del repositorio; los módulos `python -m` se ejecutan desde la carpeta `tools`.

| Tarea | Comando |
|---|---|
| Estado de parches de este equipo | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| Hosts Windows por WinRM (Nivel 2, inicio de sesión desde la ruta de ejecución de la GUI) | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| Actualizar CISA KEV y otra información de amenazas | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| Elementos de emergencia KEV con relojes de SLA (sin conexión) | `python -m axoltek.intel.kev_fastlane ../engagement` (añada `--delta-only` para las entradas KEV recién añadidas) |
| Vista previa del plan de anillos (muestra JSON, no escribe ningún archivo de plan) | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| Enumerar los comandos de remediación firmados | `python -m axoltek.remediation list` |
| Comprobar la firma del catálogo | `python -m axoltek.remediation verify --engagement ../engagement` |

Para cambiar los anillos, las ventanas o la lista de permitidos del parcheo automático, escriba `patch/rings.json` en la carpeta del encargo, por ejemplo `{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`. Un archivo mal formado vuelve a los valores predeterminados seguros y el plan lo indica.

**Dónde queda la salida (carpeta del encargo).**

- `assets/patch-posture.json`, `assets/remote-patch-results.json`, `findings/F-PATCH-*.md`, `findings/f-patch-remote-*.md`.
- `intel/kev-emergency.json` (elementos de emergencia y relojes de SLA) y `intel/kev-version-checks.json`.
- `patch/rings.json` (sus ajustes), `patch/remediation-map.json` (opcional: qué comando del catálogo corrige qué CVE, elegido por una persona), `patch/rollout-plan.json` (solo cuando se guarda un plan) y `patch/rings-audit.jsonl` (registro encadenado por hashes). Nota: una vista previa también añade una línea `plan_generated` a este registro.
- `approvals.json`: aprobaciones de Nivel 2 y Nivel 3.

**Nivel.** Medir este equipo, la vía KEV y la planificación son de Nivel 1. La recopilación con credenciales es de Nivel 2. Ejecutar cualquier parche, reinicio o reversión es de Nivel 2 con una aprobación nominal, y de Nivel 3 para los activos que nunca se tocan automáticamente. Nunca pida al usuario que escriba una contraseña en el chat.

**Cómo verificarlo.** El plan empieza con un aviso `REVIEW-BEFORE-RUN` y un resumen (`auto_eligible`, `approval_required`, `blocked`, `never_auto_touch`). Compruebe que cada activo que nunca se toca automáticamente muestra `required_tier: 3`, que `catalogue_signed` es verdadero antes de que nadie apruebe un cambio y que `patch/rings-audit.jsonl` registra cada plan.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | Estado de parches y actualizaciones |
| `help.patch.title` | Patch & Update Status | Estado de parches y actualizaciones |
| `gui.patch_check` | Check my patch status now | Comprobar mi estado de parches ahora |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
| `help.cred.wizard.title` | Look inside your computers | Revisar el interior de sus equipos |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | Plan de remediación (Nivel 1 y 2) |
<!-- labels:end -->
