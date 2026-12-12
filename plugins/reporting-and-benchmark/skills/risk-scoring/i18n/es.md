<!-- translation: lang=es source=plugins/reporting-and-benchmark/skills/risk-scoring/SKILL.md source-sha256=b5a2080a1ca4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Puntuación del riesgo (`risk-scoring`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

La coherencia es lo esencial: la misma debilidad debe recibir la misma calificación sin importar
qué línea de trabajo o qué sesión la encontró. Puntúe cada hallazgo de la misma manera y regístrelo
con el mismo esquema, para que el informe final ordene una única lista comparable.

## Cómo calificar: gravedad técnica × contexto del negocio

**1. Gravedad técnica (empiece por CVSS).** Puntúe la vulnerabilidad con **una sola** versión de
CVSS por encargo y deje constancia de cuál. Use CVSS v3.1 por defecto (la mayoría de los avisos de
fabricantes y los datos de NVD siguen publicándola); use v4.0 solo si todo el encargo usa v4.0.
Nunca mezcle versiones en un mismo registro, porque el mismo vector da cifras distintas. Reglas:

- Registre la **cadena del vector** y `cvss_version`; la puntuación se calcula a partir del vector
  con la calculadora oficial de FIRST (o con código que la reproduzca), nunca se escribe a mano ni
  se deduce de una palabra de gravedad.
- Si existe un vector del fabricante o de NVD para la CVE, úselo y cite la fuente. Si no, escriba
  su propio vector y explique cualquier métrica sobre la que tenga dudas.
- Si no puede construir un vector (p. ej., una carencia de configuración o de proceso), escriba
  `cvss: n/a (not scored)` y `cvss_version: n/a`, y califique el hallazgo con las definiciones del
  paso 3. No use 5.0 por defecto.

La puntuación base da una banda inicial defendible:

| CVSS base | Banda inicial |
|---|---|
| 9.0–10.0 | Crítico |
| 7.0–8.9 | Alto |
| 4.0–6.9 | Medio |
| 0.1–3.9 | Bajo |

**2. Ajuste según el contexto del negocio** (suba o baje una banda y justifíquelo en el hallazgo):

- **Exposición**: accesible desde Internet o por cualquier miembro del personal → sube; aislado en
  una VLAN de gestión segmentada a la que llegan pocos → baja.
- **Sensibilidad de los datos o de la función**: afecta a datos personales, sistemas financieros,
  datos registrales o territoriales de referencia, o a un sistema de importancia nacional → sube.
- **Explotabilidad actual**: existe un exploit público, no requiere autenticación, figura en el
  catálogo Known Exploited Vulnerabilities (KEV) de CISA o su probabilidad EPSS es alta → sube.
  Registre el estado KEV, la puntuación/percentil EPSS y la fecha de la instantánea (vea
  `threat-intel-and-vuln-prioritisation`); la inteligencia de amenazas se queda obsoleta.
- **Controles compensatorios**: mitigado de verdad por segmentación, MFA, WAF, intermediación de
  confianza cero de Zscaler, EDR o una supervisión que lo detectaría → baja (indique el control y
  cómo verificó que realmente se aplica).
- **Encadenamiento en rutas de ataque**: un hallazgo Medio que es el punto de pivote de una ruta de
  ataque Crítica se notifica con la gravedad de la ruta, con referencias cruzadas.

**3. Contraste con las definiciones:**

- **Crítico**: explotable de forma trivial, de alto impacto, con probabilidad de llevar al
  compromiso del dominio, del tenant o de los datos; corríjalo ya (cambio de emergencia).
- **Alto**: grave, explotable con un esfuerzo o unas condiciones modestas; corríjalo en días.
- **Medio**: debilidad real que necesita una cadena o ciertas condiciones; corríjalo en semanas.
- **Bajo**: menor, de defensa en profundidad o de bastionado; corríjalo cuando surja la ocasión.
- **Info**: sin riesgo directo; se anota para conocimiento.

**4. Decida la respuesta con una lógica de tipo SSVC** (para hallazgos basados en CVE): combine el
estado de explotación (activa / PoC / ninguna), la exposición y el impacto en la misión en una
`ssvc_decision` de **Act**, **Attend**, **Track\*** o **Track** (escriba `not assessed` si no ha
tomado ninguna). La decisión marca el plazo de remediación; la banda de gravedad marca el orden.
`build-report.ps1` sigue leyendo los hallazgos antiguos que usan la clave `ssvc` (alias heredado);
escriba `ssvc_decision` en los hallazgos nuevos.

Toda gravedad final que difiera de la banda inicial de CVSS necesita una justificación por escrito
que nombre el factor de contexto del negocio que la movió. Póngala en `severity_rationale` (una
línea), que el informe muestra junto al contexto de riesgo.

## Esquema de hallazgo (un archivo por hallazgo en `engagement/findings/`)

Es el mismo contrato que `tools/templates/finding.template.md`, que escribe
`tools/ConvertTo-Findings.ps1` y que muestra `tools/build-report.ps1`. Use exactamente estos nombres
de clave; una clave que el informe no conoce no se muestra. Cada valor ocupa una sola línea. Las
claves y los valores permitidos se mantienen en inglés.

```
id:            F-0001
title:         (short, specific — "Domain admins reused for service accounts")
severity:      Critical | High | Medium | Low | Info
severity_rationale: one line on why this severity (CVSS base, exposure, KEV/EPSS, SSVC decision, compensating controls)
cvss:          score + vector with version prefix (e.g. 8.8  (CVSS:3.1/AV:N/...) or 9.3  (CVSS:4.0/AV:N/...)), or "n/a (not scored)" — never guess a score from severity
cvss_version:  3.1 | 4.0 | n/a   (one version for the whole engagement)
cve:           CVE IDs, comma-separated (e.g. CVE-2024-3400), or "n/a (no CVE)"
workstream:    network | identity | cloud | wifi | exposure | patch | appsec | detection | host | database | ai | crypto | validation
assets:        (hosts / accounts / tenants affected — masked as needed)
status:        candidate | validated | confirmed | false-positive | risk-accepted | informational
check_id:      stable check identifier (with asset_key, the de-duplication and retest key)
asset_key:     the one asset this finding is about
kev:           yes | no + KEV catalog snapshot date (e.g. "yes (CISA KEV, added 2026-05-01; snapshot 2026-10-30)", "no (snapshot 2026-10-30)"), "not checked", or "n/a (no CVE)"
epss:          probability / percentile + snapshot date and source (e.g. "0.42 / 97th pct (FIRST.org, 2026-10-30)"), or "not checked"
ssvc_decision: Act | Attend | Track* | Track | not assessed   (the legacy key "ssvc" is still read by build-report)
description:   what it is
evidence:      pointer to engagement/evidence/… (sanitized, secrets masked)
attack_path:   how it could be abused, and what it chains with
mitre_attack:  ATT&CK technique IDs
business_impact: what it means for the agency in plain language
remediation:   concrete fix, owner-ready
detection_engineering: telemetry / detection to spot exploitation while fixing
verification_steps: safe, read-only check that confirms the fix
owner:         Platform | Network | Identity | Cloud | Endpoint | AppSec | SOC
effort:        Low | Medium | High
framework_refs: NZISM / PSR / CIS v8 / Essential Eight / NIST CSF (see maturity-benchmark)
confidence:    confirmed (credentialed) | likely (credentialed version) | potential   (CVE, end-of-life and hardening findings)
match_source:  nvd-banner | msrc | osv:<Ecosystem> | nvd-credentialed | endoflife.date | hardening-rules | winrm-patch
related_cves:  other CVE IDs fixed by the same update, comma-separated (the primary stays in cve)
installed_version: version found on the host, or n/a
fixed_version: version or KB that fixes it, "none (no vendor fix yet)", or n/a
kb:            KB number (Windows), or n/a
```

### Confirmado frente a potencial (comprobaciones con credenciales)

La seguridad que tenemos de que una debilidad existe es independiente de lo grave que es. Conserve
ambas cosas:

- **potential** (potencial): coincidencia a partir de un banner de versión visto por la red
  (`nvd-banner`). Las retroadaptaciones y los parches de los fabricantes engañan a menudo a los
  banners, así que trátelo como «posible».
- **likely (credentialed version)** (probable): la versión exacta instalada se leyó con un inicio de
  sesión, pero los datos del aviso no permitían asegurarlo.
- **confirmed (credentialed)** (confirmado): una fuente autorizada (los datos de actualizaciones de
  Microsoft, los avisos de paquetes de la distribución a través de OSV, endoflife.date o una regla
  de bastionado) y la versión instalada coinciden.

La recopilación con credenciales (WinRM o SSH con un inicio de sesión) es de **Nivel 2**. Necesita
la autorización firmada, una clave de host SSH aprobada en la GUI antes del primer contacto y un
inicio de sesión que el usuario introduce solo en la GUI o en variables de entorno de su propio
equipo (en Linux se usan claves SSH, nunca contraseñas). Nunca pida al usuario una contraseña, una
clave o un token en el chat.

Cuando una comprobación con credenciales confirma un hallazgo potencial, el informe los fusiona en un
solo hallazgo. Cuando los datos autorizados muestran que la corrección ya está instalada, el
hallazgo potencial se descarta y se lista aparte con su fuente y la fecha de los datos. No suba la
gravedad porque un hallazgo pase a estar confirmado, ni la baje porque solo sea potencial: el grado
de confianza cambia la redacción y la urgencia de volver a probar, no el vector CVSS.

La falta de una corrección de un paquete **sin corrección del fabricante todavía** sigue siendo un
hallazgo (califíquelo por su peor CVE; la remediación consiste en mitigar y supervisar).

### Actualidad de las fuentes

KEV, EPSS, los datos de actualizaciones de Microsoft, los avisos de OSV y endoflife.date son
instantáneas. Escriba siempre la fecha de la instantánea en `kev` y `epss`, e indique la antigüedad
de los datos cuando se generó el informe. Un estado KEV basado en datos de hace más de unos días
puede ser incorrecto: actualice los datos antes de confiar en «no (not in KEV)».

## Reglas

- Mantenga un estado honesto. **candidate** = señal bruta de una herramienta o heurística pendiente
  de validación por un analista; **validated** = una observación determinista de solo lectura;
  **confirmed** = un analista lo ha confirmado y ha descrito la ruta de explotación u observación.
  La automatización solo escribe `candidate` o `validated`; solo un analista escribe `confirmed`.
  Nunca promueva un hallazgo para subir su gravedad. Las coincidencias de escáneres automáticos, las
  heurísticas y todo lo que las evidencias marquen como «sin confirmar» empiezan como `candidate`.
  Los datos sintéticos o de demostración (`synthetic: true`) nunca son un hallazgo en un informe
  real.
- Cada hallazgo Crítico/Alto necesita evidencias y una remediación concreta, lista para su
  responsable: un hallazgo sobre el que el equipo no puede actuar es solo medio hallazgo.
- Elimine duplicados: la misma causa raíz en 40 hosts es un único hallazgo con un recuento de
  afectados, no 40 hallazgos. Mantenga listados todos los activos afectados (o contados, con una
  referencia a la lista completa) para que la eliminación de duplicados nunca oculte un host a la
  remediación.

## Ejecútelo con Axoltek

- **GUI:** la puntuación se hace automáticamente durante una ejecución (`gui.btn_run`, «Ejecutar
  evaluación de seguridad»; ayuda `run.controls`). Mantenga actualizados los datos de
  vulnerabilidades en la sección `wiz.cw_vuln_title` «Datos de vulnerabilidades en este equipo»
  (ayuda `vulndata`). Los resultados con credenciales aparecen en `wiz.cw_res_title` «Resultados
  con credenciales» (ayuda `cred.results`). Lea la lista puntuada en la tarjeta
  `gui.card_deliverables` (ayuda `deliverables`).
- **CLI** (PowerShell, desde la raíz del repositorio, tras `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the facts model (adds KEV, EPSS and SSVC to each finding) without rendering HTML
  python -m axoltek.report.cli model ./engagement
  # Compute a CVSS v3.1 score from a vector instead of typing it in
  python -c "from axoltek.report.cvss import calculate_cvss31; print(calculate_cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))"
  # Record an analyst decision (risk accepted or false positive needs a name)
  python -m axoltek.lifecycle.store set-state ./engagement <fingerprint> risk_accepted --by "<name>" --note "<why>"
  python -m axoltek.lifecycle.store metrics ./engagement
  ```

  La utilidad de CVSS muestra `(base score, severity, impact, exploitability)`, por ejemplo
  `(9.8, 'Critical', 5.87, 3.89)`.
- **Dónde quedan los resultados:** los archivos de hallazgos en `findings/` (uno por hallazgo), los
  datos enriquecidos en `report/report-model.json` (`in_cisa_kev`, `epss_score`,
  `epss_percentile`, `confidence_badge`, `disproved_findings`), y los estados del analista, las
  fechas límite de los SLA y el tiempo de corrección en `lifecycle/triage.json`.
- **Nivel:** la puntuación en sí no necesita ninguno (solo lee archivos). Las evidencias con
  credenciales que respaldan un hallazgo *confirmado* se recopilaron en Nivel 2.
- **Cómo comprobarlo:** cada hallazgo Crítico/Alto de `report/report-model.json` tiene evidencias y
  una remediación; `kev` y `epss` llevan fecha de instantánea; ningún hallazgo con
  `confidence: potential` se describe como confirmado; `lifecycle.store metrics` muestra el número
  de elementos vencidos que usted espera.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | Datos de vulnerabilidades en este equipo |
| `help.vulndata.title` | Vulnerability data | Datos de vulnerabilidades |
| `wiz.cw_res_title` | Credentialed results | Resultados con credenciales |
| `help.cred.results.title` | Credentialed results | Resultados con credenciales |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
<!-- labels:end -->
