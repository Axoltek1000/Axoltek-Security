<!-- translation: lang=es source=plugins/purple-team/skills/detection-and-logging-coverage/SKILL.md source-sha256=c1f18898290f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Cobertura de detección y registro (`detection-and-logging-coverage`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

La prevención acaba fallando, así que la pregunta real es si el entorno puede ver al atacante una
vez dentro. Esta skill mide la detección con honestidad: qué fuentes de registros existen, cuáles
faltan, si el SIEM/EDR realmente las ingiere y alerta sobre ellas, y qué parte de la matriz ATT&CK
está cubierta de verdad, no solo licenciada.

**Requisitos previos:** el alcance está aprobado; las fuentes de registros, los tenants de SIEM/EDR
y los repositorios de detecciones dentro del alcance constan en `engagement/scope.md`, y usted
trabaja bajo `safety-ruleset`. Revisar la configuración de registros, las canalizaciones y el
contenido de detección es Tier 1 (solo lectura, autónomo). Generar telemetría real para probar una
detección es intrusivo y corresponde a `adversary-emulation-and-attack-mapping` bajo Tier 2
(aprobación humana explícita). Nunca se desactiva el registro, nunca se eliminan registros y nunca
se realizan acciones destructivas o de exfiltración (Prohibido en todos los niveles).

## Inventaríe las fuentes de registros y encuentre las carencias

- Enumere las fuentes por ámbito: endpoints (EDR, Sysmon, PowerShell/script-block), Active
  Directory e identidad (registros de seguridad de los DC, inicio de sesión y auditoría de Entra),
  nube (auditoría del plano de control y del plano de datos) y red (cortafuegos, DNS, proxy,
  NetFlow).
- Para cada una, confirme que está activada, reenviada, analizada y conservada durante un periodo
  útil. Una fuente que registra localmente pero nunca llega al SIEM es un punto ciego.
- Señale las carencias clásicas: sin registro de línea de comandos o procesos, registro de
  PowerShell desactivado, DNS y proxy sin capturar, auditoría en la nube desactivada o con
  retención corta.

## Evalúe el SIEM/EDR y la calidad de las reglas de detección

- Confirme que la ingesta llega de verdad y se puede consultar; revise el análisis para que los
  campos sean utilizables y no bloques en bruto. Un análisis defectuoso anula en silencio buenas
  reglas.
- Revise el contenido de detección en cobertura y calidad: ¿las reglas están mapeadas a técnicas
  de ATT&CK, ajustadas contra falsos positivos y alertan a una cola supervisada?
- Distinga entre «existe una regla» y «la regla se dispararía y se clasificaría». La fatiga de
  alertas y las colas sin supervisión son hallazgos por sí mismos.

## Puntúe la cobertura frente a ATT&CK

- Construya un mapa de calor de cobertura sobre las tácticas y técnicas de ATT&CK relevantes para
  el entorno, ponderando por el comportamiento probable del adversario y no por el recuento bruto.
- Herramientas ilustrativas gestionadas por el equipo: Sigma / sigma-cli (reglas de detección
  portables y revisables), MITRE ATT&CK Navigator (mapas de calor de cobertura), DeTT&CT (puntuación
  de fuentes de datos y detecciones), Wazuh (SIEM/XDR abierto para telemetría de referencia).
  Registre la herramienta y su versión; sirven de apoyo a la revisión, no atacan nada.
- Combínela con `adversary-emulation-and-attack-mapping`: emule una técnica y confirme aquí si la
  fuente de registros la capturó y si la detección se disparó.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde
(recuentos enmascarados de fuentes o hosts, tenant), evidencia (extracto de configuración,
puntuación de cobertura, o ID de la herramienta más su nota), impacto en el negocio (lo que un
atacante podría hacer sin ser visto), remediación (activar la fuente, corregir el reenvío o el
análisis, añadir o ajustar la detección) y referencias de marcos (ID de técnicas de MITRE ATT&CK,
NIST CSF 2.0 Detect, CIS Controls 8 «Audit Log Management» y 13 «Network Monitoring and Defense»,
registro y auditoría de eventos de NZISM).

## Ejecútelo con Axoltek

Axoltek ayuda de tres maneras: escribe borradores de reglas de detección para cada hallazgo al
generar el informe, tiene un canario Tier 3 que comprueba si un comando inofensivo se registra y
genera alerta, y mapea los hallazgos a los marcos que usted elija. No se conecta a su SIEM ni a su
EDR y nunca despliega una regla.

**Ruta en la GUI (inicie el panel con `tools/easy-run.ps1 -Gui`):**

1. Tarjeta **«04 · Entregables y centro ejecutivo»** (etiqueta `gui.card_deliverables`, ayuda
   `deliverables`) → **«Informe técnico en Markdown»** (etiqueta `gui.deliv_md`): incluye las
   reglas de detección Sigma y SIEM generadas junto a los hallazgos.
2. **Marcos del informe** (etiqueta `wiz.fw_title`, ayuda `frameworks`): elija los marcos a los
   que se mapean los hallazgos. Muestra cómo se relacionan los hallazgos con los controles. No es
   una certificación, una auditoría ni un dictamen de cumplimiento.
3. **Paquete de evidencias para el auditor** (etiqueta `wiz.pack_title`, ayuda `auditorpack`): un
   zip para su auditor con el alcance, el método, los hallazgos mapeados y huellas a prueba de
   manipulación de las evidencias.
4. Para comprobar que el registro funciona de extremo a extremo, use la tarea Tier 3
   `T3-PURPLE-TELEMETRY-01` (tarjeta **«02 · Nivel de ejecución y gobernanza»**, ayuda
   `tier.tasks`). Ese paso corresponde a `adversary-emulation-and-attack-mapping`.
5. La tarjeta **«Herramientas de seguridad»** (etiqueta `gui.card_tools`, ayuda `tools`) puede
   instalar las herramientas de revisión mencionadas (sigma-cli, ATT&CK Navigator, DeTT&CT, Wazuh).

**CLI:**

```powershell
# Build the report; this also writes the detection rules and the attack graph
./tools/build-report.ps1 -EngagementDir ./engagement
python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,PCI-DSS-4.0.1

# Auditor evidence pack for the mapped findings
python -m axoltek.report.cli auditor-pack ./engagement --frameworks ISO-27001-2022 --lang en
```

`build-report.ps1` genera el informe y además escribe las reglas de detección y el grafo de
ataque; `auditor-pack` crea el paquete de evidencias para el auditor con los hallazgos mapeados
(use `--lang es` si lo quiere en español).

El paquete de reglas integrado «Agentic Intrusion» y la identificación de escáneres de IA en los
registros se tratan en `detection-as-code-and-sigma`.

**Dónde se guardan los resultados (carpeta del encargo):**

- `assets/detections/sigma/<finding-id>.yml`: una regla Sigma portable por hallazgo.
- `assets/detections/sentinel/<finding-id>.kql` y `assets/detections/splunk/<finding-id>.spl`: la
  misma regla como consultas de Microsoft Sentinel y Splunk.
- `assets/remediation/`: scripts de corrección que deben revisarse antes de ejecutarlos (nunca se
  ejecutan automáticamente).
- `report/auditor-evidence-pack.zip`: el paquete para el auditor (ruta predeterminada).

**Nivel:** generar informes, reglas y el paquete es Tier 1 (nada toca un objetivo). Generar
telemetría real es Tier 3 en Axoltek.

**Cómo comprobar el resultado:**

- Cuente los archivos de `assets/detections/sigma/`: debe haber uno por hallazgo.
- Trate cada regla generada como un **borrador**. Léala, pruébela en un espacio de trabajo SIEM
  fuera de producción y ajústela antes de que nadie la despliegue. Una regla generada no demuestra
  que exista cobertura.
- Informe de cobertura solo para las reglas que se desplegaron, se dispararon en una prueba y
  llegaron a una cola supervisada.

## Salvaguardas

- Solo lectura en todo momento: revise la configuración y el contenido; nunca desactive el
  registro, elimine registros ni modifique reglas de detección en producción durante la evaluación.
- No exporte registros en bruto fuera de las instalaciones; trabaje in situ o con muestras
  enmascaradas acordadas y trate cualquier secreto capturado según `safety-ruleset` (enmascárelo,
  nunca lo pegue).
- Generar telemetría de prueba es Tier 2: delegue en `adversary-emulation-and-attack-mapping`.
  Registre cada acción en `activity-log.md`; escale los pasos dudosos a través de
  `engagement-orchestrator`.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `gui.deliv_md` | Technical Markdown Report | Informe técnico en Markdown |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `gui.card_tools` | Security Tools | Herramientas de seguridad |
<!-- labels:end -->
