<!-- translation: lang=es source=plugins/reporting-and-benchmark/skills/maturity-benchmark/SKILL.md source-sha256=38bbe455a1bb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Evaluación comparativa de madurez (`maturity-benchmark`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Una lista de hallazgos indica lo que está roto. Una evaluación comparativa indica a la dirección
**dónde se sitúa la organización frente a un estándar reconocido y qué hace falta para cerrar la
diferencia**: algo sobre lo que un directivo puede actuar y hacer seguimiento en el tiempo.

## Marcos con los que comparar

Use los marcos pertinentes para la organización. Para un organismo público de NZ, empiece por los
dos primeros:

- **NZISM** (NZ Information Security Manual): la base de los controles de seguridad de la
  información del sector público de NZ.
- **NZ PSR** (Protective Security Requirements): mandato de gobernanza y de seguridad del personal,
  física y de la información.
- **CIS Controls v8**: 18 controles, útiles para una base técnica concreta y priorizada (Grupos de
  Implementación IG1–IG3).
- **ASD Essential Eight**: ocho mitigaciones con un modelo de madurez de 0 a 3; un cuadro de mando
  excelente, directo y comprensible para la junta (parches, MFA, control de aplicaciones,
  restricción de administradores, refuerzo de macros y Office, copias de seguridad).
- **NIST CSF 2.0**: seis funciones (Govern, Identify, Protect, Detect, Respond, Recover) para un
  relato a nivel de gestión.

Asigne cada hallazgo al menos a un ID de control de los marcos en uso (regístrelo en
`framework_refs` del hallazgo). La ausencia también cuenta: un control que exige el estándar y del
que no encontró evidencia es en sí mismo una carencia.

### Vistas de carencias por marco (indicadores de alineación, no certificación)

Además de la puntuación de madurez por ámbito, Axoltek puede asignar hallazgos y resultados de
comprobaciones a los controles de un marco y mostrar una **vista de carencias** para cada uno. Las
claves exactas de los marcos son:

| Clave | Marco |
|---|---|
| `ISO-27001-2022` | ISO/IEC 27001:2022 (Anexo A más cláusulas 4-10) |
| `SOC2-TSC` | SOC 2 Trust Services Criteria |
| `PCI-DSS-4.0.1` | PCI DSS v4.0.1 |
| `NIST-CSF-2.0` | NIST CSF 2.0 (también el «nodo central» a través del cual se enlazan otros marcos) |
| `NZ-Privacy-Act-2020` | NZ Privacy Act 2020 (los principios de privacidad se trasladaron aquí desde `NZISM-NZPA`) |
| `GDPR` | RGPD de la UE |
| `MX-LFPDPPP-2025` | LFPDPPP 2025 de México |
| `NZISM-NZPA` | NZISM |
| `HIPAA-Security` | HIPAA Security Rule |
| `ASD-Essential-Eight` | ASD Essential Eight |
| `CIS-Controls-v8` | CIS Controls v8 |
| `NZ-PSR` | NZ Protective Security Requirements |

Cada fila de control recibe exactamente un estado. Explíqueselos al usuario con palabras sencillas
(el informe puede mostrar el texto en inglés entre comillas):

- **«Gap observed»** (carencia observada): un hallazgo o una comprobación fallida apunta
  directamente a este control.
- **«No gap observed in tested scope»** (sin carencias en el alcance probado): las comprobaciones
  asignadas se ejecutaron y se superaron. No significa que el control se «cumpla» para toda la
  organización.
- **«Technical evidence only»** (solo evidencia técnica): una parte del control se puede probar y
  esa parte se superó. El resto requiere personas, políticas o documentación.
- **«No finding recorded (coverage unknown)»** (sin hallazgos registrados, cobertura desconocida):
  hay comprobaciones asignadas, pero no consta que se ejecutaran.
- **«Not assessed»** (no evaluado): nada en esta ejecución lo probó.
- **«Outside technical scan, organisation to evidence»** (fuera del análisis técnico; la
  organización debe aportar la evidencia): un escáner no puede probarlo (por ejemplo, una política
  o una cerradura física).
- **«Not evaluated: no in-scope host is tagged as cardholder data environment»** (solo PCI): ningún
  host dentro del alcance está etiquetado como parte del entorno de datos de titulares de tarjetas
  (`scope.json` `reporting.cde`).

Reglas de honestidad que aplica la herramienta y que usted debe mantener con sus propias palabras:

- Solo la evidencia **directa** fija un estado. Las filas «Possibly related (via NIST CSF hub)»
  (posiblemente relacionadas a través del nodo NIST CSF) se muestran como contexto y nunca cambian
  un estado.
- **No hay porcentaje de cumplimiento.** La única cifra es la *cobertura técnica*: la proporción de
  controles técnicamente comprobables que se comprobaron realmente.
- Nunca escriba «conforme», «certificado», «atestación», «informe SOC 2», «análisis ASV» ni «SoA».
  Una vista de carencias es un indicador de alineación, no una auditoría, una certificación ni un
  dictamen de cumplimiento. Las vistas de PCI indican además que no son un análisis ASV ni una
  evaluación QSA.
- Hoy los títulos de los controles y los textos de las reglas son datos en inglés. Están previstos
  títulos traducidos por control en los archivos de datos; hasta entonces, el informe muestra el
  título en inglés junto a la interfaz traducida.

## Puntuación de madurez por ámbito

Puntúe cada ámbito con una escala sencilla y defendible de 0 a 5 (o reutilice la escala 0–3 de
Essential Eight donde encaje). Incluya la rúbrica en el informe para que las puntuaciones sean
reproducibles:

| Nivel | Significado |
|---|---|
| 0 | Ausente: el control no existe. |
| 1 | Inicial: improvisado, incoherente, sin documentar. |
| 2 | En desarrollo: desplegado en parte, quedan carencias. |
| 3 | Definido: implantado y documentado en la mayor parte del parque. |
| 4 | Gestionado: aplicado de forma coherente, medido, con las excepciones controladas. |
| 5 | Optimizado: mejora continua, probado (por ejemplo, red/purple team), automatizado. |

Ámbitos sugeridos: identidad y acceso; red y segmentación; gestión de vulnerabilidades y parches;
endpoints y dispositivos; nube y SaaS; exposición externa y resiliencia frente a DDoS y bots;
registro, detección y respuesta; copias de seguridad y recuperación; gobernanza y políticas.
Obtenga la puntuación de cada ámbito a partir de sus hallazgos (un hallazgo crítico limita el ámbito
a un nivel bajo) y de la evidencia positiva de controles que funcionan.

## Resultado

1. **Cuadro de mando**: una tabla de ámbito × nivel actual × nivel objetivo, más la fila de
   Essential Eight (0–3) y la cobertura de los IG de CIS. Es la referencia que la dirección sigue
   trimestre a trimestre.
2. **Principales carencias para alcanzar un nivel empresarial**: las acciones concretas y
   priorizadas que elevan los ámbitos más bajos, vinculadas a los hallazgos que las justifican y a
   un control del marco. Formúlelas como «para pasar Identidad de 2→3, haga X, Y, Z».
3. **Cómo es el estado deseado**: una breve descripción del estado objetivo para cada ámbito débil,
   para que el equipo conozca el destino y no solo el siguiente paso.

## Reglas

- Sea honesto con la cobertura: puntúe solo los ámbitos que el encargo evaluó realmente; marque el
  resto como «no evaluado» y no sugiera una puntuación que no pueda respaldar.
- Una evaluación comparativa es una foto de un momento: féchela y registre el alcance que refleja
  para que la próxima evaluación sea una comparación justa.
- Vincule cada mejora recomendada a un control y a un hallazgo; evite consejos genéricos que el
  equipo no pueda relacionar con la evidencia.
- Los resultados con credenciales (Tier 2, obtenidos con un inicio de sesión WinRM o SSH) cuentan
  como evidencia más sólida que las deducciones por banner. Un hallazgo marcado como *confirmed
  (credentialed)* puede limitar un ámbito; una coincidencia *potential* (por banner de versión)
  debe describirse como «posible» hasta que se confirme o se descarte.

## Ejecútelo con Axoltek

- **GUI:** el cuadro de mando de madurez forma parte de todos los informes. Ejecute la evaluación
  (`gui.btn_run`, «Ejecutar evaluación de seguridad»; ayuda `run.controls`) y abra la tarjeta
  `gui.card_deliverables` («04 · Entregables y centro ejecutivo»; ayuda `deliverables`). Para
  elegir qué marcos tienen vista de carencias, use la sección `wiz.fw_title` (vea la tabla de
  etiquetas; ayuda `frameworks`) de la misma tarjeta, marque los marcos, pulse `wiz.fw_save` y
  ejecute o regenere el informe. La elección se guarda en `scope.json` como
  `reporting.frameworks`. Una vez firmado el alcance, la GUI no lo modifica; elija los marcos antes
  de firmar o indique `--frameworks` en la línea de comandos.
- **CLI** (PowerShell, desde la raíz del repositorio, tras `$env:PYTHONPATH = 'tools'`):

  ```powershell
  # Rebuild the report with gap views for chosen frameworks (keys from the table above)
  python -m axoltek.report.cli render ./engagement --frameworks ISO-27001-2022,NIST-CSF-2.0,ASD-Essential-Eight
  # Or the PowerShell wrapper (uses scope.json reporting.frameworks)
  ./tools/build-report.ps1 -EngagementDir ./engagement
  # Facts only, no HTML: writes report/report-model.json
  python -m axoltek.report.cli model ./engagement
  ```

  Es decir: regenerar el informe con vistas de carencias para los marcos elegidos (claves de la
  tabla anterior); o usar el contenedor de PowerShell (que usa `reporting.frameworks` de
  `scope.json`); o generar solo los hechos, sin HTML, en `report/report-model.json`. Una clave de
  marco desconocida detiene el comando con el código de salida 2 e indica la clave.
- **Dónde se guardan los resultados:** `report/posture-report.html` y `.md` (cuadro de mando, fila
  de Essential Eight, una vista de carencias por marco) y `report/report-model.json`
  (`maturity_scorecard`, `gap_views`, `selected_frameworks`).
- **Nivel:** no se necesita ninguno. La puntuación solo lee archivos que ya están en la carpeta del
  encargo y nunca contacta con un objetivo.
- **Compruebe el resultado:** abra `report/report-model.json` y confirme que los ámbitos que la
  ejecución no probó tienen una puntuación nula («No evaluado»), que cada vista de carencias lleva
  la etiqueta «Indicador de alineación, no certificación» («Alignment indicator, not certification»)
  y que `selected_frameworks` enumera lo que pidió.
- **Límite conocido:** `tools/Compare-Engagement.ps1` sigue leyendo la madurez de
  `report/maturity.json`, que el generador de informes actual no escribe. Hasta que se corrija, la
  línea de madurez trimestral de una comparación muestra «n/a»; cite la madurez de
  `report/report-model.json`.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `wiz.fw_save` | Save framework choice | Guardar la selección de marcos |
<!-- labels:end -->
