<!-- translation: lang=es source=plugins/resilience-and-response/skills/backup-and-ransomware-resilience/SKILL.md source-sha256=65c4762fe0c4 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Resiliencia de copias de seguridad frente al ransomware (`backup-and-ransomware-resilience`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

La única medida honesta de la resiliencia frente al ransomware es si el organismo puede restaurar,
con la rapidez suficiente, a partir de copias que el atacante no puede alcanzar. Esta skill evalúa
esa capacidad de recuperación revisando el diseño de las copias de seguridad, su cobertura y, sobre
todo, la evidencia de que las restauraciones se han probado de verdad. Una copia que nunca se ha
restaurado es una esperanza, no un control.

**Requisitos previos:** el alcance está aprobado; los sistemas de copia de seguridad dentro del
alcance, el inventario de sistemas críticos y los registros de pruebas de restauración constan en
`engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. Revisar la configuración de copias,
la documentación y la evidencia de pruebas de restauración es Tier 1 (solo lectura, autónomo).
**La resiliencia se evalúa SOLO mediante revisión.** Simular ransomware, cifrar o borrar datos
reales, desplegar malware de prueba o provocar un evento destructivo en el entorno está Prohibido
en todos los niveles, sin excepciones.

## Evalúe el diseño de las copias frente a 3-2-1-1-0

Revise el diseño, respaldado por la configuración y la documentación:

- **3 copias, 2 soportes, 1 fuera de las instalaciones**: al menos tres copias de los datos, en dos
  tipos de soporte distintos, con una guardada fuera. Confírmelo con la configuración, no con el
  folleto del fabricante.
- **1 sin conexión o inmutable**: al menos una copia aislada físicamente o inmutable (WORM /
  object-lock), para que un atacante con acceso al dominio no pueda cifrarla ni borrarla.
- **0 errores de restauración**: las restauraciones se han probado y terminan sin errores. Es la
  cifra más importante y la que más a menudo falta.

## Evalúe la cobertura, los objetivos y la protección del sistema de copias

- **Cobertura.** Confirme que las copias incluyen de verdad los sistemas y datos críticos de los
  que depende el negocio (identidad, aplicaciones clave, bases de datos, configuración y datos en la
  nube), no solo los servidores de archivos fáciles.
- **RPO/RTO frente a la necesidad.** Compare los objetivos de punto de recuperación y de tiempo de
  recuperación con la tolerancia declarada por el negocio. Un RPO de 24 horas en un sistema que no
  puede perder una hora es un hallazgo, por buenas que sean las copias en lo demás.
- **Proteja el propio sistema de copias.** Las copias son un objetivo prioritario del ransomware:
  compruebe que hay credenciales separadas, que la infraestructura de copias no está unida al mismo
  AD que protege, que hay MFA en las consolas de copias y que el acceso de red está restringido.
  Los atacantes borran las copias antes de cifrar.

## Evalúe las restauraciones probadas (la evidencia decisiva)

- Exija evidencia de restauraciones realizadas: fechas, alcance, quién las hizo, tiempo empleado y
  si cumplieron el RTO. Prefiera simulacros de recuperación completa en un entorno aislado a
  comprobaciones puntuales de un solo archivo.
- Confirme que el procedimiento probado coincide con lo que supone el plan de respuesta a
  incidentes: esto enlaza directamente con `incident-response-readiness`, donde la recuperación es
  una fase del ciclo de vida.
- Enfoque ilustrativo gestionado por el equipo: revise los informes del producto de copias, la
  configuración de inmutabilidad y object-lock y los registros de simulacros de restauración.
  Ninguna herramienta detona ni cifra nada; las conclusiones se basan en la configuración y la
  evidencia.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde
(referencia enmascarada del sistema o repositorio), evidencia (extracto de configuración, ajuste de
inmutabilidad o registro de prueba de restauración; nunca la salida de un ataque simulado), impacto
en el negocio (datos irrecuperables, incumplimiento del RTO, copias que un intruso puede borrar),
remediación y referencias de marcos: ASD Essential Eight «Regular Backups» (nivel de madurez 0-3);
NIST CSF 2.0 Recover; CIS Control 11 (Data Recovery); NZISM; NZ PSR. Elimine duplicados por causa
raíz y marque los elementos no verificados como `candidate` (plausible).

## Salvaguardas

- Nunca simule ransomware, cifre o borre datos reales ni provoque un evento destructivo (Prohibido
  en todos los niveles). La resiliencia se juzga por el diseño, la configuración y la evidencia de
  restauraciones; aquí no se detona nada.
- Solo lectura en todo momento: no inicie restauraciones que sobrescriban producción, ni modifique
  calendarios de copias ni cambie la retención durante la evaluación.
- No exporte datos de copias fuera de las instalaciones; trabaje con informes y muestras
  enmascaradas acordadas, y trate cualquier secreto capturado según `safety-ruleset`. Registre los
  pasos de la revisión en `activity-log.md`.
- Enlaza con `incident-response-readiness` para la fase de recuperación; puntúe con
  `risk-scoring`, compare con `maturity-benchmark` e informe a `engagement-orchestrator`.

## Ejecútelo con Axoltek

**Solo metodología; no hay automatización integrada para la revisión de copias en sí.** Hoy ningún
recopilador de Axoltek lee productos de copias de seguridad, ajustes de inmutabilidad u
object-lock ni registros de pruebas de restauración. Las comprobaciones Tier 2 con credenciales
(`credentialed-host-collection`) leen la configuración de actualizaciones y seguridad de equipos
Windows y Linux; no inspeccionan los trabajos de copia. Haga esta revisión a mano con los pasos
anteriores y después use Axoltek para registrar, mapear y entregar los resultados.

**Obtención de la evidencia.** Pida al usuario que abra él mismo la consola de copias y exporte a un
archivo los informes de trabajos, cobertura, inmutabilidad y simulacros de restauración. Nunca le
pida que comparta la contraseña de la consola de copias o de una cuenta de servicio, y nunca
escriba una en un comando. Si un informe muestra secretos o datos personales, enmascárelos antes de
guardarlo en `engagement/evidence/`.

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS) y vaya
a la tarjeta **«04 · Entregables y centro ejecutivo»** (clave de etiqueta `gui.card_deliverables`,
ayuda `deliverables`).

1. En **Frameworks in the report** (`wiz.fw_title`, ayuda `frameworks`), marque los marcos que
   cubren las copias de seguridad, por ejemplo ASD Essential Eight (copias de seguridad
   periódicas), NIST CSF 2.0 (Recover) y CIS Controls v8 (Control 11), y pulse **Save framework
   choice** (`wiz.fw_save`). Esto mapea los hallazgos a controles. No es una certificación ni un
   dictamen de cumplimiento.
2. En **Auditor evidence pack** (`wiz.pack_title`, ayuda `auditorpack`), pulse **Build auditor
   evidence pack** (`wiz.pack_build`) para entregar a un auditor su evidencia de pruebas de
   restauración con huellas a prueba de manipulación. Marque **Include the evidence files** solo si
   el auditor los necesita y usted puede compartirlos.

**CLI.** Ejecute desde la carpeta `tools`:

| Tarea | Comando |
|---|---|
| Informe con marcos de copias de seguridad | `python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0,CIS-Controls-v8` |
| Versión para la junta o la aseguradora | añada `--variant board` o `--variant insurer` (las aseguradoras preguntan por las restauraciones probadas) |
| Paquete de evidencias para el auditor | `python -m axoltek.report.cli auditor-pack ../engagement --frameworks ASD-Essential-Eight,NIST-CSF-2.0 --lang en` |
| Lista de comprobación de retención de registros (compartida con la respuesta a incidentes) | `python -m axoltek.response dfir --engagement ../engagement --os windows,linux` |

**Dónde se guardan los resultados.** Sus hallazgos van en `engagement/findings/` y las
exportaciones de apoyo en `engagement/evidence/`. El informe se escribe en
`engagement/report/posture-report.html` (y `.md`), el paquete en
`engagement/report/auditor-evidence-pack.zip` y la lista de retención en
`engagement/response/log-retention-assessment.json`.

**Nivel.** Tier 1: solo revisión de configuración y documentos. Aquí nada restaura, cifra, borra ni
simula un ataque.

**Cómo verificar.** Abra el informe y compruebe que cada hallazgo de copias aparece con su mapeo a
Essential Eight / CSF / CIS y el nivel de confianza correcto (una restauración de la que vio
evidencia está confirmada; una afirmación sin registro de restauración sigue siendo `candidate`).
Abra el paquete de evidencias y confirme que su manifiesto incluye los archivos de pruebas de
restauración que añadió.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
| `wiz.fw_save` | Save framework choice | Guardar la selección de marcos |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
| `wiz.pack_build` | Build auditor evidence pack | Generar el paquete de evidencias para auditores |
<!-- labels:end -->
