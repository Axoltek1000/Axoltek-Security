<!-- translation: lang=es source=plugins/purple-team/skills/phishing-and-social-engineering-readiness/SKILL.md source-sha256=4bca49188b2b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Preparación ante phishing e ingeniería social (`phishing-and-social-engineering-readiness`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

El phishing es la principal vía real de acceso inicial contra organismos públicos, por lo que la
capa humana debe medirse como cualquier otro control. Esta skill realiza simulaciones de phishing
autorizadas y mide la concienciación para saber cómo responden las personas (cuántas hacen clic,
cuántas lo reportan y con qué rapidez) y convierte esos datos en mejor formación y mejores
procesos. El personal se trata como la defensa de la organización, no como su objetivo.

**Requisitos previos:** el alcance está aprobado; la población objetivo, las exclusiones y las
aprobaciones constan en `engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. Diseñar
campañas y analizar resultados agregados es trabajo preparatorio. **Enviar cualquier cosa al
personal real es Tier 2**: requiere aprobación explícita antes del lanzamiento, con el visto bueno
de la dirección, RR. HH. y comunicación interna (y aviso al sindicato o comité de empresa cuando
corresponda). Las páginas de destino nunca deben capturar contraseñas reales: registre solo el
evento de clic o envío y nunca almacene credenciales (Prohibido). No se señala ni se sanciona a
personas concretas; informe siempre de forma agregada.

## Diseñe la campaña de forma ética

- Obtenga primero las aprobaciones: el patrocinador directivo, RR. HH. y comunicación interna
  deben aprobar el alcance, el calendario y los mensajes; informe al sindicato o comité de empresa
  cuando corresponda.
- Diseñe escenarios de dificultad realista ligados a amenazas reales y evite señuelos dañinos
  (despidos, bonificaciones, duelo, salud) que deterioran la confianza y el bienestar.
- Acuerde de antemano el plan de bienestar: sin humillaciones, resultados confidenciales y un
  mensaje claro de que el ejercicio mide el sistema, no el valor de cada persona.

## Realice simulaciones autorizadas con seguridad

- Herramientas gestionadas por el equipo: Gophish para el envío de campañas autorizadas y el
  seguimiento de eventos. Registre la herramienta, su versión y el escenario utilizado.
- Las páginas de destino solo registran el evento de comportamiento (visita, clic en el enlace y
  «habría enviado») y no deben aceptar, transmitir ni almacenar ninguna credencial real. Elimine y
  descarte cualquier texto escrito en un campo.
- Ofrezca formación inmediata: al hacer clic, redirija a una página breve y amable que enseñe algo,
  en lugar de a un callejón sin salida.

## Mida y oriente a la formación, no al castigo

- Mida la tasa de clics, la tasa de reporte (la métrica más importante: ¿usa la gente el botón de
  reporte?) y la tasa de envío simulado de credenciales, además del tiempo hasta el reporte.
- Informe por equipos o de forma agregada; nunca clasifique ni nombre a personas. Use los
  resultados para dirigir la formación de concienciación, ajustar el flujo de reporte y justificar
  controles técnicos (MFA, filtrado de correo), no para sancionar a nadie.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde
(población agregada y franjas por departamento, sin nombres), evidencia (tasas de clic, reporte y
envío, tiempo hasta el reporte; nunca credenciales capturadas), impacto en el negocio
(probabilidad de acceso inicial), remediación (formación de concienciación, adopción del botón de
reporte, MFA y filtrado de correo) y referencias de marcos (NIST CSF 2.0 Protect: concienciación y
formación; CIS Control 14 «Security Awareness and Skills Training»; seguridad del personal de
NZISM; NZ PSR).

## Ejecútelo con Axoltek

Solo metodología, sin automatización integrada. Axoltek no envía, sigue ni puntúa campañas de
phishing, y no tiene ninguna tarea Tier 2 para esta skill.

Lo que sí ofrece:

- La tarjeta **«Herramientas de seguridad»** (etiqueta `gui.card_tools`, ayuda `tools`; inicie el panel con
  `tools/easy-run.ps1 -Gui`) puede instalar Gophish. Se ofrece con una advertencia de uso
  autorizado. Ejecutar una campaña sigue siendo un paso Tier 2 gestionado por el equipo, con las
  aprobaciones indicadas arriba.
- Registre a mano los resultados de la campaña como hallazgos agregados en `engagement/findings/`
  (sin nombres ni credenciales capturadas). Después, regenere el informe con
  `./tools/build-report.ps1 -EngagementDir ./engagement`; los informes generados se guardan en
  `report/`.
- Para comprobar que la protección contra la suplantación de correo (SPF, DKIM, DMARC) funciona,
  lo que reduce la probabilidad de que llegue phishing real, use `email-and-domain-security`. La
  tarea Tier 2 de Axoltek `T2-EMAIL-SPOOFCHECK-01` pertenece a esa skill.

**Cómo comprobar el resultado:** el informe muestra sus hallazgos agregados tal como los registró.
Axoltek no verifica las cifras de la campaña, así que indique su origen (herramienta, versión,
fechas de la campaña) en el campo de evidencia.

## Salvaguardas

- No envíe nada al personal real sin aprobación Tier 2 y sin el visto bueno de dirección, RR. HH.
  y comunicación; respete las exclusiones y el calendario acordados.
- Nunca capture, transmita ni almacene credenciales reales: registre solo el evento; no use
  señuelos dañinos o engañosos que perjudiquen el bienestar.
- Sin informes punitivos ni individuales; solo datos agregados. Registre cada campaña en
  `activity-log.md`; escale los pasos dudosos a través de `engagement-orchestrator`.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tools` | Security Tools | Herramientas de seguridad |
<!-- labels:end -->
