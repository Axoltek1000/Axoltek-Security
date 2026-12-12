<!-- translation: lang=es source=plugins/axoltek-device/skills/home-and-small-office-assessment/SKILL.md source-sha256=22dc27fe1604 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Evaluación de hogares y pequeñas oficinas (`home-and-small-office-assessment`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Esta skill cubre dos tareas:

1. **Una revisión de seguridad a la medida de un hogar o una pequeña oficina.** Breve, de Nivel 1
   (solo lectura), explicada con palabras cotidianas y con unas pocas correcciones claras en lugar
   de una larga lista técnica.
2. **Smart Home Assist.** El dispositivo portátil Axoltek puede actuar como mando a distancia de la
   televisión, el proyector, el ventilador, las luces y la bomba de calor del propio usuario. Esta
   skill explica cómo funciona y, sobre todo, las reglas de seguridad para enviar señales.

**Requisitos previos:** `scope-and-authorization` superado (el usuario es propietario del hogar o
de la oficina, o tiene permiso por escrito), y trabajo bajo `safety-ruleset`. Nunca pida ni guarde
datos sobre las personas que viven o trabajan allí. En todo lo que redacte (hallazgos, ejemplos,
pruebas, documentación) use nombres genéricos como «Hogar 1», «Salón», «TV 1»; nunca nombres reales,
direcciones, nombres de red ni una descripción del hogar de nadie.

## Parte 1: la revisión del hogar o de la pequeña oficina

### Paso 1: elija el perfil

Use `tools/axoltek/profiles.py` (`recommend_profile(seats, ...)`) con `data/org-profiles.json` y
confirme la elección con el usuario:

| Perfil | Cuándo | Versiones del informe | Marcos | Análisis |
|---|---|---|---|---|
| `home` | Un hogar | `home-plain-language`, `it-admin-monday` | NIST CSF 2.0 | Quick |
| `small-office` | Entre 1 y 20 puestos, aproximadamente | `executive`, `it-admin-monday` | NIST CSF 2.0, ASD Essential Eight, CIS Controls v8 | Quick |

Los dos perfiles tienen desactivados todos los conectores externos (sin SIEM, EDR, sistema de
tickets ni notificaciones) y por defecto se mantienen en Nivel 1. La aplicación automática de
parches se limita a estaciones de trabajo y portátiles dentro de una ventana aprobada; la contención
y los señuelos no están disponibles.

### Paso 2: ejecute las comprobaciones (derívelas a las skills especializadas)

| Área | Derivar a | Hogar | Pequeña oficina |
|---|---|---|---|
| Qué hay en la red (incluidos los aparatos domóticos) | `asset-discovery` | Sí | Sí |
| Configuración de la Wi-Fi y del router | `wifi-assessment`; con el dispositivo, `axoltek-device-and-rf-assessment` | Sí | Sí |
| Debilidades conocidas y actualizaciones pendientes | `vulnerability-scanning`, `patch-and-eol-review` | Sí | Sí |
| Televisores inteligentes, cámaras, enchufes y otros dispositivos IoT | `ot-ics-and-iot-security` (parte de IoT) | Sí | Sí |
| Dominio de correo (SPF, DKIM, DMARC) | `email-and-domain-security` | Si el hogar tiene un dominio propio | Sí |
| Secretos y contraseñas filtrados | `secrets-and-exposure-scanning`, `password-and-credential-audit` | Sí | Sí |
| Herramientas y agentes de IA en uso | `ai-llm-and-agentic-posture` | Sí | Sí |
| Cuentas de Microsoft 365 / Google | `entra-m365-review` | Opcional | Sí |
| Qué puede ver Internet | `external-exposure-and-ddos-resilience` | Opcional | Sí |
| Copias de seguridad y ransomware | `backup-and-ransomware-resilience` | Opcional | Sí |
| Proveedores informáticos externos y aplicaciones | `third-party-and-saas-risk` | No | Sí |

Todo lo que no se compruebe se indica como **«No evaluado»**, nunca como superado.

### Paso 3: informe con palabras sencillas

Genere la versión `home-plain-language` para un hogar y `executive` para una pequeña oficina, cada
una con `it-admin-monday` para quien haga las correcciones (`report-cli-and-variants`,
`posture-report-generator`). Empiece por las tres a cinco correcciones más importantes, diga cuánto
tarda cada una y evite la jerga. Si el usuario usó el dispositivo, el informe incluye además la
sección Smart Home Assist (parte 2, paso 5).

## Parte 2: Smart Home Assist (mandos del hogar)

El firmware del dispositivo es propietario y no está en este repositorio (no está publicado y no está
cubierto por la Apache License 2.0). Todo lo que sigue es la parte abierta de la plataforma en
`tools/axoltek/home/` y la página de la guía del dispositivo
`docs/axoltek-tutorial/<lang>/infrared.md`. El lado del PC nunca envía una señal: comprueba, prepara
y carga por USB, y **cada envío es una pulsación física de la rueda en el dispositivo**.

### Paso 1: las reglas de seguridad (dígaselas siempre al usuario)

Estas reglas se aplican en el dispositivo y se reproducen en el PC mediante `home/txgate.py`
(`policy`, `pair_gate`), `home/region.py` y `home/raw_policy.py`. Nunca ofrezca una forma de
eludirlas y nunca describa un método para hacerlo.

- **Nunca: seguridad y acceso.** Las alarmas, los equipos de seguridad de las personas, las
  cancelas, las puertas de garaje, las cerraduras y los vehículos nunca transmiten ni se vinculan.
  Sus mandos se clasifican como de seguridad, y sus señales en bruto nunca se guardan ni se
  comparten.
- **Calefactores: solo APAGAR, salvo desde la página del propio aparato.** Desde la GUI, las
  escenas, los barridos y cualquier otra vía, los calefactores, las estufas de gas, las mantas
  eléctricas, los aparatos de cocina, los hervidores, las secadoras y las planchas solo pueden
  **apagarse**, con un código de APAGADO específico verificado. Encender uno requiere una pulsación
  física de la rueda en la página de ese aparato en el dispositivo, por parte de alguien que pueda
  ver el aparato. Los calentadores de agua, los cargadores de vehículos eléctricos y las bombas
  necesitan esa pulsación física para cada envío.
- **Las bombas de calor / el aire acondicionado** son la clase «climate»: el estado completo (modo,
  temperatura de consigna de 16 a 31 °C) solo desde la pantalla del mando de la bomba de calor del
  dispositivo y con una pulsación física. Los barridos y las escenas siguen siendo solo de APAGADO.
  No hay temporizador de ENCENDIDO ni programación; solo el temporizador de APAGADO del propio
  aparato.
- **Pulsar para enviar.** En esta versión no hay envíos programados, por LAN, MQTT, Home Assistant,
  mando web ni repetidor. Un envío escrito desde la GUI necesita una confirmación escrita.
- **La vinculación con receptores de radio** está desactivada en esta compilación y, aun cuando se
  active, solo es para climatizadores, ventiladores, luces, enchufes, persianas y timbres, después
  de una advertencia, una confirmación escrita y el botón PROG / de aprendizaje del aparato.
- **Región de transmisión.** Los envíos sub-GHz se comprueban contra la lista de bandas de la región
  (por ejemplo, 315 MHz se rechaza en Nueva Zelanda). La región solo se cambia por el cable USB:
  escriba el nombre de la región y pulse la rueda en el dispositivo. Una región distinta del país
  del hogar aparece como elemento Medio en el informe.
- Úselo solo en los equipos del propio usuario. Lea
  [docs/LEGAL.md, sección 3](../../../../../docs/LEGAL.md) con el usuario antes del primer envío.

### Paso 2: añada un mando

En el panel **Mandos del hogar (Buscar mi código, importar, mandos instalados)** de la GUI, con el
dispositivo conectado por USB:

- **Buscar mi código:** elija el aparato y la marca (o «No sé la marca») y pulse **Iniciar en el
  dispositivo**. El dispositivo muestra un candidato cada vez; el usuario pulsa la rueda para
  enviarlo y responde YES o NO en el dispositivo. Nunca avanza por sí solo. YES guarda el mando
  completo.
- **Importar códigos desde un archivo:** elija **Formato**, **Tipo de aparato**, **De dónde viene el
  archivo** y **Nombre**, elija el archivo de códigos (512 KB como máximo), pulse **Comprobar
  archivo** y después **Instalar en el dispositivo**. Comprobar e instalar nunca envían nada. Los
  archivos JSON de climatización se guardan solo para aprendizaje; en su lugar, use el mando de la
  bomba de calor del dispositivo.
- **Bomba de calor / aire acondicionado:** en el dispositivo, `5. Infrared > 2. Universal Remote >
  Heat pump / AC > Full remote set-up`: elija la marca y después haga una prueba de APAGADO por cada
  familia de modelos. Si ninguna funciona, use Aprender un mando (los botones aprendidos de la bomba
  de calor siguen siendo solo de APAGADO).
- **Habitaciones y alcance:** asigne un mando a una habitación (Salón, Dormitorio, Despacho, etc.) y
  use la **Prueba de alcance infrarrojo (1, 3 y 5 m)** para comprobar que llega desde donde se
  sienta el usuario.

### Paso 3: licencias y procedencia de los códigos

`home/bundle.py` decide qué puede compartirse o distribuirse:

- **IRDB CSV** tiene su propia licencia restrictiva: el usuario debe marcar «He obtenido este
  archivo yo mismo y lo usaré solo en mis propios aparatos». Los datos de IRDB nunca se distribuyen,
  exportan ni comparten.
- Los archivos de origen desconocido («user import») permanecen solo en el PC y el dispositivo del
  usuario. Los códigos que el usuario aprendió en el dispositivo cuentan como suyos.
- La biblioteca de mando universal incluida en `tools/axoltek/home/data/universal/` lista la fuente
  y la licencia de cada conjunto en `PROVENANCE.csv` y `NOTICE.txt`.

### Paso 4: herramientas de mantenimiento (nunca descargan nada)

- `python -m axoltek.home.libdata --check` ejecuta las comprobaciones de publicación de la
  biblioteca incluida.
- `python -m axoltek.home.libbuild --out <dir> ...` reconstruye la biblioteca a partir de clones
  locales de git que hizo el responsable de mantenimiento; las fuentes se leen como datos no fiables
  y `--exclude-licence GPL-3.0-only` produce una compilación solo con licencias permisivas.
- `python -m axoltek.home.pack verify <file.axopack>` comprueba un paquete de biblioteca firmado
  (`build` y `keygen` son solo para el responsable de mantenimiento; la clave privada permanece sin
  conexión). El dispositivo rechaza todos los paquetes hasta que el responsable de mantenimiento
  haya creado una clave de publicación, y un paquete nunca contiene clases de aparatos de calor ni
  de seguridad.
- `python -m axoltek.home.menu_manifest` comprueba que las tablas de menús del dispositivo
  coinciden con `home/menu_manifest.json`.

### Paso 5: qué llega al informe

`home/report_log.py` guarda filas en `<engagement>/assets/home-assist-log.jsonl`: cambios de región,
vinculaciones, envíos rechazados (solo el recuento), estado del almacenamiento del dispositivo y un
reloj del dispositivo sin ajustar. Cada fila pasa antes por `raw_policy.sanitize_record()`, así que
ningún tiempo de señal en bruto llega nunca al registro ni al informe. El modelo del informe las
muestra como la sección Smart Home Assist. Los veredictos de las capturas del dispositivo pasan por
`axoltek-device-and-rf-assessment`.

## Ejecútelo con Axoltek

- **Ruta en la GUI:** selector de perfil de la organización (`home` o `small-office`) y después el
  flujo normal de análisis e informe; para Smart Home Assist, el panel **Mandos del hogar** de la
  pestaña inalámbrica (`home.title`).
- **Guía del dispositivo:** `docs/axoltek-tutorial/<lang>/infrared.md` (Buscar mi código, importar,
  mandos del hogar, bomba de calor / aire acondicionado, habitaciones); en español,
  `docs/axoltek-tutorial/es/infrared.md`.
- **Salidas:** los hallazgos y el informe del encargo; `assets/home-assist-log.jsonl`.
- **Nivel:** la revisión es de Nivel 1. Cada envío es una acción del usuario en el dispositivo y
  nunca se automatiza.
- **Aspectos legales:** [docs/LEGAL.md, sección 3](../../../../../docs/LEGAL.md) (radio y
  transmisión) y sección 9 (licencia del dispositivo y del firmware).

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `home.title` | Home remotes (Find my code, import, installed remotes) | Mandos del hogar (Buscar mi código, importar, mandos instalados) |
<!-- labels:end -->
