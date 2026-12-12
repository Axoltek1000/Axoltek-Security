<!-- translation: lang=es source=plugins/cloud-assessment/skills/external-exposure-and-ddos-resilience/SKILL.md source-sha256=e0786a7d1de3 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Exposición externa y resiliencia frente a DDoS

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Lo que está expuesto a internet es lo primero que ve un atacante. Esta skill inventaría de forma no intrusiva la superficie de ataque externa propia de la organización y después evalúa si su perímetro *sobreviviría* a una inundación volumétrica o de capa de aplicación, todo ello mediante la revisión de la arquitectura y de la configuración, no generando carga.

**Requisitos previos:** alcance superado, los dominios/rangos de IP/servicios dentro del alcance listados en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. El reconocimiento pasivo y la revisión de solo lectura de la configuración/arquitectura son de Nivel 1 (autónomo). Cualquier sondeo activo más allá del reconocimiento pasivo (análisis de puertos, interrogación de servicios) es de Nivel 2 (aprobación humana) y debe respetar la política de pruebas del proveedor. **La resiliencia frente a DDoS se evalúa ÚNICAMENTE mediante la revisión del diseño y de la configuración.** Lanzar o simular un ataque de denegación de servicio, hacer pruebas de carga hasta el fallo o cualquier estrés/inundación real contra el entorno está Prohibido en todos los niveles, sin excepciones.

## Trazar la superficie de ataque externa (de forma no intrusiva)

1. **Primero, descubrimiento pasivo.** OSINT, registros de transparencia de certificados, DNS pasivo, WHOIS y búsqueda pública para enumerar dominios, subdominios y hosts, sacando a la luz activos olvidados y en la sombra sin tocarlos.
2. **Servicios expuestos.** A partir de fuentes pasivas/de registros, catalogue los servicios, puertos e interfaces de administración expuestos a internet que no deberían ser públicos. El análisis activo de puertos/servicios para confirmarlo es de Nivel 2: obtenga la aprobación y respete las reglas de pruebas de AWS/Azure/GCP (algunos análisis requieren aviso previo al proveedor).
3. **Postura de TLS/DNS/correo.** Versiones/cifrados de TLS e higiene de certificados; DNSSEC; y autenticación del correo: alineación y política de SPF, DKIM y DMARC.

## Evaluar la resiliencia frente a DDoS (revisión de arquitectura, sin atacar)

Revise el *diseño*, con la configuración y la documentación como evidencia:

- **Absorción aguas arriba.** Presencia y cobertura de un CDN / WAF / servicio gestionado de protección contra DDoS (p. ej., protección contra DDoS nativa de la nube, proveedor de depuración de tráfico) delante de los orígenes; distribución anycast.
- **Protección del origen.** Ocultación del origen (orígenes que no se pueden resolver/enrutar directamente), lista de permitidos de IP limitada al CDN/servicio de depuración, y si hay fugas de rutas directas al origen.
- **Elasticidad y margen.** Directivas de escalado automático, margen de capacidad y limitación de velocidad / límites de conexiones en la capa 7.
- **Proceso.** Manuales de incidentes, SLA de los proveedores y vías de escalado, y conmutación por error probada: la resiliencia es responder/recuperar, no solo prevenir.

## Evaluar las defensas frente a bots y en la capa de aplicación

Cobertura de las reglas del WAF, limitación de la velocidad de las solicitudes y defensas frente al relleno de credenciales (credential stuffing) y el scraping; postura de CAPTCHA / desafíos JS. Anote los controles existentes como factores compensatorios: los cortafuegos perimetrales y un intermediario de acceso Zero Trust (p. ej., Zscaler) delante de las aplicaciones internas reducen la exposición directa y se deben tener en cuenta cuando realmente se apliquen.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (activo/dominio enmascarado), evidencia (fuente pasiva o referencia de configuración/arquitectura, nunca salida de un ataque), impacto en el negocio, remediación y referencias de marcos: NZISM; CIS Controls v8 12 (gestión de la infraestructura de red) y 13 (supervisión y defensa de la red); NIST CSF 2.0 Protect/Detect/Respond/Recover (resiliencia); NZ PSR. Elimine duplicados por causa raíz y marque los elementos no verificados como `candidate` (plausible).

## Salvaguardas

- Nada de pruebas de carga hasta el fallo, nada de DoS/estrés/inundación real, nada de simulaciones de botnets o de amplificación, nunca (Prohibido). Las conclusiones sobre resiliencia salen del diseño y de la configuración.
- Pasivo de forma predeterminada; cualquier sondeo activo es de Nivel 2 y está sujeto a la política de pruebas de penetración del proveedor, con aviso cuando sea necesario.
- Nunca envíe formularios, credenciales ni datos a los endpoints descubiertos. Registre los pasos activos en `activity-log.md`.
- Combínela con `cloud-posture-review` para la exposición del plano de control, tome el inventario de `asset-discovery`, puntúe con `risk-scoring` e informe a `engagement-orchestrator`.

## Ejecútelo con Axoltek

Axoltek automatiza partes del trazado de la exposición. **La resiliencia frente a DDoS y bots es solo metodología, sin automatización integrada**: Axoltek nunca genera carga y no tiene ninguna función de estrés ni de inundación.

**1. Primero, demuestre la propiedad.** Axoltek se niega a tocar una dirección o un dominio públicos de internet, en cualquier nivel, hasta que el operador demuestre que son suyos. La prueba es un registro DNS TXT `axoltek-verify=<token>` (o un archivo `/.well-known/axoltek-verify.txt` en un host) y es válida durante 30 días. Esta es la protección que impide usar el kit contra los sistemas de otras personas: nunca sugiera una forma de saltársela.

- GUI: **Defensa contra adversarios con IA** (`aad.title`, ayuda `aad`) → **Verificación de propiedad (objetivos públicos)** (`aad.own_title`, ayuda `aad.ownership`). Pulse **Crear token (si falta)** (`aad.own_new_token`), publique el registro TXT y después pulse **Comprobar DNS TXT ahora** (`aad.own_verify`).
- CLI, desde la carpeta `tools`: `python -m axoltek.ownership.verify new-token --scope <engagement>/scope.json`, después `python -m axoltek.ownership.verify verify --scope <engagement>/scope.json`, y `python -m axoltek.ownership.verify check --scope <engagement>/scope.json --target <host or address>` para ver si un objetivo concreto está permitido.
- Salida: `ownership/ownership-verification.json` en la carpeta del encargo.

**2. Qué se ejecuta automáticamente.**

- *Postura de correo y DNS* (SPF, DMARC, selectores DKIM habituales, MTA-STS, DNSSEC) para los dominios de `inScopeDomains`, en Nivel 1. Consulte `email-and-domain-security` para los detalles y las carencias.
- *Reglas de cortafuegos de nube abiertas a internet* (grupos de seguridad de AWS y NSG de Azure que permiten `0.0.0.0/0` hacia puertos de administración o de bases de datos): proceden de los recolectores de nube de solo lectura, en Nivel 2. Consulte `cloud-control-plane-collection`.
- *Descubrimiento de puertos y servicios* de los objetivos públicos dentro del alcance: forma parte de la evaluación normal una vez demostrada la propiedad. Axoltek lo permite en Nivel 1 para objetivos propios, pero esta skill mantiene la regla más estricta indicada arriba: obtenga la aprobación explícita de la persona antes de dirigir un análisis a direcciones públicas y siga la política de pruebas del proveedor de nube.

**3. Qué no está automatizado.** El descubrimiento de portales olvidados mediante transparencia de certificados solo existe como función de biblioteca controlada, sin cliente de red integrado ni punto de entrada en la GUI o la CLI; se describe en `cloud-control-plane-collection`. El DNS pasivo, WHOIS, OSINT, la revisión de los cifrados TLS del perímetro, la revisión del WAF y de la gestión de bots, y toda la revisión de arquitectura frente a DDoS siguen siendo manuales, como se describe en las secciones anteriores.

**Nivel.** Prueba de propiedad y revisión pasiva: Nivel 1. Recopilación en la nube: Nivel 2 (con credenciales). Sondeo activo más allá del análisis normal de objetivos propios: Nivel 2, aprobado por una persona. Cualquier prueba de carga o de inundación: Prohibido.

**Ruta en la GUI para la ejecución.** **01 · Alcance y encargo** (`gui.card_scope`, ayuda `scope`) → **02 · Nivel de ejecución y gobernanza** (`gui.card_tier`, ayuda `tier`) → **Ejecutar evaluación de seguridad** (`gui.btn_run`) → resultados en **04 · Entregables y centro ejecutivo** (`gui.card_deliverables`, ayuda `deliverables`).

**CLI para la ejecución.** Desde la carpeta `tools`: `./easy-run.ps1 -Tier 1` (añada `-ScanProfile Quick` para una primera pasada más ligera) y después `./build-report.ps1 -EngagementDir <engagement>` para regenerar el informe.

**Dónde queda la salida.** `ownership/ownership-verification.json`, `assets/inventory.json` (hosts y puertos descubiertos), `assets/email-domain-posture.json`, `findings/` (un archivo Markdown por hallazgo) y `report/posture-report.html`.

**Cómo verificarlo.** `python -m axoltek.ownership.verify status --scope <engagement>/scope.json` muestra cada prueba como `VALID` o `INVALID/EXPIRED`. El guard de análisis rechaza un objetivo público sin una prueba válida (el rechazo aparece en el registro de la ejecución). Un objetivo rechazado no se evaluó: nunca lo presente como «limpio». Registre usted mismo la evidencia de la revisión frente a DDoS (diagramas de arquitectura, ajustes del proveedor, manuales) en `engagement/findings/`.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `aad.title` | AI-Adversary Defence | Defensa contra adversarios con IA |
| `help.aad.title` | AI-Adversary Defence | Defensa contra adversarios con IA |
| `aad.own_title` | Ownership verification (public targets) | Verificación de propiedad (objetivos públicos) |
| `help.aad.ownership.title` | Ownership verification | Verificación de propiedad |
| `aad.own_new_token` | Create token (if missing) | Crear token (si falta) |
| `aad.own_verify` | Check DNS TXT now | Comprobar DNS TXT ahora |
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
<!-- labels:end -->
