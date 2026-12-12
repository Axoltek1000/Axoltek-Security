<!-- translation: lang=es source=plugins/cloud-assessment/skills/email-and-domain-security/SKILL.md source-sha256=37324d2552a8 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Seguridad del correo electrónico y de los dominios

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

Los atacantes suplantan a organismos públicos para enviar phishing a la ciudadanía y a otros departamentos, así que un dominio que cualquiera puede suplantar es un riesgo directo para la ciudadanía y los socios. Esta skill evalúa la postura de autenticación del correo y la higiene de los dominios propios de la organización mediante consultas de DNS y de registros verificables desde el exterior: no se envía ningún correo y no se suplanta nada.

**Requisitos previos:** alcance superado, los dominios y servicios de envío de correo dentro del alcance listados en `engagement/scope.md`, y trabajo bajo `safety-ruleset`. Leer registros DNS públicos y analizar las políticas publicadas (SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, BIMI) no es intrusivo y es de Nivel 1 (solo lectura, autónomo). Enviar correos de prueba, suplantar o hacer cualquier prueba de tipo phishing contra terceros o contra el personal es, como mínimo, de Nivel 2 y queda fuera de esta skill: coordínelo por separado. Nunca suplante ni pruebe dominios que no sean suyos (Prohibido en todos los niveles).

## Evaluar la autenticación del correo (SPF, DKIM, DMARC)

- **SPF.** Presente, con sintaxis válida y terminado en un fallo estricto/suave, nunca `+all`. Compruebe que el registro no supera el límite de 10 consultas DNS y que están contemplados todos los remitentes legítimos.
- **DKIM.** Firma configurada para cada servicio de envío, con una longitud de clave adecuada (mejor RSA de 2048 bits que de 1024) y claves rotadas, no obsoletas.
- **DMARC.** El núcleo de la protección contra la suplantación. Evalúe la política con honestidad y empuje hacia la progresión: `p=none` es solo supervisión, y el objetivo es la aplicación con `p=quarantine` y después `p=reject`. Confirme que los informes agregados y forenses `rua`/`ruf` están configurados y se supervisan, y que se mantiene la alineación de SPF/DKIM.

## Evaluar el transporte y la higiene de los dominios

- **MTA-STS + TLS-RPT.** Política MTA-STS presente y en modo de aplicación para exigir TLS en el correo entrante, con TLS-RPT para que se notifiquen los fallos de entrega.
- **DNSSEC.** Zonas firmadas para que la resolución no se pueda manipular fácilmente; compruebe que la cadena de confianza se valida.
- **BIMI (opcional).** Donde se usen indicadores de marca, confirme que se apoyan en un dominio con DMARC aplicado: BIMI sin aplicación no tiene sentido.
- **Conciencia de dominios parecidos / typosquatting.** Anote si la organización vigila los dominios parecidos y homoglifos registrados que podrían suplantarla. Solo conciencia pasiva: no sondee ni interactúe con dominios de terceros.

## Herramientas

Las ejecuta el equipo, a modo ilustrativo y de forma no intrusiva: `dig` / `nslookup` para consultar registros, plantillas DNS y de correo de `nuclei` para comprobaciones de postura repetibles, y analizadores públicos de DMARC/SPF/MX. Registre herramienta y versión. Estas herramientas leen registros publicados; no envían correo, no suplantan ni prueban contra terceros.

## Registrar los hallazgos

Escriba cada uno en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde (dominio enmascarado), evidencia (el registro DNS publicado o la salida del analizador, nunca la salida de un correo enviado), impacto en el negocio (se puede suplantar a la organización para enviar phishing a la ciudadanía o al personal), remediación (p. ej., ajustar SPF, añadir DKIM, hacer progresar DMARC hasta reject) y referencias de marcos: correo de NZISM; NZ PSR; CIS Control 9 (protecciones del correo electrónico y del navegador web); NIST CSF 2.0 Protect. Elimine duplicados por causa raíz y marque los elementos no verificados como `candidate` (plausible).

## Salvaguardas

- No intrusivo de forma predeterminada: solo leer DNS y registros públicos. En esta skill no se envían correos de prueba, no se suplanta y no se hacen pruebas de tipo phishing contra el personal ni contra terceros.
- Nunca sondee, registre ni interactúe con dominios parecidos o de terceros: limítese a anotar la conciencia de ellos. No envíe datos a ningún endpoint descubierto.
- Registre las consultas realizadas en `activity-log.md` y trate cualquier dato sensible según `safety-ruleset` (enmascárelo, nunca lo pegue).
- Amplía `external-exposure-and-ddos-resilience` (que también trata la postura del correo en el perímetro); puntúe con `risk-scoring`, compare con `maturity-benchmark` e informe a `engagement-orchestrator`.

## Ejecútelo con Axoltek

Axoltek ejecuta automáticamente la parte de DNS de esta skill en cada evaluación, en **Nivel 1** (consultas de solo lectura al DNS público; no se envía ningún correo y no se suplanta nada).

**Qué comprueba.** Para cada dominio de `inScopeDomains` en `scope.json`: MX, SPF (separado en tokens, sigue `redirect=`, señala `+all`, `?all`, neutral y registros múltiples), DMARC (política, `pct` por debajo de 100 como aplicación parcial, política de subdominios `sp=`), DKIM en una lista fija de selectores habituales (`selector1`, `selector2`, `s1`, `s2`, `google`, `default`, `k1`, `mail`, `mandrill`, `smtp`, `dkim`), el registro TXT de MTA-STS y DNSSEC (DNSKEY en la zona **y** un registro DS en la zona superior).

**Qué no está automatizado (hágalo a mano, como se indica arriba).** TLS-RPT, el archivo de política MTA-STS por HTTPS, BIMI, la longitud de las claves DKIM, DKIM en selectores personalizados, el comportamiento de SMTP STARTTLS y de relé abierto, y la conciencia de dominios parecidos. «DKIM no detectado» puede significar simplemente que el dominio usa un selector que no está en la lista: confírmelo con el administrador del correo antes de informar de que falta.

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. En **01 · Alcance y encargo** (`gui.card_scope`, ayuda `scope`), elija el encargo. Sus dominios proceden de `inScopeDomains` en `scope.json` (definidos por un perfil predefinido de alcance o editando el archivo). El resumen de la ejecución los muestra como **Dominios públicos (correo/DNS)** (`js.kv_domains`).
2. Pulse **Ejecutar evaluación de seguridad** (`gui.btn_run`). La comprobación del correo se ejecuta en la fase «Expanded Posture Discovery».
3. Opcional, Nivel 2: en **02 · Nivel de ejecución y gobernanza** (`gui.card_tier`, ayuda `tier`; ayuda de aprobación de tareas `tier.tasks`), apruebe la tarea `T2-EMAIL-SPOOFCHECK-01`. Vuelve a comprobar la aplicación de DMARC y SPF a partir de la misma evidencia DNS y registra un resultado de validación. **No** envía correo y **no** prueba STARTTLS ni el relé abierto; su resumen lo indica.
4. Lea los resultados en **04 · Entregables y centro ejecutivo** (`gui.card_deliverables`, ayuda `deliverables`). Relaciónelos con marcos mediante **Marcos en el informe** (`wiz.fw_title`, ayuda `frameworks`).

**CLI.** Ejecute desde la carpeta `tools`.

| Tarea | Comando |
|---|---|
| Ejecución guiada completa (incluye la comprobación del correo) | `./easy-run.ps1 -Tier 1` |
| Solo el descubrimiento ampliado (correo, más los demás módulos de postura dentro del alcance) | `./Invoke-ExpandedDiscovery.ps1 -ScopePath <engagement>/scope.json -EngagementDir <engagement>` |
| Validación de DMARC/SPF de Nivel 2 | `./easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-EMAIL-SPOOFCHECK-01"` |
| Regenerar el informe | `./build-report.ps1 -EngagementDir <engagement>` |

**Dónde queda la salida** (dentro de la carpeta del encargo):

- `assets/email-domain-posture.json`: un registro por dominio evaluado.
- `assets/email-domain-unassessed.json`: dominios cuya consulta de SPF o DMARC **falló**. Son «no evaluados», nunca un aprobado, y el informe los muestra como una carencia de cobertura.
- `findings/F-NNNN.md`: hallazgos como DMARC ausente o solo en supervisión y SPF permisivo, escritos por `ConvertTo-Findings.ps1`.
- `assets/tier23-validation-results.json`: el resultado de `T2-EMAIL-SPOOFCHECK-01`, si se ejecutó.
- `report/posture-report.html`: el informe generado.

**Cómo verificarlo.** Abra `assets/email-domain-posture.json` y compare `spfRecord` y `dmarcRecord` de un dominio con un `nslookup -type=TXT _dmarc.<domain>` manual. Revise `assets/email-domain-unassessed.json` antes de decir que un dominio está bien. Las consultas usan `Resolve-DnsName` de Windows; en Linux o macOS, cuente con que los dominios acaben en el archivo de «no evaluados» y haga las comprobaciones a mano con `dig`.

---

**Idioma.** Si el usuario escribe en español, responda en español y use la redacción de este archivo y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

## Etiquetas de la GUI

La tabla siguiente muestra las etiquetas exactas que la interfaz de Axoltek muestra en español.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `help.scope.title` | 01 · Scope & Engagement | 01 · Alcance y encargo |
| `js.kv_domains` | Public Domains (Email/DNS) | Dominios públicos (correo/DNS) |
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `help.tier.title` | 02 · Execution Tier | 02 · Nivel de ejecución |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprobación de tareas de Nivel 2 / Nivel 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.fw_title` | Frameworks in the report | Marcos en el informe |
| `help.frameworks.title` | Frameworks in the report | Marcos en el informe |
<!-- labels:end -->
