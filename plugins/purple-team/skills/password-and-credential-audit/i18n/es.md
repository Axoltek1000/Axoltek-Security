<!-- translation: lang=es source=plugins/purple-team/skills/password-and-credential-audit/SKILL.md source-sha256=ec8798128a43 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Auditoría de contraseñas y credenciales (`password-and-credential-audit`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

La política de contraseñas indica lo que está permitido; una auditoría de credenciales indica lo que
las personas eligieron de verdad. Al descifrar sin conexión extractos de hashes autorizados, esta
skill mide la debilidad real (cuántas contraseñas caen rápido, cuánta reutilización y cuántas
contraseñas estacionales existen) y la presenta como estadísticas que impulsan MFA y cambios de
política, nunca como una lista de las contraseñas de nadie.

**Requisitos previos:** el alcance está aprobado; la fuente de credenciales (por ejemplo, NTDS.dit
de AD o un volcado de hashes aprobado) y su proceso de extracción autorizado constan en
`engagement/scope.md`, y usted trabaja bajo `safety-ruleset`. **Esta skill es Tier 2 de principio a
fin**: tanto obtener los hashes como descifrarlos requieren aprobación humana explícita. La
extracción debe seguir únicamente el proceso aprobado y documentado. Exfiltrar material NTDS o de
credenciales, almacenar o pegar texto en claro, o descifrar en sistemas compartidos o conectados a
la red está Prohibido en todos los niveles. Trate todo el material según `safety-ruleset`:
enmascárelo, nunca almacene ni pegue texto en claro y destrúyalo al terminar el encargo.

## Obtenga los hashes con un proceso aprobado

- Obtenga hashes solo mediante el método aprobado y documentado, con un aprobador identificado y un
  ticket. No improvise la extracción ni copie bases de datos de origen más allá del alcance
  acordado.
- Traslade el material al sistema de análisis sin conexión por el canal acordado; registre la
  cadena de custodia. Nunca envíe por correo, suba ni deje archivos NTDS o de hashes en sistemas de
  uso general.

## Descifre sin conexión en un sistema aislado aprobado

- Descifre solo en un sistema aprobado, aislado, sin conexión y dedicado al encargo: desconectado
  físicamente o estrictamente segmentado, con disco cifrado y acceso controlado.
- Herramientas gestionadas por el equipo: Hashcat y John the Ripper para probar la fortaleza frente
  a listas de palabras, reglas y máscaras. Registre la herramienta, la versión y el conjunto de
  reglas utilizado.
- El objetivo es medir la debilidad, no recuperar cuentas: deténgase cuando las estadísticas sean
  representativas; no hace falta descifrar todos los hashes.

## Informe según la política de divulgación

Las estadísticas son la salida predeterminada y la más segura; divulgar los valores reales de las
contraseñas es una elección deliberada y configurada (`scope.reporting.credentialDisclosure`).
Mostrar que cuentas reales (incluso de administradores) usan `Password1` es una forma legítima y
contundente de subir el listón interno, por eso esta skill lo admite con salvaguardas.

- **`masked`** (predeterminado): informe solo de datos agregados: porcentaje descifrado por franjas
  de tiempo, reutilización entre cuentas, patrones débiles, estacionales o de teclado, y debilidad
  concentrada en cuentas privilegiadas o de servicio. Ningún texto en claro en ninguna parte.
- **`values`**: además, muestra los *valores* reales de las contraseñas débiles o comunes con su
  frecuencia y contexto de privilegios; por ejemplo: «`Password1`: 14 cuentas, incl. 2 Domain
  Admins; `Winter2026!`: 9 cuentas». Así el mensaje llega sin convertirse en una lista de accesos:
  **los valores nunca se asocian a nombres de usuario o identidades concretos.** El informe debe
  llevar su clasificación y tener acceso controlado.
- **`full`**: texto en claro asociado a cuentas concretas. Solo se genera como un **anexo de
  remediación separado, cifrado y con acceso controlado** (nunca el informe principal), solo con
  `disclosureApprovedBy` indicado, se entrega al equipo de identidades para forzar los
  restablecimientos y se destruye de forma segura tras la remediación.

Sea cual sea el modo: es preferible divulgar valores solo cuando el **restablecimiento ya esté
programado o forzado** (`requireResetBeforeDisclosure`), para que cualquier contraseña expuesta ya
no sirva; y compruebe la exposición frente a listas de contraseñas filtradas con un método que
proteja la privacidad (la API de rangos k-anonymity de HIBP Pwned Passwords: envíe un prefijo del
hash, nunca un hash completo ni una contraseña). Comunique la debilidad de cuentas privilegiadas o
de servicio a `active-directory-review` para la segmentación por niveles y la remediación con gMSA.

## Registre los hallazgos

Escriba cada hallazgo en `engagement/findings/` con el esquema de `risk-scoring`: qué, dónde
(recuentos enmascarados de la población de cuentas, nunca identidades con contraseñas), evidencia
(estadísticas agregadas, tasas de descifrado, métricas de reutilización; sin texto en claro),
impacto en el negocio, remediación (imponer MFA, política de frases de contraseña, bloquear
contraseñas filtradas, gMSA) y referencias de marcos (ASD Essential Eight «Multi-factor
authentication», CIS Controls 5 y 6, controles de autenticación y contraseñas de NZISM, guía de
contraseñas NIST SP 800-63B). Enlace con `active-directory-review`.

## Ejecútelo con Axoltek

Axoltek tiene una tarea Tier 2 integrada para esta skill, `T2-CRED-AUDIT-01`. Es una comprobación
ligera, no un descifrado completo. Explique con claridad al usuario lo que hace y lo que no hace.

**Qué comprueba `T2-CRED-AUDIT-01` en el equipo que ejecuta Axoltek:**

- la longitud mínima de contraseña (referencia: 14 caracteres o más);
- si WDigest guarda contraseñas en texto claro en memoria;
- si Windows LAPS está configurado;
- cuentas locales habilitadas que no requieren contraseña.

Si se ha colocado un extracto de hashes autorizado en `evidence/credential-hashes.txt` dentro de la
carpeta del encargo, también compara los hashes NTLM con una breve lista integrada de contraseñas
muy comunes (vacía, `password`, `admin`, `123456` y algunas más). **No** ejecuta Hashcat ni John
the Ripper; solo informa de si están instalados. Una auditoría de fortaleza completa sigue siendo
un paso del equipo en el sistema aislado aprobado, como se indica arriba.

**Ruta en la GUI (inicie el panel con `tools/easy-run.ps1 -Gui`):**

1. Tarjeta **«02 · Nivel de ejecución y gobernanza»** (etiqueta `gui.card_tier`, ayuda `tier`):
   elija Tier 2.
2. **«Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada)»** (etiqueta
   `gui.legend_t2`, ayuda `tier.tasks`): marque `T2-CRED-AUDIT-01` solo cuando la aprobación lo
   cubra.
3. La tarjeta **«Herramientas de seguridad»** (etiqueta `gui.card_tools`, ayuda `tools`) puede
   instalar Hashcat y John the Ripper. Se ofrecen con una advertencia de uso autorizado. Instálelos
   solo en el sistema aislado aprobado.
4. Consulte el resultado en la tarjeta **«04 · Entregables y centro ejecutivo»** (etiqueta
   `gui.card_deliverables`, ayuda `deliverables`).

**CLI:**

```powershell
./tools/easy-run.ps1 -Tier 2 -NonInteractive -AdminName "<approver>" -ApproveTasks "T2-CRED-AUDIT-01"
./tools/build-report.ps1 -EngagementDir ./engagement
```

**Dónde se guardan los resultados (carpeta del encargo):** el registro de la tarea está en
`assets/tier23-validation-results.json` y los informes generados, en `report/`.

**Nivel:** Tier 2 (un aprobador identificado). El extracto de hashes sigue necesitando su propio
proceso de extracción aprobado y documentado.

**Cómo comprobar el resultado y límites conocidos:**

- El resultado es `GAP_CONFIRMED` o `CONTROL_VERIFIED` solo para las comprobaciones que se
  ejecutaron realmente. Un resultado limpio significa solo «ninguna de las pocas contraseñas
  comunes integradas coincidió», no «las contraseñas son robustas».
- **Límite conocido:** cuando una contraseña común coincide, el resumen de la tarea indica
  actualmente la cuenta junto a la contraseña coincidente. Eso incumple la regla anterior de «nunca
  asociar valores a identidades». Trate `assets/tier23-validation-results.json` como información
  clasificada. Antes de compartir, compruebe que el informe generado está enmascarado (el valor
  predeterminado de `reporting.credentialDisclosure` es `masked`).
- Nunca genere un paquete de evidencias para el auditor con `--include-evidence` mientras haya un
  extracto de hashes en `evidence/`. Destruya el extracto y la salida de la tarea al cerrar el
  encargo y registre la destrucción.

**No es lo mismo que las comprobaciones con credenciales.** La tarjeta **«Look inside your
computers (credentialed checks)»** (etiqueta `wiz.cw_title`, ayuda `cred.wizard`) inicia sesión en
los hosts para leer actualizaciones, software y configuración. No audita la fortaleza de las
contraseñas. También es Tier 2 y necesita un registro de autorización por escrito (ayuda
`cred.authrecord`). Los servidores Linux usan solo claves SSH, y usted aprueba la huella de
identidad de cada servidor en el paso «Step 3 of 5: Confirm your servers' identity» (ayuda
`cred.hostkeys`). La contraseña de una cuenta de servicio de Windows se escribe solo en el panel, se
usa solo para esa ejecución y nunca se guarda. **Nunca pida al usuario que escriba o comparta una
contraseña en este chat**, y nunca ponga una en una línea de comandos.

## Salvaguardas

- Nunca exfiltre NTDS.dit ni ningún material de credenciales. Nunca pegue contraseñas en texto
  claro en el chat, en ningún sistema externo ni en nada controlado por git (`activity-log.md` y
  `findings/` permanecen enmascarados). Los valores solo se divulgan dentro del informe o anexo
  clasificado, solo cuando la política lo permite, según los modos anteriores.
- El anexo `full` (vinculado a identidades) es el artefacto de mayor riesgo de todo el encargo:
  cífrelo, restrinja el acceso al equipo de restablecimiento y destrúyalo tras los
  restablecimientos. Nunca lo convierta en el informe principal ni lo distribuya por correo.
- La extracción y el descifrado son Tier 2: deténgase para obtener aprobación explícita, use solo el
  sistema aislado sin conexión aprobado y pare si el alcance o la custodia no están claros.
- Destruya de forma segura los hashes, la salida del descifrado y los archivos derivados al cerrar
  el encargo y registre la destrucción. Registre cada acción en `activity-log.md`; escale a través
  de `engagement-orchestrator`.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `gui.card_tools` | Security Tools | Herramientas de seguridad |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | Revisar el interior de sus equipos (comprobaciones con credenciales) |
<!-- labels:end -->
