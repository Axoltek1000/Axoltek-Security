<!-- translation: lang=es source=plugins/security-architecture/skills/cryptography-pki-and-pqc-readiness/SKILL.md source-sha256=d506f9386a84 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Criptografía, PKI y preparación poscuántica (`cryptography-pki-and-pqc-readiness`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Los adversarios practican activamente la recolección **«Harvest-Now, Decrypt-Later» (HNDL:
capturar ahora, descifrar después)** contra propiedad intelectual de larga vida, secretos de
Estado, registros financieros y datos sanitarios, mientras que los atacantes internos explotan
habitualmente plantillas mal configuradas de Active Directory Certificate Services (ADCS) para
pasar de usuario de dominio a Domain Admin en segundos.

**Requisitos previos:** `scope-and-authorization` superado y trabajo bajo `safety-ruleset`.

## Tier 1: auditoría criptográfica y de PKI autónoma y de solo lectura

1. **Higiene de la capa de transporte y de los cifrados (TLS / SSH / SMB):**
   - Audite los endpoints externos e internos en busca de protocolos obsoletos: SSLv2/v3, TLS 1.0,
     TLS 1.1, SSHv1 y SMB/HTTP/Telnet/FTP sin cifrar.
   - Señale los conjuntos de cifrado débiles (RC4, 3DES, NULL, EXPORT, cifrados en modo CBC sin
     EtM, intercambio de claves RSA sin secreto perfecto hacia adelante) y los grupos DH débiles
     (< 2048 bits).
   - Compruebe la validez de los certificados, la longitud de las claves (señale RSA < 2048 bits o
     ECC < P-256), los hashes de firma débiles (MD5, SHA-1) y los certificados comodín o
     autofirmados en servicios de producción.
2. **Higiene de Active Directory Certificate Services (ADCS) y de la PKI interna:**
   - Inspeccione en solo lectura por LDAP las plantillas de certificado de `CN=Configuration,DC=...`
     (`pKIExtendedKeyUsage`, `msPKI-Certificate-Name-Flag`, `msPKI-Enrollment-Flag`) para
     identificar las exposiciones clásicas **ESC1–ESC8**:
     - **ESC1:** plantilla de autenticación de cliente que permite a usuarios con pocos privilegios
       indicar un `SubjectAltName` arbitrario (`ENROLLEE_SUPPLIES_SUBJECT`), lo que permite
       suplantar al instante a un Domain Admin.
     - **ESC2 / ESC3:** plantillas con EKU «Any Purpose» o de agente de solicitud de certificados
       abiertas a usuarios estándar.
     - **ESC4:** ACL permisivas (`WriteOwner`, `WriteDacl`, `WriteProperty`) sobre objetos de
       plantilla de certificado.
     - **ESC8:** inscripción web por HTTP sin cifrar (`/certsrv/`) vulnerable a retransmisión NTLM
       (`MITRE T1557.001`).
3. **Inventario y preparación para la criptografía poscuántica (PQC) (CBOM):**
   - Elabore una lista de materiales criptográficos (CBOM) que identifique los sistemas que
     dependen de algoritmos asimétricos vulnerables a la computación cuántica (RSA, ECDH, ECDSA,
     Ed25519) para proteger datos cuya confidencialidad deba durar más de 5 años.
   - Compruebe si las pasarelas web externas, las CDN, las VPN y las pilas TLS modernas admiten el
     intercambio de claves poscuántico híbrido (por ejemplo, `X25519MLKEM768` / `X25519Kyber768`
     según NIST FIPS 203).

## Tier 2: validación profunda de cifrados y plantillas aprobada por el operador

Requiere aprobación explícita del operador en `approvals.json`:

1. **Enumeración completa de negociaciones TLS/SSH (`testssl.sh` / `nmap --script ssl-enum-ciphers`):**
   - Realice una enumeración controlada de cifrados contra las pasarelas y los balanceadores de
     carga de aplicaciones dentro del alcance para verificar un orden estricto de cifrados TLS
     1.2/1.3 y la aplicación de HSTS.

## Tier 3: verificación final de refuerzo y telemetría de PKI, muy restringida

Requiere la aprobación conjunta del administrador y del CISO, aviso al SOC y una ventana de cambio:

1. **Verificación de la inscripción en ADCS y de la detección de anomalías en certificados:**
   - Solicite un certificado de prueba inofensivo sin SAN privilegiados y verifique que el SIEM
     alerta sobre los ID de evento de Windows `4886` / `4887` (Certificate Services recibió o aprobó
     la solicitud y emitió el certificado) cuando hay SAN o EKU anómalos.

## Referencias de marcos

- **Estándares de criptografía poscuántica de NIST:** FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`),
  FIPS 205 (`SLH-DSA`), NIST SP 800-52r2, CNSA 2.0
- **NZISM:** capítulo 17 (Criptografía: algoritmos aprobados, TLS y gestión de certificados)
- **CIS Controls v8 e ISO 27001:** CIS 3.10 (los datos sensibles solo viajan protegidos con cifrado), ISO/IEC
  27001:2022 A.8.24 (empleo regulado y documentado de la criptografía)
- **MITRE ATT&CK:** `T1649` (robar o falsificar certificados de autenticación), `T1557`
  (adversario en el medio)

## Ejecútelo con Axoltek

Aquí la automatización es parcial. Explique con claridad al usuario lo que se midió realmente.

| Comprobación | Lo que hace Axoltek hoy |
|---|---|
| TLS 1.0/1.1 heredado y cifrado SMB | Se lee de la configuración de Windows **del propio equipo de evaluación** (Tier 1). Un host fuera del alcance se notifica como una carencia de cobertura, no como un hallazgo del cliente. |
| Análisis TLS/de cifrados de los endpoints del alcance | No se ejecuta automáticamente. Si el equipo ejecuta testssl.sh mediante el contenedor protegido `tools/runner/Invoke-SafeScan.ps1` y guarda su JSON como `<eng>/evidence/*testssl*.json`, el paso de hallazgos lo importa (gravedad baja o superior, 40 como máximo por archivo). |
| Configuración de hosts remotos (SMBv1, firma SMB, NTLMv1/LM, WDigest, inicio de sesión SSH con contraseña y como root, servicios de acceso remoto en texto claro) | Lo cubren las reglas de refuerzo con credenciales; vea `host-hardening-benchmark` y `credentialed-host-collection`. |
| Revisión de plantillas ADCS ESC1-ESC8 | No se mide. El informe lo indica como «No evaluado». Hágalo a mano con LDAP de solo lectura, como se describe arriba. |
| Intercambio de claves poscuántico híbrido (ML-KEM) | No se mide. El informe lo indica como «No evaluado». |
| Tarea Tier 2 `T2-CRYPTO-CIPHERS-01` | Vuelve a leer el archivo de postura criptográfica recopilado y registra un veredicto. **No** enumera cifrados por sí misma, aunque su título lo sugiera. |
| Tarea Tier 3 `T3-CRYPTO-CANARY-01` | Registra «No ejecutado»: no hay un canario automatizado. El operador realiza la inscripción aprobada y registra el resultado del SIEM. |

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS).

1. Una ejecución Tier 1 normal recopila la postura criptográfica local. Pulse **«Ejecutar
   evaluación de seguridad»** (`gui.btn_run`, ayuda `run.controls`).
2. Para la tarea Tier 2: en **«02 · Nivel de ejecución y gobernanza»** (`gui.card_tier`, ayuda
   `tier`) elija Tier 2 y marque `T2-CRYPTO-CIPHERS-01` en **«Tareas de Nivel 2 que usted
   aprueba»** (`gui.legend_t2`, ayuda `tier.tasks`).
3. Abra los hallazgos en **«04 · Entregables y centro ejecutivo»** (`gui.card_deliverables`, ayuda
    `deliverables`). Los hallazgos criptográficos usan la línea de trabajo `crypto`; los
   elementos «No evaluado» aparecen en la lista de carencias de cobertura.

**CLI.** Ejecute desde la raíz del repositorio. Antes de los comandos `python -m axoltek...`,
defina `$env:PYTHONPATH='tools'` en PowerShell o `PYTHONPATH=tools` en bash.

| Tarea | Comando |
|---|---|
| Ejecución Tier 1 (incluye el módulo de postura criptográfica) | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 1` |
| Tier 2 con la tarea criptográfica aprobada | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>" -ApproveTasks T2-CRYPTO-CIPHERS-01` |
| Regenerar el informe | `python -m axoltek.report.cli render <eng>` |

**Dónde se guardan los resultados.** `<eng>/assets/crypto-pqc-posture.json` (valores medidos;
`null` significa no evaluado). Registros de las tareas Tier 2 y 3:
`<eng>/assets/tier23-validation-results.json`. Hallazgos: `<eng>/findings/`. Informe:
`<eng>/report/`.

**Nivel.** Leer la postura local es Tier 1. El análisis activo de cifrados de otros sistemas y la
tarea criptográfica son Tier 2. El canario de inscripción en ADCS es Tier 3 y manual.

**Cómo verificar.** Abra `crypto-pqc-posture.json` y revise cada valor: `true`/`false` se midió,
`null` no. Confirme que cada `null` aparece como «No evaluado» en el informe y nunca como aprobado.
Nunca describa la preparación PQC ni la higiene de ADCS como comprobadas salvo que el equipo lo haya
hecho a mano y haya registrado la evidencia.

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · Nivel de ejecución y gobernanza |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | Tareas de Nivel 2 que usted aprueba (ninguna se aprueba de forma predeterminada) |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Aprobación de tareas de Nivel 2 / Nivel 3 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
<!-- labels:end -->
