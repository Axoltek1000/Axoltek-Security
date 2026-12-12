<!-- translation: lang=es source=plugins/network-assessment/skills/ot-ics-and-iot-security/SKILL.md source-sha256=5c7088d05e6f status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->
# Postura de seguridad de OT / ICS, edificios inteligentes e IoT

> Traducción automática, pendiente de revisión por un hablante nativo. La versión de referencia es el `SKILL.md` en inglés. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés. Cuando aquí se nombra una etiqueta de la GUI solo por su clave, el texto exacto figura en la tabla «Etiquetas de la GUI» al final.

La tecnología operativa (OT), los sistemas de gestión de edificios (climatización, control de acceso con tarjeta, CCTV, SAI, ascensores) y los sistemas de control industrial (PLC, RTU, HMI) convergen cada vez más con las redes de TI corporativas. Sin embargo, los protocolos OT heredados (Modbus, BACnet, DNP3, S7comm, EtherNet/IP) carecen de autenticación nativa, y las frágiles pilas TCP/IP embebidas pueden bloquearse o provocar fallos en la maquinaria física si se someten a análisis agresivos de puertos o de vulnerabilidades.

**Requisitos previos:** `scope-and-authorization` superado y trabajo bajo `safety-ruleset`. **REGLA DE SEGURIDAD CRÍTICA:** el análisis activo de versiones (`nmap -sV`, `-O`, `--script vuln`) está **estrictamente prohibido** contra subredes OT/ICS/SCADA salvo que esté expresamente dentro del alcance y aprobado mediante control de cambios de Nivel 3 durante una parada programada de la planta.

## Nivel 1 — Revisión pasiva y no intrusiva de la arquitectura / segmentación
1. **Auditoría del límite TI / OT y de la segmentación según el modelo Purdue:**
   - Revise las reglas de cortafuegos, las ACL de los routers y las tablas de VLAN entre la TI corporativa (niveles Purdue 4/5), la DMZ industrial (nivel 3.5), el control de supervisión (nivel 3) y los dispositivos de control/campo (niveles 0–2).
   - Verifique que **no existe conectividad directa entrante ni saliente a internet** desde las subredes OT/BMS, y que todos los flujos de telemetría de TI a OT pasan por un diodo de datos, un host de salto o un intermediario endurecido en la DMZ industrial.
2. **Descubrimiento pasivo y detección de filtraciones hacia la LAN corporativa:**
   - Desde la red de TI corporativa (sin sondear directamente las subredes OT), revise las cachés ARP, las concesiones DHCP, las difusiones mDNS/SSDP y las tablas MAC de los conmutadores (búsqueda del fabricante por OUI) para detectar dispositivos OT/IoT conectados por error a VLAN corporativas/de usuarios estándar.
   - Identifique los puertos industriales/de gestión de edificios expuestos accesibles desde los equipos de TI corporativos: Modbus TCP (`:502`), Siemens S7comm (`:102`), BACnet/IP (`:47808` UDP), EtherNet/IP (`:44818`), DNP3 (`:20000`), OPC UA (`:4840`), MQTT (`:1883/:8883`), cámaras RTSP (`:554`) y SNMPv1/v2c (`:161`).
3. **Acceso remoto de proveedores y estaciones de ingeniería:**
   - Audite cómo se conectan los proveedores externos de climatización, ascensores o fabricación (señale cuentas compartidas de TeamViewer/AnyDesk/VPN sin supervisión; exija MFA resistente al phishing + grabación de sesiones justo a tiempo mediante un bastión PAM).

## Nivel 2 — Verificación del límite aprobada por el operador
Requiere aprobación explícita del operador en `approvals.json`:
1. **Verificación de las ACL de cortafuegos entre zonas (desde TI hacia el cortafuegos del límite OT):**
   - Verifique desde un equipo corporativo estándar que el cortafuegos del límite OT descarta los intentos de conexión TCP no autorizados a los puertos de control industrial (`:102`, `:502`, `:44818`, `:47808`).

## Nivel 3 — Verificación, muy restringida, de la telemetría OT durante una ventana de parada
Requiere la firma de Admin + CISO + responsable de planta/instalaciones, aviso al SOC y una ventana de mantenimiento programada:
1. **Verificación de NDR para OT y de la detección de anomalías de protocolo:**
   - Reproduzca una captura (pcap) segura o ejecute una consulta de estado del HMI de solo lectura aprobada por el fabricante para confirmar que la detección y respuesta de red para OT (Nozomi, Claroty, Dragos, Defender for IoT) alerta al SOC.

## Referencias de marcos
- **ISA/IEC 62443:** zonas y conductos, requisitos fundamentales (FR 1–7), niveles de seguridad (SL 1–4)
- **NIST SP 800-82 Rev. 3:** guía de seguridad de la tecnología operativa (OT) y arquitectura de referencia Purdue
- **MITRE ATT&CK for ICS:** `T0886` (Remote Services), `T0855` (Unauthorized Command Message), `T0866` (Exploitation of Remote Services)
- **CIS Controls v8 y NZISM:** Control 1 (inventario de activos de la empresa), Control 12 (gestión de la infraestructura de red), Control 13 (supervisión de la red)

## Ejecútelo con Axoltek

**Solo metodología, sin automatización integrada** para las comprobaciones de protocolos OT. Axoltek no tiene sondas de Modbus, BACnet, S7comm, DNP3 ni EtherNet/IP, y no debe dirigirse contra subredes OT con análisis activo de versiones (vea la regla de seguridad anterior).

En qué sí ayuda Axoltek:

- **Mantener la OT fuera del análisis.** Ponga las subredes OT/ICS/BMS en `outOfScope` de `engagement/scope.json` mediante **01 · Alcance y encargo** (clave de etiqueta `gui.card_scope`, ayuda `scope`). Lo que está fuera del alcance siempre prevalece, así que el guard rechaza cualquier comando que las fuera a tocar.
- **Detección de filtraciones desde el lado de TI.** Una ejecución normal de Nivel 1 (**Ejecutar evaluación de seguridad**, `gui.btn_run`, ayuda `run.controls`) en los rangos corporativos registra en `assets/inventory.json` cualquier puerto industrial o de gestión de edificios expuesto. Revise ese archivo en busca de `502`, `102`, `47808`, `44818`, `20000`, `4840`, `1883`/`8883`, `554` y `161`. Axoltek no genera un hallazgo específico de OT para ellos: escriba el hallazgo a mano.
- **Nunca tocar automáticamente.** Los planificadores de remediación y de anillos de parches clasifican los activos OT como «nunca tocar automáticamente»: cualquier cambio en ellos necesita una aprobación de Nivel 3.

**CLI.** `./tools/easy-run.ps1 -Tier 1` solo en los rangos de TI. No use `Invoke-SafeScan.ps1` contra direcciones OT.

**Dónde queda la salida.** `assets/inventory.json`, `evidence/`, `activity-log.md`; los hallazgos que escriba a mano van en `findings/`.

**Nivel.** La revisión pasiva es de Nivel 1, la verificación del límite es de Nivel 2 y cualquier verificación de la telemetría OT es de Nivel 3 con las firmas indicadas arriba.

**Cómo verificarlo.** Confirme que los rangos OT aparecen en `outOfScope` de `scope.json` y que `activity-log.md` no muestra ningún comando contra ellos.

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
| `gui.btn_run` | Run Security Assessment | Ejecutar evaluación de seguridad |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | Ejecutar, Parada de emergencia y Empezar de nuevo |
<!-- labels:end -->
