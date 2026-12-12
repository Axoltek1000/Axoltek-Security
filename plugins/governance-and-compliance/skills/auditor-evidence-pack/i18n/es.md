<!-- translation: lang=es source=plugins/governance-and-compliance/skills/auditor-evidence-pack/SKILL.md source-sha256=b7fcf1caff08 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Paquete de evidencias para auditores (`auditor-evidence-pack`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

El paquete reúne en un solo archivo zip todo lo que un auditor suele pedir, con una huella
(SHA-256) de cada archivo para poder detectar cualquier cambio posterior. **Permite detectar
manipulaciones** (en inglés, *tamper-evident*); no es «a prueba de manipulaciones», «forense» ni
«admisible ante un tribunal». Nunca use esas expresiones.

El paquete ayuda a un auditor a planificar su propio trabajo. **No** es una opinión de auditoría,
una certificación, una atestación, un informe SOC 2, un análisis ASV, una evaluación QSA ni una
Declaración de Aplicabilidad. Dígaselo claramente al usuario antes de que lo envíe.

## Antes de generarlo

1. **Primero el informe.** El paquete usa `report/report-model.json`. Si falta, el paquete genera
   el modelo por sí mismo, pero generar antes el informe (vea la skill
   `compliance-framework-mapping`) permite al usuario revisar los hallazgos antes de que nada salga
   de su equipo.
2. **Marcos.** La matriz y las hojas de preparación cubren los marcos elegidos para el informe. Si
   no se eligió ninguno, el paquete recurre al perfil de la organización o, en su defecto, a ISO
   27001 + SOC 2 + PCI DSS + NIST CSF.
3. **Datos personales.** Pregunte si el auditor necesita de verdad los archivos de evidencia. Las
   evidencias pueden contener nombres, direcciones y nombres de cuenta. Por defecto se excluyen; el
   paquete sigue listando sus huellas. Inclúyalos solo cuando el auditor los necesite y el usuario
   esté autorizado a compartirlos.
4. **Firma (opcional).** La firma demuestra qué clave de operador produjo el paquete. Necesita la
   clave Ed25519 del operador. La frase de contraseña la escribe el usuario en la GUI, o se pasa a
   la línea de comandos mediante la variable de entorno `AXOLTEK_KEY_PASSPHRASE` o
   `--passphrase-stdin`. Nunca pida al usuario que escriba una frase de contraseña o una contraseña
   en el chat y nunca la ponga en una línea de comandos.

## Qué contiene

| Entrada | Qué es |
|---|---|
| `README.html` / `README.md` | Qué es y qué no es el paquete; aviso de idioma («la versión en inglés es la de referencia») |
| `00-pack-manifest.json` | Cada archivo con su SHA-256 y su tamaño, versiones del catálogo y del mapa, fechas de las fuentes, idioma, modo de enmascaramiento, `pack_sha256` |
| `00-pack-manifest.json.sig` | Solo si está firmado: firma Ed25519 del manifiesto |
| `01-scope-and-authorization/` | Resumen del registro de permiso, resumen del alcance, ventana de pruebas y niveles |
| `02-methodology.html` / `.md` | Cómo se hicieron las comprobaciones, fuentes y sus fechas, declaración de uso de IA |
| `03-limitations.md` | Lo que un análisis no puede evaluar, carencias de cobertura, exenciones de responsabilidad sobre ASV / QSA / CPA |
| `04-control-evidence-matrix.csv` / `.json` / `.html` | Control, estado, fundamento (directo o heredado), comprobaciones, hallazgos, huella de la evidencia y resultado de la verificación |
| `05-readiness/<framework>.csv` / `.html` | Hoja de preparación al estilo de una Declaración de Aplicabilidad, con columnas en blanco que rellena la propia organización |
| `06-findings.csv`, `06-unmapped-findings.csv` | Hallazgos, y hallazgos sin correspondencia con ningún control |
| `07-evidence-verification.json` | Nuevo cálculo del hash de cada archivo de evidencia (VERIFIED, MISSING, TAMPERED o REJECTED) y recorrido de la cadena de hashes |
| `08-chain-of-custody.md` / `.json` | Quién generó el paquete y cuándo, más un registro de traspasos en blanco |
| `09-attributions-and-notices.md` | Atribuciones de marcos y fuentes de datos, aviso Apache-2.0 |
| `report-model.json` | Los datos del informe, enmascarados |
| `evidence/` | Solo si se incluyeron los archivos de evidencia |

Las identidades se enmascaran salvo que `reporting.credentialDisclosure` del encargo sea `full`. En
modo enmascarado se excluye el manifiesto de evidencias original y en su lugar se incluyen una
copia enmascarada y el resultado de la comprobación de la cadena; el README lo indica.

## Ejecútelo con Axoltek

**Ruta en la GUI.** Abra la GUI (`easy-gui.bat` en Windows, `./easy-gui.sh` en Linux/macOS), elija
el encargo y vaya a la tarjeta **Entregables** (clave de etiqueta `gui.card_deliverables`, ayuda
`deliverables`). En **Paquete de evidencias para auditores** (`wiz.pack_title`, ayuda
`auditorpack`):

1. Elija el **Idioma del paquete** (`wiz.pack_lang`). Los identificadores de control y las líneas de
   atribución se mantienen en inglés.
2. Marque **Incluir los archivos de evidencia** (`wiz.pack_evidence`) solo si el auditor los
   necesita. Al marcarlo aparece una advertencia sobre datos personales.
3. Opcionalmente, marque **Firmar el paquete con mi clave de operador** (`wiz.pack_sign`) y escriba
   la frase de contraseña de la clave en el cuadro, si la tiene.
4. Pulse **Generar el paquete de evidencias para auditores** (`wiz.pack_build`) y después
   **Descargar el paquete** (`wiz.pack_download`).

**CLI.** Ejecute desde la carpeta `tools/` (la raíz de importación de Python), o establezca
`PYTHONPATH=tools` desde la raíz del repositorio.

| Tarea | Comando |
|---|---|
| Generar el paquete | `python -m axoltek.report.cli auditor-pack <engagement>` |
| Elegir marcos e idioma | añada `--frameworks ISO-27001-2022,SOC2-TSC --lang fr` |
| Escribirlo también sin comprimir | añada `--dir <engagement>/report/auditor-pack-review` (carpeta nueva o vacía) |
| Incluir los archivos de evidencia | añada `--include-evidence` (vea la advertencia sobre datos personales) |
| Incluir el documento de permiso firmado | añada `--include-authorization-doc` |
| Firmarlo | añada `--sign --signing-key <operator key PEM>`; frase de contraseña desde `AXOLTEK_KEY_PASSPHRASE` o `--passphrase-stdin` |

`python -m axoltek.report.auditor_pack <engagement>` acepta las mismas opciones.

**Dónde quedan los archivos.** Por defecto, `<engagement>/report/auditor-evidence-pack.zip` (la GUI
lo llama `auditor-pack-<UTC time>.zip`). Dentro del encargo, un zip solo puede ir en `report/` y
nunca en `evidence/`. El comando muestra el `pack_sha256` del paquete.

**Nivel.** Nivel 1. Generarlo lee archivos locales del encargo y solo escribe el paquete. Nunca toca
la red ni un objetivo.

## Verificar un paquete (antes de enviarlo y en el lado del auditor)

Todavía no hay un comando aparte; use la utilidad de Python (desde `tools/`):

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1]), indent=2))" <pack.zip or folder>
```

Para comprobar también quién lo firmó, pase como segundo argumento el archivo de clave pública del
operador:

```
python -c "import json,sys; from axoltek.report.auditor_pack import verify_pack; print(json.dumps(verify_pack(sys.argv[1], public_key=sys.argv[2]), indent=2))" <pack.zip> <operator.pub>
```

Interprete el resultado en lenguaje sencillo:

- `ok: true` y `pack_sha256_ok: true`: todos los archivos listados coinciden, no se añadió ni se
  quitó nada y las declaraciones del manifiesto no han cambiado.
- `mismatched`, `missing` o `unlisted` no vacíos: el paquete se modificó después de generarse. No
  confíe en él; vuelva a generarlo.
- `signature: valid` con `key_trusted: true`: firmado con la clave que usted proporcionó.
- `signature: valid-embedded-key-unverified`: el manifiesto coincide con la clave incluida en el
  archivo de firma. Eso demuestra la integridad, **no** quién lo firmó. Compare el
  `key_fingerprint` con el operador por un canal aparte (teléfono, en persona).
- `signature: absent`: el paquete se generó sin firma (el comportamiento por defecto). No hay
  problema; la integridad depende del `pack_sha256` que usted envíe al auditor por un canal aparte.
- `signature: missing` o `invalid`: trate el paquete como no fiable.

## Entrega

1. Entregue al auditor el zip y, por un **canal distinto**, su `pack_sha256` (y la huella de la
   clave del operador si está firmado).
2. Registre la entrega (entregado por, recibido por, fecha, medio, SHA-256 del paquete) usando como
   plantilla el registro de traspasos en blanco de `08-chain-of-custody.md`. Guarde ese registro
   **fuera** del paquete: editar cualquier archivo del paquete cambia sus huellas y el paquete deja
   de superar la verificación.
3. El zip **no está cifrado**. Si sale de la organización, cífrelo (por ejemplo, un archivo 7-Zip
   AES-256 o el portal seguro del auditor) y envíe la contraseña del archivo por un canal aparte.
4. Recuerde al auditor que las columnas de aplicabilidad, justificación y estado de implantación de
   las hojas de preparación las debe completar la organización.

## Reglas

- Use solo «permite detectar manipulaciones» (*tamper-evident*). Nunca afirme certificación,
  cumplimiento ni una opinión.
- Los archivos de evidencia se quedan fuera salvo que el usuario confirme que el auditor los
  necesita.
- Nunca pida ni maneje una frase de contraseña o una contraseña en el chat.
- Los paquetes traducidos automáticamente indican que la versión en inglés es la de referencia;
  conserve ese aviso cuando los resuma.
- Para saber qué significan los estados de la matriz, use la skill `compliance-framework-mapping`.

Más detalle: [docs/COMPLIANCE.md](../../../../../docs/COMPLIANCE.md) (sección 5) y
[docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (sección 6.4).

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · Entregables y centro ejecutivo |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · Entregables (informes) |
| `wiz.pack_title` | Findings pack for an auditor | Paquete de hallazgos para auditores |
| `help.auditorpack.title` | Auditor evidence pack | Paquete de evidencias para auditores |
| `wiz.pack_lang` | Language of the pack | Idioma del paquete |
| `wiz.pack_evidence` | Include the evidence files | Incluir los archivos de evidencia |
| `wiz.pack_sign` | Sign the pack with my operator key | Firmar el paquete con mi clave de operador |
| `wiz.pack_build` | Build auditor evidence pack | Generar el paquete de evidencias para auditores |
| `wiz.pack_download` | Download the pack | Descargar el paquete |
<!-- labels:end -->
