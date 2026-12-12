<!-- translation: lang=es source=plugins/governance-and-compliance/skills/privacy-dsar-pii-retention/SKILL.md source-sha256=946919c9a2dd status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Privacidad: inventario de datos personales, solicitudes de los interesados y conservación (`privacy-dsar-pii-retention`)

> Traducción automática pendiente de revisión nativa; el `SKILL.md` en inglés es el texto de
> referencia. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.
> Los textos exactos de la interfaz figuran en la tabla de etiquetas al final; si difieren de este
> texto, prevalece la tabla.

Una evaluación recopila información personal: nombres de host como el nombre del portátil de una
persona, nombres de usuario, miembros de grupos de administradores, direcciones de correo
electrónico y direcciones IP. Según la Ley de Privacidad de NZ de 2020 y el RGPD, eso es
información personal, y quien realiza la evaluación debe custodiarla. Esta skill ayuda con tres
tareas **solo sobre la carpeta del encargo**:

1. **Inventario**: qué información personal hay en la carpeta y lo sensible que es.
2. **Solicitudes de los interesados**: encontrar y, si se pide, borrar los datos de una persona.
3. **Conservación**: eliminar los datos en bruto cuando termina el periodo de conservación y dejar
   constancia.

No determina el cumplimiento de una ley de privacidad por parte de una organización y no es asesoramiento jurídico. Ante una
solicitud real de una persona, el responsable de privacidad de la organización decide qué entregar o
borrar y en qué plazo (NZ: en general, en un plazo de 20 días hábiles; RGPD: en general, un mes).

## Antes de empezar

- Confirme qué carpeta de encargo es y que el usuario está autorizado a tratar esos datos.
- Si el usuario no está seguro, trabaje primero sobre una **copia**. El borrado y la conservación
  modifican archivos y no se pueden deshacer.
- Los comandos muestran recuentos y nombres de archivo, no los datos personales en sí. No muestre
  valores de datos personales en bruto en el chat. Si el usuario prefiere que usted no vea en
  absoluto el identificador de una persona, deje que ejecute los comandos en su propio terminal.

Todavía **no hay ningún panel en la GUI** para estas tareas. Se ejecutan desde la línea de
comandos. Ejecute los comandos de Python desde la carpeta `tools/` (la raíz de importación de
Python), o establezca `PYTHONPATH=tools` desde la raíz del repositorio.

## 1. Inventario de datos personales (solo lectura)

```
python -c "import json,sys; from axoltek.compliance import PiiClassifier; r=PiiClassifier().scan_engagement(sys.argv[1]); print(json.dumps({k: r[k] for k in ('total_pii_records','tier_counts','category_counts')}, indent=2))" <engagement>
```

| Nivel | Qué encuentra |
|---|---|
| `TIER_1_CRITICAL` | Claves y tokens de API, valores del tipo `password=`, números de tarjetas de pago |
| `TIER_2_HIGH` | Direcciones de correo electrónico, números con formato del National Health Index (NHI) de NZ |
| `TIER_3_OPERATIONAL` | Direcciones IP, direcciones MAC |

Sea honesto sobre sus límites: es una búsqueda por patrones. **No** encuentra nombres de personas,
nombres de usuario ni nombres de host, puede confundir otros códigos con números NHI o de tarjeta y
omite los archivos `.log` y `.tsv`. Úselo como punto de partida, no como prueba de que una carpeta
está limpia. Cualquier coincidencia `TIER_1_CRITICAL` significa que puede haber un secreto guardado
en texto claro: dígaselo al usuario y siga la skill `secrets-and-exposure-scanning`.

## 2. Solicitud de un interesado (DSAR)

**Primero, busque (solo lectura).** Lista qué archivos mencionan a la persona y cuántas veces:

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).search_subject(sys.argv[2]); print(json.dumps({'files_scanned': r.get('files_scanned'), 'total_matches': r.get('total_matches'), 'files': [[h['file'], h['match_count']] for h in r.get('hits', [])], 'error': r.get('error')}, indent=2))" <engagement> "<identifier>"
```

Use el identificador más exacto que tenga (dirección de correo completa, nombre de usuario
completo). La búsqueda es una coincidencia de texto sin distinguir mayúsculas y minúsculas, de al
menos 3 caracteres, así que una palabra corta o común también coincide dentro de otras palabras.
Solo lee archivos de texto (`.md`, `.json`, `.jsonl`, `.txt`, `.html`, `.xml`, `.yml`, `.yaml`,
`.csv`, `.tsv`, `.log`); las capturas de paquetes y otros archivos binarios no se analizan y deben
revisarse a mano.

**Borre solo ante una solicitud confirmada.** Esto modifica los archivos en su sitio. Obtenga un
«adelante» claro del usuario (Nivel 2: modifica datos) y muéstrele antes el resultado de la
búsqueda.

```
python -c "import json,sys; from axoltek.compliance import DsarManager; r=DsarManager(sys.argv[1]).erase_subject(sys.argv[2], operator=sys.argv[3]); print(json.dumps({k: r.get(k) for k in ('ok','status','receipt_id','modified_files_count','total_redactions','failed_files','log_file','message')}, indent=2))" <engagement> "<identifier>" "<operator id>"
```

Qué hace: sustituye cada coincidencia por `[REDACTED-DSAR]` y añade un justificante a
`assets/dsar-erasure-log.json` (id del justificante, hora, operador, motivo, archivos modificados,
`complete` o `partial`). El justificante guarda un hash SHA-256 del identificador, no el
identificador. El hash usa una sal fija, así que cualquiera que ya conozca el identificador puede
confirmar que fue el borrado; trate el registro también como datos personales.

Advierta al usuario antes de borrar:

- **Rompe las huellas de las evidencias.** Los archivos de evidencia modificados aparecen como
  TAMPERED en un paquete para auditores posterior. Genere antes cualquier paquete para auditores que
  aún necesite y anote el borrado (id del justificante) en las notas del encargo.
- **Archivos de control.** Si la búsqueda encuentra `scope.json`, `approvals.json` o
  `activity-log.md`, el borrado modifica el registro de permiso e invalida las firmas del operador
  (`scope.json.sig`). Deténgase y pregunte al usuario cómo quiere tratar esos archivos; a menudo lo
  correcto es conservar el registro de permiso y documentar el motivo. **El comando de borrado no
  puede omitir archivos. Reescribe todos los archivos que encontró la búsqueda.** Si la búsqueda
  encuentra `scope.json`, `scope.json.sig`, `approvals.json` o `activity-log.md` y el usuario quiere
  conservar el registro de permiso, **no** ejecute el comando de borrado. Oculte a mano los datos de
  los demás archivos listados (o hágalo sobre una copia) y anote la decisión y lo que se cambió en
  las notas del encargo.
- **Resultados parciales.** `status: partial` lista los archivos que no pudieron reescribirse (no
  son texto UTF-8 / UTF-16). Esos necesitan un borrado manual.
- **Copias en otros lugares.** Los informes enviados, los paquetes para auditores, los paquetes de
  cierre, las copias de seguridad y el historial de sincronización en la nube están fuera de la
  carpeta. Lístelos para que el usuario se ocupe de ellos.

## 3. Aplicación de la conservación

El periodo de conservación se registra al crear un encargo
(`tools/new-engagement.ps1 -RetentionDays <n>`, 90 por defecto, escribe `retention.json`).

```powershell
# Dry run (the default): shows each engagement, days left, and what would be deleted
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder with engagements>

# Enforce: only after the user confirms (Tier 2: it deletes files)
./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder> -DryRun:$false -Operator "<operator id>"
```

`-EngagementsDir` puede ser una carpeta de encargo o una carpeta que contenga encargos. El script
necesita `uv` en el PATH (ejecuta Python mediante el entorno de ejecución del proyecto con hashes
bloqueados). No use apóstrofos en `-Operator` ni en la ruta de la carpeta.

Qué hace la aplicación, para que pueda explicarlo con veracidad:

- Elimina solo los archivos de captura en bruto de `evidence/` y `assets/`: `*.pcap`, `*.cap`,
  `*.dmp`, `*.raw` y los nombres que contienen `unmasked`. Los hallazgos, los informes, el registro
  de actividad y el resto de la carpeta se conservan. Para eliminar el encargo completo, use el
  procedimiento de cierre (`tools/new-engagement.ps1 -Archive ... -DestroyAfterArchive`; vea la guía
  de tratamiento de datos).
- Escribe `retention-destruction-record.json`: qué se eliminó, los archivos que no pudieron
  eliminarse y los hashes SHA-256 del informe, del manifiesto de evidencias y del alcance que se
  conservan. Su campo `tombstone_signature` es una simple huella SHA-256, **no** una firma
  criptográfica; no lo describa como firmado.
- Eliminar un archivo es un borrado lógico. La papelera de reciclaje, el historial de versiones en
  la nube, los restos en unidades SSD y las copias de seguridad siguen necesitando los pasos
  manuales de la guía de tratamiento de datos.

**Limitación conocida (dígasela al usuario).** El script lee la fecha límite de destrucción de
`scope.json` (`retention.destroyBy`, `retention.retentionDays` o `destroyBy`). Todavía **no** lee
`retention.json`, que es donde la escribe `new-engagement.ps1`. Si `scope.json` no tiene fecha, el
script usa `createdAt` / `startDate` o, en su defecto, la hora de última modificación de la carpeta,
más 90 días. Con esa alternativa basada en la hora de la carpeta, la fecha se desplaza cada vez que
se añade o se quita un archivo en la carpeta superior del encargo, así que un encargo puede seguir
en estado ACTIVE indefinidamente y un simulacro puede mostrar una fecha posterior a la del día
anterior. Hasta que el script lea `retention.json`, añada
`"retention": {"destroyBy": "<date from retention.json>"}` a `scope.json` (esto modifica
`scope.json`, así que hay que volver a hacer su firma de operador) o lleve el control de la fecha a
mano. Compare siempre las fechas del simulacro con `retention.json` antes de aplicar la
conservación. Para comprobar directamente la fecha de un encargo:

```
python -c "import json,sys; from axoltek.compliance import check_engagement_expiry; print(json.dumps(check_engagement_expiry(sys.argv[1]), indent=2))" <engagement>
```

## Ejecútelo con Axoltek

**Ruta en la GUI.** Todavía ninguna; solo línea de comandos (vea arriba). El paquete para auditores
de la GUI (skill `auditor-evidence-pack`) excluye por defecto los archivos de evidencia, lo que
mantiene los datos personales fuera de lo que usted envía.

**Línea de comandos.** `./tools/Invoke-RetentionEnforcement.ps1 -EngagementsDir <folder>` ejecuta la comprobación de conservación. Sin `-DryRun:$false` es solo un simulacro: muestra cada engagement, los días que le quedan y cuántos archivos se borrarían, y no borra nada. El script necesita PowerShell 7 y `uv` (vea la sección 3).

**Dónde quedan los resultados.** El inventario y la búsqueda solo muestran resultados en pantalla.
El borrado escribe `<engagement>/assets/dsar-erasure-log.json` (o un registro nuevo con fecha si el
anterior no se puede leer). La conservación escribe
`<engagement>/retention-destruction-record.json`.

**Nivel.** El inventario, la búsqueda y el simulacro de conservación son de Nivel 1 (solo lectura,
locales). El borrado y la aplicación de la conservación modifican o eliminan datos locales, así que
trátelos como Nivel 2: presente exactamente lo que cambiará y espere un «adelante» explícito.
Ninguno toca la red ni un objetivo.

**Cómo comprobar el resultado.** Después de un borrado, vuelva a ejecutar la búsqueda: no debería
encontrar nada. Después de aplicar la conservación, abra `retention-destruction-record.json` y
confirme que `purge_failures` está vacío.

## Reglas

- Solo datos del encargo. Nunca busque, copie ni borre datos de los sistemas del cliente con estas
  herramientas.
- En el chat, muestre recuentos y nombres de archivo, nunca datos personales en bruto.
- El borrado y la aplicación de la conservación necesitan una confirmación explícita, tras una
  búsqueda o un simulacro.
- Nunca describa el resultado como una decisión de cumplimiento legal.
- Plantillas para la documentación: `docs/templates/dpia_template.md`,
  `docs/templates/gdpr_art30_record.md` y `docs/templates/nz_privacy_act_breach_procedure.md`.

Más detalle: [docs/DATA-HANDLING.md](../../../../../docs/DATA-HANDLING.md) (secciones 2, 4 y 5) y
[docs/LEGAL.md](../../../../../docs/LEGAL.md).

---

**Idioma.** Si el usuario escribe en otro idioma, responda en ese idioma. Este archivo es la versión en español de `SKILL.md`: use su redacción y las etiquetas exactas de la GUI de la tabla siguiente. Los comandos, opciones, nombres de archivo y nombres de skills se mantienen en inglés.

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels es (do not edit by hand) -->
| Key | English | Español |
|---|---|---|
<!-- labels:end -->
