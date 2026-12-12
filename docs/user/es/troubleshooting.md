<!-- translation: lang=es source=docs/user/en/troubleshooting.md source-sha256=d727dd9d2bce status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Solución de problemas

[Volver al índice de la guía](index.md)

Busque el problema que ve y siga los pasos. Si una tarjeta muestra un mensaje que no entiende, pulse
primero su botón **(i)**.

<!-- section: gui-wont-open -->
## La ventana no se abre

1. Compruebe que Python está instalado: consulte la [guía de instalación](install.md).
2. Vuelva a iniciar `easy-gui.bat` (Windows) o `./easy-gui.sh` (macOS y Linux) y lea el mensaje de
   la ventana de consola que se abre con él.
3. Si el navegador muestra una página bloqueada, el enlace de inicio de sesión ya se usó o tiene más
   de 5 minutos. Pulse Intro en la ventana de consola y abra el nuevo enlace que aparece.
4. Si Windows indica que la ejecución de scripts está deshabilitada, siga la nota sobre los permisos
   de scripts de la guía de instalación.
5. Si la consola indica que Axoltek ya se está ejecutando para esta carpeta, use la ventana que ya
   está abierta en lugar de iniciar una segunda copia.

### Avanzado: desde la línea de comandos <!-- advanced -->

Para ver qué programas auxiliares faltan, ejecute esto desde la carpeta de Axoltek:

```powershell
tools\check-prereqs.ps1
```

<!-- section: cloud-synced -->
## "La carpeta del encargo se sincroniza con la nube"

Su carpeta de resultados está dentro de una carpeta que un servicio en la nube, como OneDrive, copia
a internet. Los resultados describen su red, por lo que Axoltek se detiene antes de la ejecución.
Pulse **Usar una carpeta local (recomendado)**. Use **Avanzado: anular con un motivo** solo si su
organización ha aprobado guardar los resultados en ese servicio en la nube.

<!-- section: stop-flag -->
## Una ejecución no se inicia: hay un indicador STOP

Después de una **Parada de emergencia**, un indicador STOP bloquea las nuevas ejecuciones. Asegúrese
de que la ejecución anterior haya terminado realmente y luego pulse **Borrar indicador STOP** en la
tarjeta **01 · Alcance y encargo**.

<!-- section: not-authorized -->
## Una ejecución no se inicia: el alcance no está autorizado

Rellene los nombres de la organización y del aprobador en **01 · Alcance y encargo**, marque la
casilla de confirmación y pulse **Aplicar autorización**. Si en su lugar se abre el **Asistente de
configuración**, acepte primero las normas de uso aceptable.

<!-- section: tools-missing -->
## Falta una herramienta

El registro de la ejecución o la tarjeta **Verificación previa del entorno auditado** indica que
falta un programa, como nmap o nuclei. Abra la tarjeta **Herramientas de seguridad** y pulse
**Instalar** junto a él, si se muestra ese botón. Cada herramienta tiene un botón (i) con los pasos
manuales para su sistema operativo.

<!-- section: cred-tier -->
## Las comprobaciones con credenciales indican "Disponible en el Nivel 2"

Elija **Nivel 2** en **02 · Nivel de ejecución y gobernanza**. Las comprobaciones con credenciales
no están disponibles en el Nivel 1.

<!-- section: cred-permission -->
## "Corrija primero lo siguiente" al guardar el registro de permiso

La página enumera cada dato que falta, por ejemplo el nombre de la persona que dio el permiso, las
fechas, la referencia del documento firmado o al menos una dirección cubierta. Rellénelos y vuelva a
pulsar **Guardar el registro de permiso**. La fecha de fin debe ser posterior a
la fecha de inicio.

<!-- section: windows-signin -->
## No se pudo comprobar un equipo Windows

El panel **Resultados con credenciales** muestra un mensaje para cada equipo y
qué hacer. Fíjese en el comienzo del mensaje:

- "No se ha podido llegar al equipo mediante Administración remota de Windows (WinRM)...":
  compruebe que el equipo esté encendido, que la Administración remota de Windows esté activada (su
  administrador puede habilitarla con una directiva de grupo) y que su cortafuegos la permita.
- "El equipo no ha aceptado el nombre o la contraseña de la cuenta de análisis": compruebe el nombre y la
  contraseña de la cuenta de servicio. La cuenta necesita permisos de administrador local en ese
  equipo.
- "El método de inicio de sesión no está permitido...": elija HTTPS, Kerberos o Negotiate como
  **Método de inicio de sesión** de Windows en el registro de permiso
  (consulte el paso 1 de la guía de comprobaciones con credenciales). Axoltek nunca usa conexiones
  sin cifrar.
- "Windows ha rechazado la conexión porque antes habría que añadir este equipo a su lista de
  hosts de confianza...": elija el **Método de inicio de sesión** HTTPS o Kerberos en
  el registro de permiso. Axoltek nunca cambia la lista de hosts de confianza de Windows.
- "No se ha encontrado PowerShell en este equipo de análisis...": instale PowerShell 7 en el equipo que
  ejecuta Axoltek y vuelva a intentarlo. Windows normalmente ya incluye Windows PowerShell, así que
  en Windows esto suele significar que se ha eliminado o bloqueado.
- "El equipo ha tardado demasiado en responder...": puede que el equipo esté ocupado. Vuelva a
  intentarlo más tarde o use **Probar en un equipo**.

<!-- section: linux-signin -->
## No se pudo comprobar un servidor Linux

El panel **Resultados con credenciales** muestra un mensaje para cada servidor.
Fíjese en el comienzo del mensaje:

- "No se ha podido llegar al servidor por el puerto SSH": compruebe que el servidor esté encendido
  y que SSH (puerto 22) esté abierto para su equipo.
- "El servidor no ha aceptado la clave...": pida a su administrador que añada la clave pública del paso 2
  al archivo `authorized_keys` de la cuenta de análisis, y compruebe el nombre de usuario.
- Si eligió el agente SSH, compruebe que la clave se haya añadido a él:

  ```
  ssh-add -l
  ```

- "Falta el cliente OpenSSH en este equipo": instale el cliente OpenSSH en su equipo
  (Windows: Configuración, Sistema, Características opcionales).
- "La identidad de este servidor aún no se ha aprobado...": confíe en el servidor en el paso 3 de
  las comprobaciones con credenciales y vuelva a ejecutar.
- "El servidor ha tardado demasiado en responder": puede que el servidor esté ocupado o lento. Vuelva a
  intentarlo más tarde.

<!-- section: identity-changed -->
## Un servidor muestra el estado HA CAMBIADO

No reemplace la identidad salvo que su administrador confirme que el servidor se reconstruyó o que
se cambiaron sus claves. Una identidad cambiada también puede significar que alguien se está
haciendo pasar por su servidor. Cuando su administrador lo confirme, use
**Reemplazar identidad de confianza** en el paso 3.

<!-- section: sudo -->
## Las comprobaciones de administrador muestran "no evaluado"

Es lo esperado cuando las comprobaciones de administrador del paso 4 están desactivadas. Si están
activadas y aun así fallan, pida a su administrador que añada exactamente la línea que se muestra en
el paso 4, o desactive las comprobaciones de administrador.

<!-- section: vulndata -->
## Los datos de vulnerabilidades faltan o están desactualizados

Pulse **Descargar los datos de vulnerabilidades más recientes** en el paso 5
de las comprobaciones con credenciales. Si la descarga falla, compruebe su conexión a internet o
pida a su administrador de TI que permita las fuentes de descarga que se indican en la
[guía de instalación](install.md). Hasta que se descarguen los datos, no se pueden confirmar las
actualizaciones que faltan, y el informe lo indica.

<!-- section: frameworks-empty -->
## La lista de marcos de referencia está vacía

Pulse **Volver a cargar la lista** en **Marcos en el informe**. Si sigue vacía, reinicie la ventana de Axoltek.

<!-- section: pack -->
## No se puede generar el paquete de evidencias

- Ejecute primero una evaluación. El paquete se genera a partir de un informe existente.
- Si marcó **Firmar el paquete con mi clave de operador**, compruebe la frase de
  contraseña.
- El paquete se escribe en la carpeta `report` del encargo. Compruebe que haya suficiente espacio
  libre en el disco.

<!-- section: language -->
## Parte del texto sigue en inglés

Las traducciones son traducciones automáticas pendientes de revisión por hablantes nativos, y las
funciones nuevas pueden mostrar texto en inglés hasta que se añada su traducción. Los detalles de
los hallazgos en los informes (títulos, descripciones y pasos para corregirlos) se muestran en
inglés a propósito, para que todos los informes y todas las versiones por audiencia usen la misma
redacción. El texto en inglés es la referencia.

<!-- section: getting-help -->
## Obtener más ayuda

- Lea el botón (i) de la tarjeta que esté usando.
- El [inicio rápido](quickstart.md) explica los mismos pasos para la línea de comandos.
- Para informar de un problema de seguridad en el propio Axoltek, siga la
  [política de seguridad](../../../SECURITY.md).
