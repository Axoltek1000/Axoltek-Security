<!-- translation: lang=es source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Revisar el interior de sus equipos (comprobaciones con credenciales)

[Volver al índice de la guía](index.md)

*Estamos añadiendo las capturas de pantalla. Hasta entonces, es posible que las imágenes de esta página no se muestren.*

<!-- section: what-it-is -->
## Qué hace

Un análisis normal examina sus equipos desde fuera. Solo puede suponer qué actualizaciones faltan a
partir de los números de versión que los programas muestran a los visitantes. Estas suposiciones se
marcan como **Potencial** en el informe.

Con una comprobación con credenciales, Axoltek inicia sesión en un equipo con una cuenta que usted
proporciona y lee:

- qué actualizaciones y programas están instalados;
- la configuración de seguridad, como el antivirus, el cifrado de disco, el cortafuegos y el
  escritorio remoto.

Así, el informe puede indicar con certeza qué correcciones faltan (**Confirmado**) y qué
suposiciones anteriores eran erróneas (**Descartados**). Axoltek nunca
cambia nada en los equipos en los que inicia sesión. Cada comando que ejecuta figura en el registro
de evidencias.

<!-- section: before-you-start -->
## Antes de empezar

Necesita:

- **Permiso por escrito** del propietario de los equipos. Axoltek se niega a iniciar sesión en
  cualquier equipo que su registro de permiso no cubra.
- **Nivel 2.** Elija el Nivel 2 en la tarjeta **02 · Nivel de ejecución y gobernanza**. En el Nivel 1
  la tarjeta muestra "Disponible en el Nivel 2".
- **Para equipos Windows:** la Administración remota de Windows (WinRM) debe estar activada,
  preferiblemente con una conexión HTTPS cifrada. Su administrador de TI puede hacerlo con una
  directiva de grupo. También necesita una cuenta de análisis dedicada con permisos de administrador
  local solo en esos equipos, no una cuenta de administrador del dominio.
- **Para servidores Linux o Unix:** el cliente OpenSSH en el equipo que ejecuta Axoltek y, en cada
  servidor, una cuenta de análisis que acepte el inicio de sesión con clave. En Linux no se usan
  contraseñas.

La [guía de instalación](install.md) enumera los detalles técnicos para su administrador de TI.

Abra la tarjeta **Revisar el interior de sus equipos (comprobaciones con credenciales)**.
Cinco pestañas le guían por los pasos: **1 Permiso**, **2 Datos de inicio de sesión**, **3 Identidad del servidor**, **4 Comprobaciones de administrador** y **5 Revisar y ejecutar**.

![La tarjeta de comprobaciones con credenciales con sus cinco pestañas](../../../tools/axoltek/tutorial/img/es/cred-overview.png)

**Los equipos Windows que no están en un dominio** (en casa o en una oficina pequeña) también se pueden comprobar, mediante una conexión HTTPS cifrada y con una cuenta local en cada equipo. El paso 2 explica cómo.

<!-- section: step1-permission -->
## Paso 1: Elegir en qué equipos se puede iniciar sesión

1. Marque **Equipos Windows**, **Servidores Linux / Unix** o ambos. Marque solo lo que el propietario haya autorizado por escrito.
2. Sus marcas se guardan en cuanto las cambia. La etiqueta de la parte superior de la tarjeta se pone verde cuando el registro de permiso guardado cubre todos los tipos de equipo marcados; una nota amarilla avisa cuando las marcas y el registro no coinciden.

![Paso 1: elegir equipos Windows y servidores Linux](../../../tools/axoltek/tutorial/img/es/cred-step1-permission.png)

<!-- section: step1-record -->
## Paso 1 (continuación): Registrar el permiso por escrito

Debajo de las casillas está **Permiso por escrito (registro de autorización)**.
Axoltek lo usa para decidir en qué equipos puede iniciar sesión y durante cuánto tiempo.

1. Pulse **Abrir la plantilla de permiso (pida a su abogado que la revise)**. Rellene la plantilla, haga que la firmen y conserve la copia firmada.
2. Escriba el nombre, el cargo y la organización de la persona que dio el permiso.
3. En **Dio el permiso como**, elija **El propietario de estos equipos** o **Alguien a quien el propietario ha puesto al cargo (delegado)**. En caso de delegación, escriba también su referencia, por
   ejemplo un número de contrato.
4. Escriba la **Referencia del documento firmado** y la
   **Fecha de la firma**.
5. Elija el documento firmado con **Elija el documento firmado para calcular su huella**. El archivo se queda en su equipo: la página solo calcula su huella SHA-256, para
   poder detectar cualquier cambio posterior en el documento.
6. Indique cuándo empieza y cuándo termina el permiso. Axoltek no inicia sesión fuera de esas fechas.
7. Enumere los equipos Windows y los servidores Linux cubiertos, una dirección o rango por línea,
   por ejemplo `192.0.2.10` o `192.0.2.0/24`. Escriba el nombre de la cuenta de análisis, nunca una
   contraseña. Para los equipos Windows, elija también el **Método de inicio de sesión**: **HTTPS cifrado (recomendado)**, o bien
   **Kerberos (dominio de Windows)** o **Negotiate (dominio de Windows)** si los equipos forman parte de un dominio de Windows.
8. Si de algunos equipos se ocupa otra persona o empresa, como un proveedor de TI o una empresa de
   servicios en la nube, pulse **Añadir sistema de terceros** y
   registre también su consentimiento.
9. Escriba su nombre en **Registrado por (su nombre)** y pulse
   **Guardar el registro de permiso**.

Si falta algo, la página enumera lo que debe corregir primero.

![El formulario de permiso por escrito](../../../tools/axoltek/tutorial/img/es/cred-step1-record.png)

<!-- section: step2-windows -->
## Paso 2: Datos de inicio de sesión para equipos Windows

Primero elija **Estos equipos están en un dominio de Windows** o **Estos equipos no están en un dominio (hogar / oficina pequeña)**. Su elección se guarda al momento. Los pasos siguientes son para un dominio; para equipos que no están en un dominio, consulte la sección siguiente.

1. Escriba el **Nombre del dominio de Windows** (el nombre completo con sus puntos, por ejemplo corp.example.com), la **Cuenta de servicio** y la **Contraseña de la cuenta de
   servicio**.
2. Abra **Qué se leerá** para ver exactamente qué lee Axoltek: la versión de
   Windows y sus actualizaciones, la lista de programas instalados y la configuración de seguridad.
3. Opcional pero recomendable: escriba la dirección de un equipo y pulse
   **Probar en un equipo**. Esto ejecuta una comprobación de solo lectura
   únicamente en ese equipo.

La contraseña se usa solo para esta ejecución. Nunca se guarda, nunca se escribe en un registro y
nunca se envía a un servicio de IA. Por seguridad, el cuadro de la contraseña se vacía después de
una prueba, así que vuelva a escribirla antes de ejecutar la evaluación.

![Paso 2: datos de inicio de sesión de Windows](../../../tools/axoltek/tutorial/img/es/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## Equipos Windows que no están en un dominio <!-- gui-generated -->

Elija **Estos equipos no están en un dominio (hogar / oficina pequeña)** para equipos Windows que están en un grupo de trabajo en lugar de un dominio. Para comprobarlo, abra **Configuración > Sistema > Información** en el equipo y seleccione **Dominio o grupo de trabajo**. La ventana que se abre muestra **Grupo de trabajo:** (a menudo `WORKGROUP`), lo que significa que el equipo no está en un dominio, o bien **Dominio:**. Axoltek inicia sesión entonces:

- con una cuenta estándar aparte que existe en cada equipo (una cuenta local del grupo Usuarios de administración remota), nunca con su propia cuenta;
- solo por HTTPS cifrado (puerto `5986`). En el registro de permiso (paso 1), elija **HTTPS cifrado (recomendado)** como **Método de inicio de sesión**;
- comprobando cada certificado. Axoltek nunca desactiva la comprobación de certificados, nunca cambia la lista de hosts de confianza (`TrustedHosts`) y nunca cambia la configuración de ningún equipo.

La ventana de Axoltek también muestra esta parte de la guía: en el paso 2, abra **Cómo hacer que este equipo confíe en el certificado de un equipo** y pulse **Mostrar los comandos de configuración y limpieza**. Debajo de ese botón, **Crear los comandos** rellena por usted la dirección y el nombre de un equipo, para que pueda copiar cada bloque sin cambiarlo.

**1. En cada equipo que se va a comprobar**, ejecute estos comandos una vez, en PowerShell abierto con **Ejecutar como administrador**. Sustituya `192.0.2.14` por la dirección de ese equipo, `192.0.2.50` por la dirección del equipo donde se ejecuta Axoltek y `PC-NAME` por el nombre de ese equipo; después pegue todo el bloque de una vez (Ctrl+V) y pulse Intro. El certificado debe indicar la dirección que escribirá en Axoltek. Los comandos guardan primero cómo está configurada ahora la administración remota (en el archivo `axoltek-winrm-before.xml` de la carpeta ProgramData), para que la limpieza pueda dejarla como estaba. También dejan el ajuste de UAC remoto de Windows como estaba, porque activar la administración remota puede cambiarlo. Si la administración remota ya se usa en este equipo, por ejemplo con otra herramienta de administración, pregunte antes a quien la configuró: la configuración sustituye cualquier agente de escucha HTTPS y quita el que no está cifrado.

```powershell
# Write down how remote management is set up now, so the clean-up can put it back
$svc = Get-Service WinRM
$state = [ordered]@{
  StartType = [string]$svc.StartType
  Running   = ($svc.Status -eq "Running")
  Listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { $_.Keys -join ";" })
  HttpRules = @(Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
                Where-Object Enabled -eq "True" | ForEach-Object Name)
}

# Standard scanning account (not an administrator), member of Remote Management Users (S-1-5-32-580)
$pw = Read-Host -AsSecureString "Password for the scanning account"
New-LocalUser -Name "axoltek-scan" -Password $pw -Description "Axoltek read-only scan account"
Add-LocalGroupMember -SID "S-1-5-32-580" -Member "axoltek-scan"
Remove-Variable pw

# Turn on Windows Remote Management, then put remote UAC back exactly as it was
$uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacBefore = (Get-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
Enable-PSRemoting -SkipNetworkProfileCheck -Force
if ($null -eq $uacBefore) { Remove-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue }
else { Set-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -Value $uacBefore }

# Certificate that names this computer's address and name; it can only identify this server
# (not a certificate authority, server authentication only), its private key cannot be exported
$cert = New-SelfSignedCertificate -CertStoreLocation Cert:\LocalMachine\My -Subject "CN=PC-NAME" `
  -TextExtension @("2.5.29.17={text}IPAddress=192.0.2.14&DNS=PC-NAME",
                   "2.5.29.19={critical}{text}ca=false",
                   "2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
  -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# No unencrypted listener (skip this if something else on this computer uses it), and switch off
# the built-in unencrypted remote management firewall rules that were not on before
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains "Transport=HTTP" } |
  Remove-Item -Recurse -Force
Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
  Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule

# Port 5986 from the computer that runs Axoltek only
New-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 `
  -RemoteAddress 192.0.2.50 -Action Allow

# Save the earlier state and this certificate's thumbprint for the clean-up
$state.Thumbprint = $cert.Thumbprint
[pscustomobject]$state | Export-Clixml "$env:ProgramData\axoltek-winrm-before.xml"

# Public certificate only (no private key) for the computer that runs Axoltek; write down the thumbprint
Export-Certificate -Cert $cert -FilePath "$env:PUBLIC\PC-NAME-winrm.cer"
$cert.Thumbprint
```

`-SkipNetworkProfileCheck` permite activar la administración remota aunque Windows considere pública la red. En una red pública, Windows abre entonces su regla de firewall integrada de administración remota (sin cifrar, puerto `5985`) a los demás equipos de la misma red local. Los comandos quitan el agente de escucha sin cifrar y vuelven a desactivar enseguida esas reglas integradas (salvo que ya estuvieran activadas), de modo que solo queda abierto el puerto `5986` para el equipo donde se ejecuta Axoltek.

El certificado está limitado a propósito: está marcado como «no es una entidad de certificación», solo puede servir para identificar un servidor, su clave privada no se puede exportar y caduca a los 30 días. Para crear más adelante un certificado nuevo, por ejemplo para una dirección nueva, ejecute primero la limpieza de abajo y después otra vez la configuración.

**2. En el equipo donde se ejecuta Axoltek**, copie el archivo `.cer` de la carpeta Acceso público del equipo comprobado (por ejemplo, con una memoria USB) en su carpeta **Descargas**; el comando de abajo lo busca allí, así que cambie la ruta si lo pone en otro sitio. Haga doble clic en él, compruebe en la pestaña **Detalles** que su huella digital es la que mostró el último comando y anote la huella digital para la limpieza. Después impórtelo solo para su propia cuenta de usuario, en una ventana normal de PowerShell. Windows le pide que confirme:

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

Así su cuenta de usuario confía en ese único certificado (`Cert:\CurrentUser\Root`, el almacén Entidades de certificación raíz de confianza). Windows comprueba las conexiones HTTPS con este almacén; un certificado que solo está en Personas de confianza no basta. El riesgo: un certificado de este almacén normalmente puede avalar otros certificados. Si no está limitado, quien tenga su clave privada podría crear certificados en los que su cuenta confíe para cualquier equipo o sitio web, no solo para ese equipo. Los comandos de configuración limitan este certificado para que no pueda avalar otros certificados y su clave privada no pueda salir de ese equipo. No importe un certificado creado de otra forma, y quítelo cuando termine la evaluación.

**3. En Axoltek, paso 2:** escriba el nombre de cuenta `axoltek-scan` (cuando varios equipos tienen el mismo nombre de cuenta y la misma contraseña) o `PC-NAME\axoltek-scan` (un solo equipo), luego la contraseña, y pulse **Probar en un equipo**.

**Cuentas de administrador.** De forma predeterminada, Windows bloquea los permisos de administrador remotos de las cuentas locales (UAC remoto), así que una cuenta de administrador local se rechaza con «acceso denegado». Tampoco use la cuenta Administrador integrada: Windows no le aplica este bloqueo, así que iniciaría sesión con todos los permisos de administrador. Use en su lugar la cuenta estándar de análisis: puede leer casi todo, y algunos ajustes, por ejemplo el cifrado de disco, pueden aparecer entonces como «no evaluados». Desactivar el UAC remoto (`LocalAccountTokenFilterPolicy`) es decisión del propietario: debilita la protección del equipo y Axoltek nunca lo cambia.

**Cuando termine la evaluación**, deshaga la configuración. En el equipo comprobado, los comandos quitan solo lo que creó la configuración: encuentran el agente de escucha HTTPS y el certificado por la huella digital guardada durante la configuración, así que los demás certificados y agentes de escucha no se tocan. Después dejan la administración remota como estaba. Si antes estaba desactivada, la vuelven a desactivar: se desactiva la comunicación remota de PowerShell, se desactivan las reglas de firewall integradas de administración remota y el servicio Administración remota de Windows se detiene y vuelve a su tipo de inicio anterior. Si antes se usaba, la dejan activada y vuelven a poner el agente de escucha sin cifrar si había uno. En el equipo donde se ejecuta Axoltek, sustituya `THUMBPRINT` por la huella digital que anotó.

```powershell
# On the checked computer (PowerShell as administrator)
$saved = "$env:ProgramData\axoltek-winrm-before.xml"
$state = Import-Clixml $saved
# Only the HTTPS listener and the certificate that the setup made (found by the saved thumbprint)
Get-WSManInstance -ResourceURI winrm/config/listener -Enumerate |
  Where-Object { $_.CertificateThumbprint -eq $state.Thumbprint } |
  ForEach-Object { Remove-WSManInstance -ResourceURI winrm/config/listener -SelectorSet @{ Address = $_.Address; Transport = $_.Transport } }
Remove-Item "Cert:\LocalMachine\My\$($state.Thumbprint)"
Remove-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS"
Remove-Item "$env:PUBLIC\PC-NAME-winrm.cer"
Remove-LocalUser -Name "axoltek-scan"

# Put remote management back as it was before the setup
if ($state.Listeners -match "Transport=HTTP(;|$)") {
  # It was in use with an unencrypted listener: put that listener back
  New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force
}
if (-not ($state.Running -and $state.Listeners)) {
  # It was off: switch it off again
  Disable-PSRemoting -Force
  Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
    Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule
  Stop-Service WinRM
  Set-Service WinRM -StartupType $state.StartType
}
Remove-Item $saved

# On the computer that runs Axoltek (normal PowerShell): replace THUMBPRINT with the thumbprint you wrote down
Remove-Item Cert:\CurrentUser\Root\THUMBPRINT
Remove-Item "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer"
```

<!-- section: step2-linux -->
## Paso 2: Datos de inicio de sesión para servidores Linux

1. Escriba el **Nombre de usuario en los servidores**.
2. En **¿Cómo debe iniciar sesión Axoltek?**, elija una opción:
   - **Usar mi agente SSH (recomendado).** Su clave permanece en el agente SSH.
     Elija qué clave debe usar el agente.
   - **Usar un archivo de clave.** Elija una clave de su carpeta .ssh. Solo se
     muestran el nombre y la huella de la clave; la página nunca lee la clave privada ni la envía a
     ninguna parte.
   - **Que Axoltek cree una clave de análisis.** Consulte la sección siguiente.
3. Pulse **Actualizar las claves y el estado del agente** si acaba de añadir
   una clave.
4. Pruebe un servidor con **Probar en un equipo**. Para ello, antes debe confiar
   en la identidad del servidor (paso 3).

![Paso 2: opciones de inicio de sesión de Linux](../../../tools/axoltek/tutorial/img/es/cred-step2-linux.png)

<!-- section: step2-create-key -->
## Crear una clave de análisis

Si no tiene una clave, elija **Que Axoltek cree una clave de análisis** y pulse
**Crear la clave de análisis**. Axoltek crea una clave nueva en su carpeta .ssh.
Nunca sobrescribe una clave existente.

A continuación, la página muestra:

- la **Clave pública (se puede compartir sin riesgo)**;
- una **línea para el archivo authorized_keys del servidor** ya preparada. Esta línea solo permite
  que la clave inicie sesión desde su equipo, y bloquea el reenvío y las funciones de terminal que
  un análisis no necesita.

Pulse **Copiar** y envíe la línea al administrador de su servidor. Este la añade como una sola línea
al archivo `.ssh/authorized_keys` de la carpeta personal de la cuenta de análisis en cada servidor.
Cuando se lo confirme, vuelva y pulse **Probar en un equipo**.

Esta clave de análisis no tiene frase de contraseña, por lo que cualquiera que pueda leer su carpeta
de usuario podría usarla. Mantenga su equipo bloqueado y elimine la clave cuando termine la
evaluación.

![Crear una clave de análisis, con la línea para el administrador del servidor](../../../tools/axoltek/tutorial/img/es/cred-step2-create-key.png)

<!-- section: step3-identity -->
## Paso 3: Confirmar la identidad de sus servidores

Este paso garantiza que Axoltek se comunica con su servidor real y no con un impostor.

1. Pulse **Comprobar servidores**. Deje vacía la casilla de dirección para usar los
   servidores encontrados durante el descubrimiento.
2. La tabla muestra cada servidor, su **Huella de identidad** y un **Estado**:
   - **Nuevo**: visto por primera vez;
   - **Ya es de confianza**: usted lo aprobó anteriormente;
   - **HA CAMBIADO**: la identidad es distinta de la que usted aprobó
     (vea más abajo).
3. Si puede, pida a su administrador que ejecute este comando en el servidor y compare la huella:

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. Marque **Confiar** en cada servidor que reconozca, o pulse
   **Confiar en todos los servidores nuevos** y confirme.
5. Pulse **Guardar servidores de confianza**.

Los servidores en los que no confía se omiten, y el informe lo indica.

![Paso 3: la tabla de identidad de los servidores](../../../tools/axoltek/tutorial/img/es/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## Si un servidor muestra el estado HA CAMBIADO

Un servidor con el estado **HA CAMBIADO** queda bloqueado. Axoltek no
inicia sesión en él. Una identidad cambiada puede significar que el servidor se reconstruyó, o que
alguien se está haciendo pasar por su servidor.

Consulte primero a su administrador. Solo si le confirma que el servidor se reconstruyó o que se
cambiaron sus claves, pulse **Reemplazar identidad de confianza** y
confirme. El reemplazo queda anotado en el registro de evidencias.

![Un servidor cuya identidad cambió, con el botón para reemplazar la identidad de confianza](../../../tools/axoltek/tutorial/img/es/cred-step3-changed.png)

<!-- section: step4-admin -->
## Paso 4: Comprobaciones de administrador (opcional)

Algunas configuraciones, como las reglas del cortafuegos y la configuración efectiva de SSH, solo
se pueden leer con permisos de administrador. Este paso está **desactivado de forma
predeterminada**, y dejarlo desactivado es seguro: esas configuraciones aparecen como "no evaluado"
en el informe.

Si activa **Permitir estos comandos de administrador de solo lectura (sudo)**,
Axoltek pide a sudo que ejecute solo los cinco comandos de solo lectura que figuran en la página, y
nada más. Su administrador debe permitirlos primero: pulse **Copiar** junto a la línea para su
administrador y envíesela. Esa línea permite exactamente estos comandos y nada más.

![Paso 4: las comprobaciones de administrador opcionales y su lista de comandos](../../../tools/axoltek/tutorial/img/es/cred-step4-sudo.png)

<!-- section: step5-review -->
## Paso 5: Revisar y ejecutar

La revisión muestra en qué equipos iniciará sesión Axoltek, de qué forma y durante cuánto tiempo es
válido el permiso. También muestra **Datos de vulnerabilidades en este equipo**: lo recientes que son las listas públicas de correcciones de seguridad. Si faltan o son
antiguas, pulse **Descargar los datos de vulnerabilidades más recientes**.
Consulte [Datos de vulnerabilidades](vulnerability-content.md).

Cuando todo esté correcto, pulse **Ejecutar la evaluación** y confirme. Los datos de inicio de sesión
se usan solo para esta ejecución y nunca se guardan.

![Paso 5: la revisión, con el estado de los datos de vulnerabilidades](../../../tools/axoltek/tutorial/img/es/cred-step5-review.png)

<!-- section: results -->
## Después de la ejecución: resultados con credenciales

El panel **Resultados con credenciales** enumera cada equipo, cómo inició sesión
Axoltek, el resultado y **Qué hacer** cuando el inicio de sesión no funcionó. Por ejemplo:

- "No se ha podido llegar...": compruebe que el equipo esté encendido y que su cortafuegos permita
  la conexión (WinRM en Windows, SSH en Linux).
- "...no ha aceptado el nombre o la contraseña de la cuenta de análisis" (Windows) o "El servidor
  no ha aceptado la clave" (Linux): compruebe el nombre de la cuenta y la contraseña, o pida a su
  administrador que añada la clave pública.
- "La identidad de este servidor aún no se ha aprobado...": confíe en el servidor en el paso 3 y
  vuelva a ejecutar.

**Volver a comprobar con datos recientes** compara
los resultados guardados con datos de vulnerabilidades más nuevos sin contactar con ningún equipo.
[Solución de problemas](troubleshooting.md) enumera todos los mensajes.

![El panel de resultados con credenciales](../../../tools/axoltek/tutorial/img/es/cred-results.png)

Para equipos Windows que no están en un dominio también puede ver:

- «...no confía en el certificado...»: confíe en el certificado de ese equipo como se describe en el paso 2 y vuelva a probar.
- «...no indica la dirección usada...»: escriba la dirección que indica el certificado, o pida al propietario un certificado nuevo que la incluya.
- «El equipo rechazó el inicio de sesión (acceso denegado)...»: compruebe el nombre de la cuenta y la contraseña y que la cuenta está en el grupo Usuarios de administración remota; no use una cuenta de administrador local.

<!-- section: privacy -->
## Qué se conserva y qué no

- **Se conserva** en la carpeta del encargo: la lista del software y las actualizaciones instalados,
  la configuración que se leyó, las identidades de servidor de confianza y un registro de cada
  comando que ejecutó Axoltek.
- **Nunca se conserva:** las contraseñas y las claves privadas. Nunca se escriben en el disco, en
  registros ni en informes, y nunca se envían a un servicio de IA.

En algunos países, la lista de software puede considerarse un dato personal (por ejemplo, el equipo
de un miembro del personal). Trate la carpeta del encargo como confidencial.

<!-- section: turn-off -->
## Desactivarlo

Desmarque los tipos de equipo en el paso 1 (el cambio se guarda al instante). La siguiente ejecución comprueba todos los equipos solo desde fuera. Pida a
su administrador que elimine la cuenta de análisis o la clave de los servidores cuando termine la
evaluación.
