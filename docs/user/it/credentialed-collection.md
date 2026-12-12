<!-- translation: lang=it source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Guardare dentro i propri computer (controlli con credenziali)

[Torna all'indice della guida](index.md)

*Le schermate sono in corso di aggiunta. Fino ad allora, le immagini di questa pagina potrebbero non essere visualizzate.*

<!-- section: what-it-is -->
## A cosa serve

Una scansione normale osserva i Suoi computer dall'esterno. Può solo dedurre quali aggiornamenti
mancano, a partire dai numeri di versione che i programmi mostrano ai visitatori. Queste deduzioni
sono contrassegnate come **Potenziale** nel report.

Con un controllo con credenziali, Axoltek accede a un computer con un account fornito da Lei e
legge:

- quali aggiornamenti e programmi sono installati;
- impostazioni di sicurezza come antivirus, crittografia del disco, firewall e desktop remoto.

Il report può quindi indicare con certezza quali correzioni mancano (**Confermato**) e quali
deduzioni precedenti erano sbagliate (**Esclusi**). Axoltek non modifica mai nulla sui computer a
cui accede. Ogni comando che esegue è elencato nel registro delle evidenze.

<!-- section: before-you-start -->
## Prima di iniziare

Le serve:

- **Autorizzazione scritta** del proprietario dei computer. Axoltek si rifiuta di accedere a
  qualsiasi computer non coperto dal Suo registro di autorizzazione.
- **Tier 2.** Scelga il Tier 2 nella scheda **02 · Livello di esecuzione & governance**. Al Tier 1
  la scheda mostra "Disponibile al Tier 2".
- **Per i computer Windows:** Gestione remota Windows (WinRM) deve essere attiva, preferibilmente
  con una connessione HTTPS crittografata. Il Suo amministratore IT può attivarla con un criterio
  di gruppo. Le serve inoltre un account di scansione dedicato con diritti di amministratore locale
  solo su quei computer, non un account di amministratore di dominio.
- **Per i server Linux o Unix:** il client OpenSSH sul computer che esegue Axoltek e, su ogni
  server, un account di scansione che accetti l'accesso con una chiave. Per Linux non si usano
  password.

La [guida all'installazione](install.md) elenca i dettagli tecnici per il Suo amministratore IT.

Apra la scheda **Guardare dentro i propri computer (controlli con credenziali)**. Cinque schede
interne La guidano attraverso i passaggi: **1 Autorizzazione**, **2 Dati di accesso**,
**3 Identità del server**, **4 Controlli da amministratore** e **5 Verifica ed esecuzione**.

![La scheda dei controlli con credenziali con le sue cinque schede interne](../../../tools/axoltek/tutorial/img/it/cred-overview.png)

**Anche i computer Windows che non fanno parte di un dominio** (a casa o in un piccolo ufficio) possono essere controllati, tramite una connessione HTTPS crittografata e con un account locale su ogni computer. Il passaggio 2 spiega come.

<!-- section: step1-permission -->
## Passaggio 1: Scegliere a quali computer è consentito l'accesso

1. Selezioni **Computer Windows**, **Server Linux / Unix** o entrambi. Selezioni solo ciò
   che il proprietario ha autorizzato per iscritto.
2. Le selezioni vengono salvate appena le cambia. L'etichetta in cima alla scheda diventa verde quando il registro di autorizzazione salvato copre ogni tipo di computer selezionato; una nota gialla avvisa quando selezioni e registro non corrispondono.

![Passaggio 1: scelta dei computer Windows e dei server Linux](../../../tools/axoltek/tutorial/img/it/cred-step1-permission.png)

<!-- section: step1-record -->
## Passaggio 1 (continua): Registrare l'autorizzazione scritta

Sotto le caselle di selezione si trova **Autorizzazione scritta (registro di autorizzazione)**.
Axoltek la usa per decidere a quali computer può accedere e per quanto tempo.

1. Prema **Aprire il modello di autorizzazione (lo faccia esaminare dal Suo legale)**. Compili il
   modello, lo faccia firmare e conservi la copia firmata.
2. Digiti il nome, la qualifica e l'organizzazione della persona che ha concesso l'autorizzazione.
3. In **Ha concesso l'autorizzazione in qualità di**, scelga **Proprietario di questi computer**
   oppure **Una persona incaricata dal proprietario (delegata)**. In caso di delega, digiti anche
   il relativo riferimento, per esempio un numero di contratto.
4. Digiti il **Riferimento del documento firmato** e la **Data della firma**.
5. Scelga il documento firmato con **Scelga il documento firmato per calcolarne l'impronta**. Il
   file resta sul Suo computer: la pagina calcola solo la sua impronta SHA-256, in modo da poter
   rilevare qualsiasi modifica successiva al documento.
6. Imposti quando inizia e quando termina l'autorizzazione. Axoltek non accede al di fuori di
   queste date.
7. Elenchi i computer Windows e i server Linux coperti, un indirizzo o intervallo per riga, per
   esempio `192.0.2.10` oppure `192.0.2.0/24`. Digiti il nome dell'account di scansione, mai una
   password. Per i computer Windows, scelga anche il **Metodo di accesso**: **HTTPS crittografato
   (consigliato)**, oppure **Kerberos (dominio Windows)** o **Negotiate (dominio Windows)** se i
   computer fanno parte di un dominio Windows.
8. Se alcuni computer sono gestiti da terzi, come un fornitore IT o una società cloud, prema
   **Aggiungi un sistema gestito da terzi** e registri anche il loro consenso.
9. Digiti il Suo nome in **Registrato da (il Suo nome)** e prema **Salva il registro di autorizzazione**.

Se manca qualcosa, la pagina elenca prima che cosa correggere.

![Il modulo dell'autorizzazione scritta](../../../tools/axoltek/tutorial/img/it/cred-step1-record.png)

<!-- section: step2-windows -->
## Passaggio 2: Dati di accesso per i computer Windows

Scelga prima **Questi computer fanno parte di un dominio Windows** oppure **Questi computer non fanno parte di un dominio (casa / piccolo ufficio)**. La scelta viene salvata subito. I passaggi seguenti valgono per un dominio; per i computer che non fanno parte di un dominio veda la sezione successiva.

1. Digiti il **Nome del dominio Windows** (il nome completo con i punti, ad esempio corp.example.com), l'**Account di servizio** e la **Password account di servizio**.
2. Apra **Cosa verrà letto** per vedere esattamente che cosa legge Axoltek: la versione e gli
   aggiornamenti di Windows, l'elenco dei programmi installati e le impostazioni di sicurezza.
3. Facoltativo ma consigliato: digiti l'indirizzo di un computer e prema **Testa su un computer**. In questo modo viene eseguito un solo controllo in sola lettura, solo su quel
   computer.

La password viene usata solo per questa esecuzione. Non viene mai salvata, mai scritta in un
registro e mai inviata a un servizio di IA. Per sicurezza, la casella della password viene
svuotata dopo un test: la digiti di nuovo prima di eseguire la valutazione.

![Passaggio 2: dati di accesso per Windows](../../../tools/axoltek/tutorial/img/it/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## Computer Windows che non fanno parte di un dominio <!-- gui-generated -->

Scelga **Questi computer non fanno parte di un dominio (casa / piccolo ufficio)** per i computer Windows che sono in un gruppo di lavoro invece che in un dominio. Per verificarlo, apra **Impostazioni > Sistema > Informazioni** sul computer e selezioni **Dominio o gruppo di lavoro**. La finestra che si apre mostra **Gruppo di lavoro:** (spesso `WORKGROUP`), che significa che il computer non fa parte di un dominio, oppure **Dominio:**. Axoltek accede allora:

- con un account standard separato presente su ogni computer (un account locale del gruppo Utenti gestione remota), mai con il Suo account;
- solo tramite HTTPS crittografato (porta `5986`). Nel registro di autorizzazione (passaggio 1) scelga **HTTPS crittografato (consigliato)** come **Metodo di accesso**;
- controllando ogni certificato. Axoltek non disattiva mai il controllo dei certificati, non modifica mai l'elenco degli host attendibili (`TrustedHosts`) e non modifica le impostazioni di alcun computer.

Anche la finestra di Axoltek mostra questa parte della guida: nel passaggio 2 apra **Come far considerare attendibile a questo computer il certificato di un computer** e prema **Mostra i comandi di configurazione e pulizia**. Sotto quel pulsante, **Crea i comandi** compila per voi l'indirizzo e il nome di un computer, così potete copiare ogni blocco senza modificarlo.

**1. Su ogni computer da controllare**, esegua questi comandi una volta, in PowerShell aperto con **Esegui come amministratore**. Sostituisca `192.0.2.14` con l'indirizzo di quel computer, `192.0.2.50` con l'indirizzo del computer su cui gira Axoltek e `PC-NAME` con il nome di quel computer, poi incolli tutto il blocco in una volta (Ctrl+V) e prema Invio. Il certificato deve indicare l'indirizzo che digiterà in Axoltek. I comandi salvano prima com'è configurata ora la gestione remota (nel file `axoltek-winrm-before.xml` nella cartella ProgramData), così la pulizia può ripristinarla. Riportano anche l'impostazione UAC remoto di Windows com'era, perché l'attivazione della gestione remota può modificarla. Se la gestione remota è già usata su questo computer, per esempio da un altro strumento di gestione, chieda prima a chi l'ha configurata: la configurazione sostituisce qualsiasi listener HTTPS e rimuove quello non crittografato.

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

`-SkipNetworkProfileCheck` permette di attivare la gestione remota anche quando Windows considera pubblica la rete. Su una rete pubblica Windows apre allora la sua regola firewall integrata per la gestione remota (non crittografata, porta `5985`) agli altri computer della stessa rete locale. I comandi rimuovono il listener non crittografato e disattivano subito di nuovo queste regole integrate (a meno che fossero già attive), così resta aperta solo la porta `5986` per il computer su cui gira Axoltek.

Il certificato è limitato di proposito: è contrassegnato come «non è un'autorità di certificazione», può servire solo a identificare un server, la sua chiave privata non può essere esportata e scade dopo 30 giorni. Per creare più avanti un nuovo certificato, per esempio per un nuovo indirizzo, esegua prima la pulizia qui sotto e poi di nuovo la configurazione.

**2. Sul computer su cui gira Axoltek**, copi il file `.cer` dalla cartella Pubblica del computer controllato (per esempio con una chiavetta USB) nella Sua cartella **Download**; il comando qui sotto lo cerca lì, quindi cambi il percorso se lo mette altrove. Faccia doppio clic, verifichi nella scheda **Dettagli** che l'identificazione personale sia quella mostrata dall'ultimo comando e la annoti per la pulizia. Poi lo importi solo per il Suo account utente, in una normale finestra di PowerShell. Windows chiede di confermare:

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

In questo modo il Suo account utente considera attendibile quel solo certificato (`Cert:\CurrentUser\Root`, l'archivio Autorità di certificazione radice attendibili). Windows controlla le connessioni HTTPS con questo archivio; un certificato presente solo in Persone attendibili non basta. Il rischio: un certificato in questo archivio di norma può garantire per altri certificati. Se non è limitato, chiunque ne possieda la chiave privata potrebbe creare certificati che il Suo account considera attendibili per qualsiasi computer o sito web, non solo per quel computer. I comandi di configurazione limitano questo certificato in modo che non possa garantire per altri certificati e che la sua chiave privata non possa lasciare quel computer. Non importi un certificato creato in altro modo, e lo rimuova al termine della valutazione.

**3. In Axoltek, passaggio 2:** digiti il nome account `axoltek-scan` (quando più computer hanno lo stesso nome account e la stessa password) oppure `PC-NAME\axoltek-scan` (un solo computer), poi la password, e prema **Testa su un computer**.

**Account amministratore.** Per impostazione predefinita Windows blocca i diritti di amministratore remoti degli account locali (UAC remoto), quindi un account amministratore locale viene rifiutato con «accesso negato». Non usi nemmeno l'account Administrator predefinito: Windows non gli applica questo blocco, quindi accederebbe con tutti i diritti di amministratore. Usi invece l'account di scansione standard: può leggere quasi tutto, e alcune impostazioni, per esempio la crittografia del disco, possono risultare «non valutate». Disattivare l'UAC remoto (`LocalAccountTokenFilterPolicy`) è una decisione del proprietario: indebolisce la protezione del computer e Axoltek non lo modifica mai.

**Al termine della valutazione** annulli la configurazione. Sul computer controllato i comandi rimuovono solo ciò che la configurazione ha creato: trovano il listener HTTPS e il certificato tramite l'identificazione personale salvata durante la configurazione, quindi gli altri certificati e listener restano intatti. Poi riportano la gestione remota com'era prima. Se prima era disattivata, la disattivano di nuovo: la comunicazione remota di PowerShell viene disattivata, le regole firewall integrate per la gestione remota vengono disattivate e il servizio Gestione remota Windows viene arrestato e riportato al tipo di avvio precedente. Se prima era in uso, la lasciano attiva e ripristinano il listener non crittografato, se c'era. Sul computer su cui gira Axoltek sostituisca `THUMBPRINT` con l'identificazione personale annotata.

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
## Passaggio 2: Dati di accesso per i server Linux

1. Digiti il **Nome utente sui server**.
2. In **Come deve accedere Axoltek?**, scelga una modalità:
   - **Usare il mio agente SSH (consigliato).** La chiave resta nell'agente SSH. Scelga quale
     chiave deve usare l'agente.
   - **Usare un file di chiave.** Scelga una chiave dalla Sua cartella .ssh. Vengono mostrati solo
     il nome e l'impronta della chiave; la chiave privata non viene mai letta dalla pagina né
     inviata altrove.
   - **Creare una chiave di scansione per me.** Veda la sezione successiva.
3. Prema **Aggiorna chiavi e stato dell'agente** se ha appena aggiunto una chiave.
4. Provi un server con **Testa su un computer**. Per farlo, l'identità del server deve essere
   stata prima considerata attendibile (passaggio 3).

![Passaggio 2: opzioni di accesso per Linux](../../../tools/axoltek/tutorial/img/it/cred-step2-linux.png)

<!-- section: step2-create-key -->
## Creare una chiave di scansione

Se non dispone di una chiave, scelga **Creare una chiave di scansione per me** e prema **Crea la chiave di scansione**. Axoltek crea una nuova chiave nella Sua cartella .ssh. Non sovrascrive
mai una chiave esistente.

La pagina mostra quindi:

- la **Chiave pubblica (può essere condivisa)**;
- una **Riga per il file authorized_keys del server (limitata a questo computer)** già pronta.
  Questa riga consente alla chiave di accedere solo dal Suo computer e blocca l'inoltro e le
  funzioni di terminale che non servono a una scansione.

Prema **Copia** e invii la riga all'amministratore del server. L'amministratore la aggiunge come
singola riga al file `.ssh/authorized_keys` nella cartella home dell'account di scansione su ogni
server. Quando conferma, torni qui e prema **Testa su un computer**.

Questa chiave di scansione non ha passphrase, quindi chiunque possa leggere la Sua cartella utente
potrebbe usarla. Tenga il computer bloccato ed elimini la chiave al termine della valutazione.

![Creazione di una chiave di scansione, con la riga per l'amministratore del server](../../../tools/axoltek/tutorial/img/it/cred-step2-create-key.png)

<!-- section: step3-identity -->
## Passaggio 3: Confermare l'identità dei server

Questo passaggio garantisce che Axoltek stia comunicando con il Suo vero server e non con un
impostore.

1. Prema **Verifica i server**. Lasci vuota la casella dell'indirizzo per usare i server trovati
   durante il rilevamento.
2. La tabella mostra ogni server, la sua **Impronta dell'identità** e uno **Stato**:
   - **Nuova**: vista per la prima volta;
   - **Già attendibile**: approvata da Lei in precedenza;
   - **CAMBIATA**: l'identità è diversa da quella che Lei ha approvato (veda più avanti).
3. Se possibile, chieda al Suo amministratore di eseguire questo comando sul server e di
   confrontare l'impronta:

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. Selezioni **Attendibile** per ogni server che riconosce, oppure prema **Considera attendibili tutti** e confermi.
5. Prema **Salva i server attendibili**.

I server che non considera attendibili vengono saltati, e il report lo indica.

![Passaggio 3: la tabella delle identità dei server](../../../tools/axoltek/tutorial/img/it/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## Se l'identità di un server è CAMBIATA

Un server con stato **CAMBIATA** viene bloccato. Axoltek non vi accede. Un'identità cambiata può significare
che il server è stato reinstallato, oppure che qualcuno si sta spacciando per il Suo server.

Chieda prima al Suo amministratore. Solo se conferma che il server è stato reinstallato o che le
sue chiavi sono state rigenerate, prema **Sostituisci l'identità attendibile** e confermi. La
sostituzione viene annotata nel registro delle evidenze.

![Un server la cui identità è CAMBIATA, con il pulsante Sostituisci l'identità attendibile](../../../tools/axoltek/tutorial/img/it/cred-step3-changed.png)

<!-- section: step4-admin -->
## Passaggio 4: Controlli da amministratore (facoltativo)

Alcune impostazioni, come le regole del firewall e le impostazioni SSH effettive, possono essere
lette solo con diritti di amministratore. Questo passaggio è **disattivato per impostazione
predefinita**, e lasciarlo disattivato è sicuro: quelle impostazioni risultano "non valutate" nel
report.

Se attiva **Consentire questi comandi da amministratore di sola lettura (sudo)**, Axoltek chiede a
sudo di eseguire solo i cinque comandi di sola lettura elencati nella pagina, e nient'altro. Il Suo
amministratore deve prima consentirli: prema **Copia** accanto alla riga per l'amministratore e
gliela invii. La riga consente esattamente questi comandi e nulla di più.

![Passaggio 4: i controlli da amministratore facoltativi e il loro elenco di comandi](../../../tools/axoltek/tutorial/img/it/cred-step4-sudo.png)

<!-- section: step5-review -->
## Passaggio 5: Verifica ed esecuzione

Il riepilogo mostra a quali computer accederà Axoltek, in che modo e per quanto tempo è valida
l'autorizzazione. Mostra anche **Dati sulle vulnerabilità su questo computer**: quanto sono recenti
gli elenchi pubblici di correzioni di sicurezza. Se mancano o sono datati, prema **Scarica i dati più recenti sulle vulnerabilità**. Veda [Dati sulle vulnerabilità](vulnerability-content.md).

Quando tutto è corretto, prema **Avvia la valutazione** e confermi. I dati di accesso vengono usati
solo per questa esecuzione e non vengono mai salvati.

![Passaggio 5: il riepilogo, con lo stato dei dati sulle vulnerabilità](../../../tools/axoltek/tutorial/img/it/cred-step5-review.png)

<!-- section: results -->
## Dopo l'esecuzione: Risultati con credenziali

Il pannello **Risultati con credenziali** elenca ogni computer, il modo in cui Axoltek vi ha
avuto accesso, il risultato e **Cosa fare** quando l'accesso non è riuscito. Per esempio:

- "Non è stato possibile raggiungere...": verifichi che il computer sia acceso e che il suo
  firewall consenta la connessione (WinRM per Windows, SSH per Linux).
- "Il computer non ha accettato il nome o la password dell'account di scansione" (Windows) oppure
  "Il server non ha accettato la chiave" (Linux): verifichi il nome dell'account e la password,
  oppure chieda al Suo amministratore di aggiungere la chiave pubblica.
- "L'identità di questo server non è ancora stata approvata...": consideri attendibile il server
  nel passaggio 3, quindi esegua di nuovo.

**Ricontrolla con i dati più recenti sulle vulnerabilità** confronta i risultati salvati con dati
sulle vulnerabilità più recenti senza contattare alcun computer.
[Risoluzione dei problemi](troubleshooting.md) elenca tutti i messaggi.

![Il pannello Risultati con credenziali](../../../tools/axoltek/tutorial/img/it/cred-results.png)

Per i computer Windows che non fanno parte di un dominio può vedere anche:

- «...non considera attendibile il certificato...»: renda attendibile il certificato di quel computer come descritto nel passaggio 2, poi ripeta il test.
- «...non indica l'indirizzo usato...»: digiti l'indirizzo indicato dal certificato, oppure chieda al proprietario un nuovo certificato che lo includa.
- «Il computer ha rifiutato l'accesso (accesso negato)...»: verifichi nome account e password e che l'account faccia parte del gruppo Utenti gestione remota; non usi un account amministratore locale.

<!-- section: privacy -->
## Che cosa viene conservato e che cosa no

- **Conservato** nella cartella dell'incarico: l'elenco del software e degli aggiornamenti
  installati, le impostazioni lette, le identità dei server attendibili e un registro di ogni
  comando eseguito da Axoltek.
- **Mai conservato:** password e chiavi private. Non vengono mai scritte su disco, nei registri o
  nei report e non vengono mai inviate a un servizio di IA.

In alcuni paesi l'elenco del software può costituire un dato personale (per esempio il computer di
un dipendente). Tratti la cartella dell'incarico come riservata.

<!-- section: turn-off -->
## Disattivare la funzione

Deselezioni i tipi di computer nel passaggio 1 (la modifica viene salvata subito). L'esecuzione successiva controlla ogni computer solo dall'esterno. Al termine della
valutazione, chieda al Suo amministratore di rimuovere dai server l'account o la chiave di
scansione.
