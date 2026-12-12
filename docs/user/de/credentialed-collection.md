<!-- translation: lang=de source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# In Ihre Computer hineinschauen (Prüfungen mit Anmeldung)

[Zurück zum Inhaltsverzeichnis](index.md)

*Bildschirmfotos werden gerade ergänzt. Bis dahin werden die Bilder auf dieser Seite möglicherweise nicht angezeigt.*

<!-- section: what-it-is -->
## Was dies bewirkt

Ein normaler Scan betrachtet Ihre Computer von außen. Er kann nur vermuten, welche Updates fehlen,
und zwar anhand der Versionsnummern, die Programme Besuchern zeigen. Diese Vermutungen sind im
Bericht als **Potenziell** gekennzeichnet.

Bei einer Prüfung mit Anmeldung meldet sich Axoltek mit einem Konto, das Sie bereitstellen, an
einem Computer an und liest:

- welche Updates und Programme installiert sind;
- Sicherheitseinstellungen wie Virenschutz, Festplattenverschlüsselung, Firewall und Remotedesktop.

Der Bericht kann dann mit Sicherheit sagen, welche Korrekturen fehlen (**Bestätigt**) und
welche früheren Vermutungen falsch waren (**Ausgeschlossen**). Axoltek ändert niemals
etwas an den Computern, an denen es sich anmeldet. Jeder Befehl, den es ausführt, wird im
Nachweisprotokoll aufgeführt.

<!-- section: before-you-start -->
## Bevor Sie beginnen

Sie benötigen:

- **Schriftliche Erlaubnis** des Eigentümers der Computer. Axoltek weigert sich, sich an einem
  Computer anzumelden, den Ihr Erlaubnisnachweis nicht abdeckt.
- **Stufe 2.** Wählen Sie Stufe 2 in der Karte **02 · Ausführungsstufe & Governance**. Bei Stufe 1
  zeigt die Karte „Verfügbar ab Stufe 2“.
- **Für Windows-Computer:** Die Windows-Remoteverwaltung (WinRM) muss eingeschaltet sein, am besten
  mit einer verschlüsselten HTTPS-Verbindung. Ihre IT-Administration kann das per Gruppenrichtlinie
  einrichten. Außerdem benötigen Sie ein eigenes Scan-Konto mit lokalen Administratorrechten nur auf
  diesen Computern, kein Domänenadministrator-Konto.
- **Für Linux- oder Unix-Server:** den OpenSSH-Client auf dem Computer, auf dem Axoltek läuft, und
  auf jedem Server ein Scan-Konto, das die Anmeldung mit einem Schlüssel akzeptiert. Für Linux werden
  keine Passwörter verwendet.

Die [Installationsanleitung](install.md) enthält die technischen Details für Ihre IT-Administration.

Öffnen Sie die Karte **Ihre Computer von innen prüfen (Prüfungen mit Anmeldung)**. Fünf Registerkarten führen Sie durch die Schritte: **1 Erlaubnis**,
**2 Anmeldedaten**, **3 Serveridentität**, **4 Administratorprüfungen** und **5 Prüfen & ausführen**.

![Die Karte für Prüfungen mit Anmeldung mit ihren fünf Registerkarten](../../../tools/axoltek/tutorial/img/de/cred-overview.png)

**Windows-Computer ohne Domäne** (zu Hause oder in einem kleinen Büro) können ebenfalls geprüft werden, über eine verschlüsselte HTTPS-Verbindung und mit einem lokalen Konto auf jedem Computer. Schritt 2 erklärt, wie.

<!-- section: step1-permission -->
## Schritt 1: Festlegen, an welchen Computern eine Anmeldung erlaubt ist

1. Kreuzen Sie **Windows-Computer**, **Linux-/Unix-Server** oder beides an. Kreuzen Sie nur an, was der Eigentümer schriftlich erlaubt hat.
2. Ihre Häkchen werden gespeichert, sobald Sie sie ändern. Die Kennzeichnung oben auf der Karte wird grün, wenn der gespeicherte Erlaubnisnachweis jeden markierten Computertyp abdeckt; ein gelber Hinweis zeigt, wenn Häkchen und Nachweis nicht übereinstimmen.

![Schritt 1: Windows-Computer und Linux-Server auswählen](../../../tools/axoltek/tutorial/img/de/cred-step1-permission.png)

<!-- section: step1-record -->
## Schritt 1 (Fortsetzung): Die schriftliche Erlaubnis festhalten

Unter den Kontrollkästchen befindet sich **Schriftliche Erlaubnis (Autorisierungsnachweis)**. Axoltek entscheidet damit, an welchen Computern es sich anmelden
darf und wie lange.

1. Drücken Sie **Erlaubnisvorlage öffnen (lassen Sie sie von Ihrem Rechtsbeistand prüfen)**.
   Füllen Sie die Vorlage aus, lassen Sie sie unterschreiben und bewahren Sie
   das unterschriebene Exemplar auf.
2. Geben Sie Namen, Berufsbezeichnung und Organisation der Person ein, die die Erlaubnis erteilt hat.
3. Wählen Sie unter **Die Erlaubnis wurde erteilt als** entweder **Eigentümer dieser Computer** oder **Eine Person, die der Eigentümer damit beauftragt hat (delegiert)**. Geben Sie bei einer Beauftragung auch deren
   Referenz an, zum Beispiel eine Vertragsnummer.
4. Geben Sie **Referenz des unterzeichneten Dokuments** und **Datum der Unterzeichnung** ein.
5. Wählen Sie das unterschriebene Dokument mit **Wählen Sie das unterzeichnete Dokument, um seinen Fingerabdruck zu berechnen** aus. Die Datei bleibt auf Ihrem Computer: Die Seite berechnet nur ihren
   SHA-256-Fingerabdruck, damit jede spätere Änderung am Dokument erkannt werden kann.
6. Legen Sie fest, wann die Erlaubnis beginnt und endet. Außerhalb dieser Daten meldet sich Axoltek
   nicht an.
7. Führen Sie die abgedeckten Windows-Computer und Linux-Server auf, eine Adresse oder einen Bereich
   pro Zeile, zum Beispiel `192.0.2.10` oder `192.0.2.0/24`. Geben Sie den Namen des Scan-Kontos ein,
   niemals ein Passwort. Wählen Sie für Windows-Computer außerdem die **Anmeldemethode**: **Verschlüsseltes HTTPS (empfohlen)** oder, wenn
   die Computer zu einer Windows-Domäne gehören, **Kerberos (Windows-Domäne)** oder **Negotiate (Windows-Domäne)**.
8. Wenn einige Computer von jemand anderem betreut werden, etwa von einem IT-Dienstleister oder
   einem Cloud-Unternehmen, drücken Sie **Ein von jemand anderem betriebenes System hinzufügen** und halten Sie auch
   dessen Einwilligung fest.
9. Geben Sie Ihren Namen unter **Erfasst von (Ihr Name)** ein und drücken Sie **Erlaubnisnachweis speichern**.

Wenn etwas fehlt, listet die Seite auf, was Sie zuerst beheben müssen.

![Das Formular für die schriftliche Erlaubnis](../../../tools/axoltek/tutorial/img/de/cred-step1-record.png)

<!-- section: step2-windows -->
## Schritt 2: Anmeldedaten für Windows-Computer

Wählen Sie zuerst **Diese Computer sind Mitglied einer Windows-Domäne** oder **Diese Computer sind in keiner Domäne (Zuhause / kleines Büro)**. Ihre Auswahl wird sofort gespeichert. Die folgenden Schritte gelten für eine Domäne; für Computer ohne Domäne siehe den nächsten Abschnitt.

1. Geben Sie **Name der Windows-Domäne** (der vollständige Name mit Punkten, zum Beispiel corp.example.com), das **Dienstkonto** und das **Dienstkonto-Passwort** ein.
2. Öffnen Sie **Was ausgelesen wird**, um genau zu sehen, was Axoltek liest: die
   Windows-Version und die Updates, die Liste der installierten Programme und
   Sicherheitseinstellungen.
3. Optional, aber empfohlen: Geben Sie die Adresse eines Computers ein und drücken Sie **An einem Computer testen**. Damit wird eine einzige reine Leseprüfung nur auf
   diesem Computer ausgeführt.

Das Passwort wird nur für diesen Lauf verwendet. Es wird nie gespeichert, nie in ein Protokoll
geschrieben und nie an einen KI-Dienst gesendet. Aus Sicherheitsgründen wird das Passwortfeld nach
einem Test geleert; geben Sie es also erneut ein, bevor Sie die Bewertung starten.

![Schritt 2: Windows-Anmeldedaten](../../../tools/axoltek/tutorial/img/de/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## Windows-Computer ohne Domäne <!-- gui-generated -->

Wählen Sie **Diese Computer sind in keiner Domäne (Zuhause / kleines Büro)** für Windows-Computer, die in einer Arbeitsgruppe statt in einer Domäne sind. Zum Prüfen öffnen Sie auf dem Computer **Einstellungen > System > Info** und wählen **Domäne oder Arbeitsgruppe**. Das Fenster, das sich öffnet, zeigt entweder **Arbeitsgruppe:** (oft `WORKGROUP`), dann ist der Computer in keiner Domäne, oder **Domäne:**. Axoltek meldet sich dann so an:

- mit einem eigenen Standardkonto, das auf jedem Computer vorhanden ist (ein lokales Konto in der Gruppe Remoteverwaltungsbenutzer), nie mit Ihrem eigenen Konto;
- nur über verschlüsseltes HTTPS (Port `5986`). Wählen Sie im Erlaubnisnachweis (Schritt 1) als **Anmeldemethode** die Option **Verschlüsseltes HTTPS (empfohlen)**;
- mit Prüfung jedes Zertifikats. Axoltek schaltet Zertifikatsprüfungen nie ab, ändert nie die Liste der vertrauenswürdigen Hosts (`TrustedHosts`) und ändert auf keinem Computer Einstellungen.

Das Axoltek-Fenster zeigt diesen Teil der Anleitung ebenfalls: Öffnen Sie in Schritt 2 **So vertraut dieser Computer dem Zertifikat eines Computers** und drücken Sie **Befehle für Einrichtung und Aufräumen anzeigen**. Darunter füllt **Befehle erstellen** die Adresse und den Namen eines Computers für Sie aus, sodass Sie jeden Block ohne Änderungen kopieren können.

**1. Auf jedem zu prüfenden Computer** führen Sie diese Befehle einmal aus, in einer PowerShell, die mit **Als Administrator ausführen** geöffnet wurde. Ersetzen Sie `192.0.2.14` durch die Adresse dieses Computers, `192.0.2.50` durch die Adresse des Computers, auf dem Axoltek läuft, und `PC-NAME` durch den Namen dieses Computers. Fügen Sie dann den ganzen Block auf einmal ein (Strg+V) und drücken Sie die Eingabetaste. Das Zertifikat muss die Adresse nennen, die Sie in Axoltek eingeben. Die Befehle speichern zuerst, wie die Remoteverwaltung jetzt eingestellt ist (in der Datei `axoltek-winrm-before.xml` im Ordner ProgramData), damit das Aufräumen sie wiederherstellen kann. Sie stellen außerdem die Windows-Einstellung für Remote-UAC wieder her, weil das Einschalten der Remoteverwaltung sie ändern kann. Wird die Remoteverwaltung auf diesem Computer bereits genutzt, zum Beispiel von einem anderen Verwaltungsprogramm, fragen Sie vorher, wer sie eingerichtet hat: Die Einrichtung ersetzt einen vorhandenen HTTPS-Listener und entfernt den unverschlüsselten.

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

`-SkipNetworkProfileCheck` erlaubt das Einschalten der Remoteverwaltung auch dann, wenn Windows das Netzwerk als öffentlich einstuft. In einem öffentlichen Netzwerk öffnet Windows dann seine eingebaute Firewallregel für die Remoteverwaltung (unverschlüsselt, Port `5985`) für die anderen Computer im selben lokalen Netzwerk. Die Befehle entfernen den unverschlüsselten Listener und schalten diese eingebauten Regeln sofort wieder ab (außer sie waren schon vorher an), sodass nur Port `5986` für den Computer offen bleibt, auf dem Axoltek läuft.

Das Zertifikat ist absichtlich eingeschränkt: Es ist als „keine Zertifizierungsstelle“ gekennzeichnet, kann nur einen Server ausweisen, sein privater Schlüssel kann nicht exportiert werden, und es läuft nach 30 Tagen ab. Um später ein neues Zertifikat zu erstellen, zum Beispiel für eine neue Adresse, führen Sie zuerst das Aufräumen unten und dann die Einrichtung erneut aus.

**2. Auf dem Computer, auf dem Axoltek läuft**, kopieren Sie die `.cer`-Datei aus dem Ordner „Öffentlich“ des geprüften Computers (zum Beispiel mit einem USB-Stick) in Ihren Ordner **Downloads**; der Befehl unten sucht sie dort, ändern Sie also den Pfad, wenn Sie sie woanders ablegen. Doppelklicken Sie darauf, prüfen Sie auf der Registerkarte **Details**, dass der Fingerabdruck dem entspricht, den der letzte Befehl ausgegeben hat, und notieren Sie den Fingerabdruck für das Aufräumen. Importieren Sie sie dann nur für Ihr eigenes Benutzerkonto, in einem normalen PowerShell-Fenster. Windows bittet um Bestätigung:

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

Damit vertraut Ihr Benutzerkonto genau diesem einen Zertifikat (`Cert:\CurrentUser\Root`, der Speicher „Vertrauenswürdige Stammzertifizierungsstellen“). Windows prüft HTTPS-Verbindungen gegen diesen Speicher; ein Zertifikat, das nur unter „Vertrauenswürdige Personen“ liegt, reicht nicht. Das Risiko: Ein Zertifikat in diesem Speicher kann normalerweise für andere Zertifikate bürgen. Ist es nicht eingeschränkt, könnte jeder, der seinen privaten Schlüssel besitzt, Zertifikate erstellen, denen Ihr Konto für beliebige Computer oder Websites vertraut, nicht nur für diesen einen Computer. Die Einrichtungsbefehle schränken dieses Zertifikat so ein, dass es nicht für andere Zertifikate bürgen kann und sein privater Schlüssel diesen Computer nicht verlassen kann. Importieren Sie kein Zertifikat, das auf andere Weise erstellt wurde, und entfernen Sie es nach der Bewertung.

**3. In Axoltek, Schritt 2:** Geben Sie den Kontonamen `axoltek-scan` ein (wenn mehrere Computer denselben Kontonamen und dasselbe Passwort haben) oder `PC-NAME\axoltek-scan` (ein Computer), dann das Passwort, und drücken Sie **An einem Computer testen**.

**Administratorkonten.** Standardmäßig sperrt Windows die Administratorrechte lokaler Konten bei Remote-Anmeldungen (Remote-UAC), daher wird ein lokales Administratorkonto mit „Zugriff verweigert“ abgelehnt. Verwenden Sie auch nicht das integrierte Administratorkonto: Für dieses Konto gilt die Sperre nicht, es würde sich also mit vollen Administratorrechten anmelden. Verwenden Sie stattdessen das Standard-Scankonto: Es kann das meiste lesen, und einige Einstellungen, zum Beispiel die Datenträgerverschlüsselung, erscheinen dann als „nicht bewertet“. Remote-UAC abzuschalten (`LocalAccountTokenFilterPolicy`) ist eine Entscheidung des Eigentümers: Es schwächt den Schutz des Computers, und Axoltek ändert es nie.

**Nach der Bewertung** machen Sie die Einrichtung rückgängig. Auf dem geprüften Computer entfernen die Befehle nur, was die Einrichtung erstellt hat: Sie finden den HTTPS-Listener und das Zertifikat über den bei der Einrichtung gespeicherten Fingerabdruck, andere Zertifikate und Listener bleiben also unberührt. Danach stellen sie die Remoteverwaltung wieder so ein wie vorher. War sie vorher aus, schalten sie sie wieder ab: PowerShell-Remoting wird abgeschaltet, die eingebauten Firewallregeln für die Remoteverwaltung werden abgeschaltet, und der Dienst Windows-Remoteverwaltung wird beendet und auf seinen früheren Starttyp zurückgesetzt. Wurde sie vorher genutzt, bleibt sie an, und der unverschlüsselte Listener wird wiederhergestellt, falls es einen gab. Ersetzen Sie auf dem Computer, auf dem Axoltek läuft, `THUMBPRINT` durch den notierten Fingerabdruck.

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
## Schritt 2: Anmeldedaten für Linux-Server

1. Füllen Sie das Feld **Benutzername auf den Servern** aus.
2. Wählen Sie unter **Wie soll sich Axoltek anmelden?** einen Weg:
   - **Meinen SSH-Agent verwenden (empfohlen).** Ihr Schlüssel
     bleibt im SSH-Agenten. Wählen Sie, welchen Schlüssel der Agent verwenden soll.
   - **Eine Schlüsseldatei verwenden.** Wählen Sie einen Schlüssel aus Ihrem
     .ssh-Ordner. Angezeigt werden nur der Name und der Fingerabdruck des Schlüssels; der private
     Schlüssel wird von der Seite nie gelesen und nirgendwohin gesendet.
   - **Einen Scan-Schlüssel für mich erstellen.** Siehe den nächsten
     Abschnitt.
3. Drücken Sie **Schlüssel und Agent-Status aktualisieren**, wenn
   Sie gerade einen Schlüssel hinzugefügt haben.
4. Testen Sie einen Server mit **An einem Computer testen**. Dazu muss die Identität des Servers zuerst
   als vertrauenswürdig gelten (Schritt 3).

![Schritt 2: Anmeldeoptionen für Linux](../../../tools/axoltek/tutorial/img/de/cred-step2-linux.png)

<!-- section: step2-create-key -->
## Einen Scan-Schlüssel erstellen

Wenn Sie keinen Schlüssel haben, wählen Sie **Einen Scan-Schlüssel für mich erstellen** und drücken Sie
**Scan-Schlüssel erstellen**. Axoltek erstellt einen neuen Schlüssel in
Ihrem .ssh-Ordner. Ein vorhandener Schlüssel wird nie überschrieben.

Die Seite zeigt dann:

- das Feld **Öffentlicher Schlüssel (kann bedenkenlos weitergegeben werden)**;
- eine fertige **Zeile für die Datei authorized_keys des Servers (auf diesen Computer beschränkt)**. Diese Zeile erlaubt dem Schlüssel die Anmeldung nur von Ihrem Computer aus und
  sperrt Weiterleitungen und Terminalfunktionen, die ein Scan nicht braucht.

Drücken Sie **Kopieren** und senden Sie die Zeile an Ihre Serveradministration. Dort wird sie
als eine Zeile in die Datei `.ssh/authorized_keys` im Home-Ordner des Scan-Kontos auf jedem Server
eingetragen. Sobald das bestätigt ist, kommen Sie zurück und drücken **An einem Computer testen**.

Dieser Scan-Schlüssel hat keine Passphrase; jeder, der Ihren Benutzerordner lesen kann, könnte ihn
also verwenden. Halten Sie Ihren Computer gesperrt und löschen Sie den Schlüssel, wenn die Bewertung
abgeschlossen ist.

![Einen Scan-Schlüssel erstellen, mit der Zeile für die Serveradministration](../../../tools/axoltek/tutorial/img/de/cred-step2-create-key.png)

<!-- section: step3-identity -->
## Schritt 3: Die Identität Ihrer Server bestätigen

Dieser Schritt stellt sicher, dass Axoltek mit Ihrem echten Server spricht und nicht mit einem
Betrüger.

1. Drücken Sie **Server prüfen**. Lassen Sie das Adressfeld leer, um die bei der
   Erkennung gefundenen Server zu verwenden.
2. Die Tabelle zeigt jeden Server, seinen **Fingerabdruck der Identität** und
   einen **Status**:
   - **Neu**: zum ersten Mal gesehen;
   - **Bereits vertrauenswürdig**: Sie haben ihn schon früher genehmigt;
   - **GEÄNDERT**: Die Identität unterscheidet sich von der, die Sie genehmigt haben
     (siehe unten).
3. Bitten Sie nach Möglichkeit Ihre Administration, diesen Befehl auf dem Server auszuführen, und
   vergleichen Sie den Fingerabdruck:

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. Kreuzen Sie **Vertrauen** für jeden Server an, den Sie wiedererkennen, oder drücken Sie
   **Allen neuen Servern vertrauen** und bestätigen Sie.
5. Drücken Sie **Vertrauenswürdige Server speichern**.

Server, denen Sie nicht vertrauen, werden übersprungen, und der Bericht vermerkt das.

![Schritt 3: die Tabelle der Server-Identitäten](../../../tools/axoltek/tutorial/img/de/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## Wenn sich die Identität eines Servers geändert hat (GEÄNDERT)

Ein Server mit **GEÄNDERT** wird blockiert. Axoltek meldet sich nicht an ihm an. Eine geänderte
Identität kann bedeuten, dass der Server neu aufgesetzt wurde, oder dass sich jemand als Ihr Server
ausgibt.

Fragen Sie zuerst Ihre Administration. Nur wenn diese bestätigt, dass der Server neu aufgesetzt oder
mit neuen Schlüsseln versehen wurde, drücken Sie **Vertrauenswürdige Identität ersetzen** und bestätigen. Die Ersetzung wird im Nachweisprotokoll festgehalten.

![Ein Server mit geänderter Identität (GEÄNDERT) und der Schaltfläche Vertrauenswürdige Identität ersetzen](../../../tools/axoltek/tutorial/img/de/cred-step3-changed.png)

<!-- section: step4-admin -->
## Schritt 4: Administratorprüfungen (optional)

Einige Einstellungen, etwa Firewall-Regeln und die tatsächlich wirksamen SSH-Einstellungen, lassen
sich nur mit Administratorrechten lesen. Dieser Schritt ist **standardmäßig ausgeschaltet**, und es
ist sicher, ihn ausgeschaltet zu lassen: Diese Einstellungen erscheinen im Bericht dann als „nicht
bewertet“.

Wenn Sie **Diese reinen Lesebefehle mit Administratorrechten erlauben (sudo)** einschalten, bittet Axoltek sudo, nur die fünf auf der Seite
aufgeführten reinen Lesebefehle auszuführen, und sonst nichts. Ihre Administration muss sie
zuerst erlauben: Drücken Sie **Kopieren** neben der Zeile für Ihre Administration und senden Sie sie
dorthin. Sie erlaubt genau diese Befehle und nicht mehr.

![Schritt 4: die optionalen Administratorprüfungen und ihre Befehlsliste](../../../tools/axoltek/tutorial/img/de/cred-step4-sudo.png)

<!-- section: step5-review -->
## Schritt 5: Prüfen und starten

Die Übersicht zeigt, an welchen Computern sich Axoltek wie anmelden wird und wie lange die Erlaubnis
gilt. Sie zeigt außerdem **Schwachstellendaten auf diesem Computer**: wie aktuell die öffentlichen Listen mit Sicherheitskorrekturen sind. Wenn sie fehlen oder
veraltet sind, drücken Sie **Neueste Schwachstellendaten herunterladen**. Siehe [Schwachstellendaten](vulnerability-content.md).

Wenn alles stimmt, drücken Sie **Bewertung starten** und bestätigen Sie. Anmeldedaten werden nur für diesen
Lauf verwendet und nie gespeichert.

![Schritt 5: die Übersicht mit dem Status der Schwachstellendaten](../../../tools/axoltek/tutorial/img/de/cred-step5-review.png)

<!-- section: results -->
## Nach dem Lauf: Ergebnisse der Prüfungen mit Anmeldung

Der Bereich **Ergebnisse der Prüfungen mit Anmeldung** listet jeden Computer
auf, wie sich Axoltek angemeldet hat, das Ergebnis und **Was zu tun ist**, wenn die
Anmeldung nicht funktioniert hat. Zum Beispiel:

- „Der Computer war über Windows-Remoteverwaltung (WinRM) nicht erreichbar“ oder „Der Server war über
  den SSH-Port nicht erreichbar“: Prüfen Sie, ob der Computer eingeschaltet ist und
  ob seine Firewall die Verbindung zulässt (WinRM für Windows, SSH für Linux).
- Eine Meldung, dass der Computer den Namen oder das Passwort des Scan-Kontos nicht akzeptiert hat
  (Windows), oder „Der Server hat den Schlüssel nicht akzeptiert“ (Linux): Prüfen Sie Kontoname und Passwort oder bitten Sie Ihre Administration, den öffentlichen
  Schlüssel hinzuzufügen.
- Eine Meldung, dass die Identität dieses Servers noch nicht genehmigt wurde: Vertrauen Sie dem
  Server in Schritt 3 und starten Sie dann erneut.

**Mit den neuesten Schwachstellendaten erneut prüfen**
vergleicht die gespeicherten Ergebnisse mit neueren Schwachstellendaten, ohne einen Computer zu
kontaktieren. Die [Fehlerbehebung](troubleshooting.md) listet alle Meldungen auf.

![Der Bereich Ergebnisse der Prüfungen mit Anmeldung](../../../tools/axoltek/tutorial/img/de/cred-results.png)

Bei Windows-Computern ohne Domäne sehen Sie vielleicht auch:

- „...vertraut dem Zertifikat ... nicht...“: Vertrauen Sie dem Zertifikat dieses Computers wie in Schritt 2 beschrieben und testen Sie erneut.
- „...nennt die verwendete Adresse nicht...“: Geben Sie die Adresse ein, die das Zertifikat nennt, oder bitten Sie den Eigentümer um ein neues Zertifikat, das sie enthält.
- „Der Computer hat die Anmeldung abgelehnt (Zugriff verweigert)...“: Prüfen Sie Kontoname und Passwort und ob das Konto in der Gruppe Remoteverwaltungsbenutzer ist; verwenden Sie kein lokales Administratorkonto.

<!-- section: privacy -->
## Was gespeichert wird und was nicht

- **Gespeichert** im Auftragsordner: die Liste der installierten Software und Updates, die
  gelesenen Einstellungen, die vertrauenswürdigen Server-Identitäten und ein Protokoll jedes
  Befehls, den Axoltek ausgeführt hat.
- **Nie gespeichert:** Passwörter und private Schlüssel. Sie werden nie auf die Festplatte, in
  Protokolle oder Berichte geschrieben und nie an einen KI-Dienst gesendet.

Die Softwareliste kann in manchen Ländern ein personenbezogenes Datum sein (zum Beispiel beim
Computer eines Mitarbeiters). Behandeln Sie den Auftragsordner als vertraulich.

<!-- section: turn-off -->
## Ausschalten

Entfernen Sie in Schritt 1 die Häkchen bei den Computertypen (die Änderung wird sofort gespeichert).
Der nächste Lauf prüft jeden Computer nur von
außen. Bitten Sie Ihre Administration, das Scan-Konto oder den Schlüssel von den Servern zu
entfernen, wenn die Bewertung beendet ist.
