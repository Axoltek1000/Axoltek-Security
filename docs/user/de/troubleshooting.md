<!-- translation: lang=de source=docs/user/en/troubleshooting.md source-sha256=d727dd9d2bce status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Fehlerbehebung

[Zurück zum Inhaltsverzeichnis](index.md)

Suchen Sie das Problem, das Sie sehen, und folgen Sie dann den Schritten. Wenn eine Karte eine
Meldung zeigt, die Sie nicht verstehen, drücken Sie zuerst ihre **(i)**-Schaltfläche.

<!-- section: gui-wont-open -->
## Das Fenster öffnet sich nicht

1. Prüfen Sie, ob Python installiert ist: siehe die [Installationsanleitung](install.md).
2. Starten Sie `easy-gui.bat` (Windows) oder `./easy-gui.sh` (macOS und Linux) erneut und lesen Sie
   die Meldung im Konsolenfenster, das sich dabei öffnet.
3. Wenn der Browser eine gesperrte Seite zeigt, wurde der Anmeldelink bereits verwendet oder ist
   älter als 5 Minuten. Drücken Sie im Konsolenfenster die Eingabetaste und öffnen Sie den neuen
   Link, der angezeigt wird.
4. Wenn Windows meldet, dass das Ausführen von Skripts deaktiviert ist, folgen Sie dem Hinweis zu
   Skriptberechtigungen in der Installationsanleitung.
5. Wenn die Konsole meldet, dass Axoltek für diesen Ordner bereits läuft, verwenden Sie das bereits
   geöffnete Fenster, statt eine zweite Instanz zu starten.

### Erweitert: über die Befehlszeile <!-- advanced -->

Um zu sehen, welche Hilfsprogramme fehlen, führen Sie im Axoltek-Ordner Folgendes aus:

```powershell
tools\check-prereqs.ps1
```

<!-- section: cloud-synced -->
## „Auftragsordner wird in die Cloud synchronisiert“

Ihr Ergebnisordner liegt in einem Ordner, den ein Cloud-Dienst wie OneDrive ins Internet kopiert.
Ergebnisse beschreiben Ihr Netzwerk, deshalb hält Axoltek vor dem Lauf an. Drücken Sie **Lokalen
Ordner verwenden (empfohlen)**. Verwenden Sie **Erweitert: mit Begründung übersteuern** nur, wenn
Ihre Organisation die Speicherung von Ergebnissen in diesem Cloud-Dienst genehmigt hat.

<!-- section: stop-flag -->
## Ein Lauf startet nicht: STOP-Flag vorhanden

Nach einem **Notaus** blockiert ein STOP-Flag neue Läufe. Vergewissern Sie sich, dass der vorherige
Lauf wirklich beendet ist, und drücken Sie dann **STOP-Flag löschen** in der Karte **01 ·
Geltungsbereich & Auftrag**.

<!-- section: not-authorized -->
## Ein Lauf startet nicht: Der Geltungsbereich ist nicht autorisiert

Tragen Sie in **01 · Geltungsbereich & Auftrag** die Namen der Organisation und des Genehmigers ein,
setzen Sie das Bestätigungshäkchen und drücken Sie **Autorisierung anwenden**. Wenn sich stattdessen
der **Einrichtungsassistent** öffnet, akzeptieren Sie zuerst die Regeln zur zulässigen Nutzung.

<!-- section: tools-missing -->
## Ein Werkzeug fehlt

Das Laufprotokoll oder die Karte **Auditierte Umgebungsprüfung** meldet, dass ein Programm wie nmap
oder nuclei fehlt. Öffnen Sie die Karte **Sicherheitstools** und drücken Sie daneben
**Installieren**, falls diese Schaltfläche angezeigt wird. Jedes Werkzeug hat eine (i)-Schaltfläche
mit manuellen Schritten für Ihr Betriebssystem.

<!-- section: cred-tier -->
## Die Prüfungen mit Anmeldung zeigen „Verfügbar ab Stufe 2“

Wählen Sie **Stufe 2** in **02 · Ausführungsstufe & Governance**. Prüfungen mit Anmeldung sind in
Stufe 1 nicht verfügbar.

<!-- section: cred-permission -->
## „Bitte beheben Sie zuerst Folgendes:“ beim Speichern des Erlaubnisnachweises

Die Seite („Bitte beheben Sie zuerst Folgendes:“) listet jeden fehlenden Punkt auf, zum
Beispiel den Namen der Person, die die Erlaubnis erteilt hat, die Daten, die Referenz des
unterschriebenen Dokuments oder mindestens eine abgedeckte Adresse. Füllen Sie sie aus und drücken
Sie erneut **Erlaubnisnachweis speichern**. Das Enddatum muss nach
dem Anfangsdatum liegen.

<!-- section: windows-signin -->
## Ein Windows-Computer konnte nicht geprüft werden

Der Bereich **Ergebnisse der Prüfungen mit Anmeldung** zeigt für jeden
Computer eine Meldung und was zu tun ist. Achten Sie auf den Anfang der Meldung:

- Der Computer war über die Windows-Remoteverwaltung (WinRM) nicht erreichbar: Prüfen Sie, ob der
  Computer eingeschaltet ist, ob die Windows-Remoteverwaltung aktiviert ist (Ihre Administration
  kann sie per Gruppenrichtlinie aktivieren) und ob seine Firewall sie zulässt.
- Der Computer hat Namen oder Passwort des Scan-Kontos nicht akzeptiert: Prüfen Sie Namen und
  Passwort des Dienstkontos. Das Konto braucht auf diesem Computer lokale Administratorrechte.
- „Die Anmeldemethode ist nicht zulässig“: Wählen Sie im
  Erlaubnisnachweis HTTPS, Kerberos oder Negotiate als Windows-**Anmeldemethode** (siehe Schritt 1 der Anleitung zu den Prüfungen mit Anmeldung). Axoltek
  verwendet nie unverschlüsselte Verbindungen.
- Windows hat die Verbindung abgelehnt, weil dieser Computer zuerst in die Liste der
  vertrauenswürdigen Hosts (TrustedHosts) aufgenommen werden müsste: Wählen Sie im
  Erlaubnisnachweis HTTPS oder Kerberos als **Anmeldemethode**. Axoltek ändert nie die Liste der
  vertrauenswürdigen Hosts von Windows.
- PowerShell wurde auf diesem Scan-Computer nicht gefunden: Installieren Sie PowerShell 7 auf dem
  Computer, auf dem Axoltek läuft, und versuchen Sie es erneut. Windows enthält normalerweise bereits
  Windows PowerShell; unter Windows bedeutet dies also meist, dass es entfernt oder blockiert wurde.
- „Der Computer hat zu lange für eine Antwort gebraucht“:
  Der Computer ist möglicherweise ausgelastet. Versuchen Sie es später erneut oder verwenden Sie
  **An einem Computer testen**.

<!-- section: linux-signin -->
## Ein Linux-Server konnte nicht geprüft werden

Der Bereich **Ergebnisse der Prüfungen mit Anmeldung** zeigt für jeden Server eine Meldung. Achten Sie auf den Anfang
der Meldung:

- Der Server war über den SSH-Port nicht erreichbar: Prüfen Sie, ob der Server eingeschaltet ist und
  ob SSH (Port 22) für Ihren Computer offen ist.
- „Der Server hat den Schlüssel nicht akzeptiert“: Bitten Sie
  Ihre Administration, den öffentlichen Schlüssel aus Schritt 2 in die Datei `authorized_keys` des
  Scan-Kontos einzutragen, und prüfen Sie den Benutzernamen.
- Wenn Sie den SSH-Agenten gewählt haben, prüfen Sie, ob der Schlüssel ihm hinzugefügt wurde:

  ```
  ssh-add -l
  ```

- Der OpenSSH-Client fehlt auf diesem Computer: Installieren Sie den OpenSSH-Client auf Ihrem
  Computer (Windows: Einstellungen, System, Optionale Features).
- Die Identität dieses Servers wurde noch nicht genehmigt: Vertrauen Sie dem Server in Schritt 3 der
  Prüfungen mit Anmeldung und starten Sie dann erneut.
- „Der Server hat zu lange für eine Antwort gebraucht“: Der
  Server ist möglicherweise ausgelastet oder langsam. Versuchen Sie es später erneut.

<!-- section: identity-changed -->
## Die Identität eines Servers hat sich geändert (GEÄNDERT)

Ersetzen Sie die Identität nur, wenn Ihre Administration bestätigt, dass der Server neu aufgesetzt
oder mit neuen Schlüsseln versehen wurde. Eine geänderte Identität kann auch bedeuten, dass sich
jemand als Ihr Server ausgibt. Wenn Ihre Administration es bestätigt, verwenden Sie **Vertrauenswürdige Identität ersetzen** in Schritt 3.

<!-- section: sudo -->
## Administratorprüfungen zeigen „nicht bewertet“

Das ist zu erwarten, wenn die Administratorprüfungen in Schritt 4 ausgeschaltet sind. Wenn sie eingeschaltet sind und trotzdem fehlschlagen,
bitten Sie Ihre Administration, genau die in Schritt 4 angezeigte Zeile hinzuzufügen, oder schalten
Sie die Administratorprüfungen aus.

<!-- section: vulndata -->
## Schwachstellendaten fehlen oder sind veraltet

Drücken Sie **Neueste Schwachstellendaten herunterladen**
in Schritt 5 der Prüfungen mit Anmeldung. Wenn der Download fehlschlägt, prüfen Sie Ihre
Internetverbindung oder bitten Sie Ihre IT-Administration, die Downloadquellen freizugeben, die in
der [Installationsanleitung](install.md) aufgeführt sind. Solange die Daten nicht heruntergeladen
sind, können fehlende Updates nicht bestätigt werden, und der Bericht sagt das.

<!-- section: frameworks-empty -->
## Die Liste der Rahmenwerke ist leer

Drücken Sie **Liste neu laden** in **Rahmenwerke im Bericht**. Wenn sie leer bleibt, starten Sie das Axoltek-Fenster neu.

<!-- section: pack -->
## Das Nachweispaket kann nicht erstellt werden

- Führen Sie zuerst eine Bewertung durch. Das Paket wird aus einem vorhandenen Bericht erstellt.
- Wenn Sie **Paket mit meinem Betreiberschlüssel signieren**
  angekreuzt haben, prüfen Sie die Passphrase.
- Das Paket wird in den Ordner `report` des Auftrags geschrieben. Prüfen Sie, ob genügend freier
  Speicherplatz vorhanden ist.

<!-- section: language -->
## Manche Texte sind noch auf Englisch

Die Übersetzungen sind maschinelle Übersetzungen, die noch von Muttersprachlern geprüft werden, und
neue Funktionen können englischen Text zeigen, bis ihre Übersetzung hinzugefügt ist. Die Details der
Befunde in Berichten (Titel, Beschreibungen und Schritte zur Behebung) werden absichtlich auf
Englisch angezeigt, damit jeder Bericht und jede Zielgruppenversion denselben Wortlaut verwendet.
Der englische Text ist maßgeblich.

<!-- section: getting-help -->
## Weitere Hilfe

- Lesen Sie die (i)-Schaltfläche der Karte, die Sie gerade verwenden.
- Der [Schnellstart](quickstart.md) erklärt dieselben Schritte für die Befehlszeile.
- Um ein Sicherheitsproblem in Axoltek selbst zu melden, folgen Sie der
  [Sicherheitsrichtlinie](../../../SECURITY.md).
