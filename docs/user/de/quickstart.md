<!-- translation: lang=de source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Schnellstart — Ihre erste Bewertung

Von null bis zum ersten Bericht. Dies ist der geführte Weg; das [ausführliche Handbuch](../../GUIDE.md) ist die
vollständige Referenz, und leicht verständliche Benutzerhandbücher finden Sie unter [`docs/user/`](../README.md). **Führen Sie keinen aktiven Schritt ohne Autorisierung aus** — Schritt 3 ist die
Schranke, die das durchsetzt.

Für die normale Nutzung brauchen Sie keine Konsole, keine Dateien und keine Befehle. Doppelklicken Sie auf `easy-gui.bat` (Windows) oder starten Sie `./easy-gui.sh` (macOS, Linux): Freigaben, Ziele, das Testfenster und die Bestätigungen für Stufe 3 geben Sie alle in der App ein. Die App öffnet sich über einen privaten Anmeldelink (`http://127.0.0.1:PORT/?auth=...`), der einmal gilt und nach 5 Minuten abläuft; um sich erneut anzumelden (der Browser wurde geschlossen oder der Link wurde benutzt oder ist abgelaufen), doppelklicken Sie erneut auf `easy-gui.bat` (oder starten Sie `./easy-gui.sh`): Die App öffnet sich angemeldet in Ihrem Browser. Die nummerierten Abschnitte unten mit der Kennzeichnung „Erweitert“ sind der Konsolenweg für Personen, die Axoltek per Skript steuern.

**Bevor Sie beginnen: Wo die Daten liegen werden.** Auftragsdaten (Scans, Nachweise, Berichte)
werden in den Auftragsordner geschrieben. Wenn dieses Repository in OneDrive liegt (einschließlich
der Windows-Funktion „Known Folder Move“ für Documents/Desktop), in Dropbox, iCloud Drive oder
Google Drive, verwendet die GUI stattdessen einen privaten lokalen Ordner
(`%LOCALAPPDATA%\Axoltek\engagements\...` unter Windows,
`~/Library/Application Support/Axoltek/engagements/...` unter macOS,
`~/.local/share/axoltek/engagements/...` unter Linux) und zeigt ihn als *Lokal: ...* in
**Ziel-Auftragsordner** an. Wenn ein Lauf mit *Auftragsordner wird in die Cloud
synchronisiert* blockiert wird, drücken Sie **Lokalen Ordner verwenden** (ein Klick) oder übersteuern
Sie, nur wenn der Vertrag diese Cloud erlaubt, mit einer festgehaltenen Begründung. Siehe
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md).

**Scan-Werkzeuge aus der GUI installieren.** Die Karte **Sicherheitstools** zeigt **Installieren**
nur an, wenn dieser Computer das Werkzeug wirklich installieren kann (zum Beispiel über winget oder,
wenn für das Werkzeug in `tools/tools.json` eines festgelegt ist, über ein prüfsummengeprüftes
offizielles Release, das gegenüber Scoop bevorzugt wird); Fortschritt, Ergebnis und ein Protokoll
erscheinen unter dem Werkzeug, und nach Abschluss wird das Werkzeug erneut erkannt. Jedes Werkzeug
hat eine **i**-Schaltfläche mit Schritten zum Kopieren und Einfügen für Ihr Betriebssystem, der
offiziellen Quelle, der Lizenz des Werkzeugs und einer Sicherheits-Checkliste für die Lieferkette.
Axoltek installiert niemals einen Paketmanager für Sie. Release-Binärdateien landen in
`~/.axoltek-tools/bin`, das die Axoltek-eigenen Skripte ihrem PATH hinzufügen; fügen Sie es Ihrem
eigenen PATH hinzu, wenn Sie diese Werkzeuge in einem Terminal ausführen möchten. Jeder Eintrag für
winget, pipx/pip, PowerShell Gallery, Go, git und offizielle Downloads ist auf eine geprüfte Version
festgelegt, sodass keine Installation eine zusätzliche Bestätigung für „nicht festgelegte“ Versionen
verlangt (apt, snap, brew, Chocolatey und Scoop installieren die Version, die ihr Kanal anbietet).
Unter Windows wird **Nmap** über sein offizielles, signaturgeprüftes Installationsprogramm
installiert: Dessen Fenster braucht Ihre Klicks und eine Administratorgenehmigung (lassen Sie Npcap
angekreuzt), und **ZAP** (winget) verlangt ebenfalls eine Administratorgenehmigung; die GUI warnt
Sie vor beiden. Release-Downloads mit einem Klick gibt es **nur unter Windows**: Unter macOS und
Linux weist die Karte darauf hin, **Installieren** verwendet Homebrew, apt, snap, pipx oder Go, und
die **i**-Schaltfläche zeigt Download-Schritte mit Prüfsummenkontrolle (siehe `INSTALL.md`). Unter
Linux werden Nikto und testssl.sh zuerst aus ihrem festgelegten git-Tag installiert (mit einem
Starter in `~/.axoltek-tools/bin`); apt ist nur die Ausweichlösung, wenn git nicht verfügbar ist.
Lynis wird unter Linux nur aus dem Distributionspaket installiert, weil seine Prüfungen als root
laufen: Ohne root führen Sie `sudo apt-get install -y lynis` selbst aus (die **i**-Schaltfläche
zeigt außerdem eine optionale manuelle Installation des neueren Release als root nach `/opt/lynis`).

---

## Normale Nutzung: in der App

1. **01 Geltungsbereich & Auftrag**: Akzeptieren Sie die Nutzungsrichtlinie, fügen Sie unter „Was getestet wird“ die zu testenden Netze oder Computer hinzu (oder nehmen Sie sie unter „Ausstehende Umfangsvorschläge“ an), fügen Sie hinzu, was nie berührt werden darf, wählen und bestätigen Sie das „Testfenster“, geben Sie dann den Namen der genehmigenden Person ein, setzen Sie das Häkchen und drücken Sie **Genehmigung anwenden**.
2. **Bereit zum Start?** zeigt, was noch fehlt. Jeder Eintrag hat eine Schaltfläche, die Sie an die richtige Stelle bringt, und die Startschaltfläche bleibt aus, bis die Liste vollständig ist.
3. **02 Ausführungsstufe**: Behalten Sie für einen ersten Lauf Stufe 1. Kreuzen Sie für Stufe 2 jede Aufgabe an, die Sie freigeben; Stufe 3 braucht drei namentliche Bestätigungen in der App.
4. Drücken Sie **Sicherheitsbewertung starten**. Fragt die Prüfung vor einem riskanteren Schritt nach, entscheiden Sie unter **Wartende Freigaben** mit Ihrem Namen.
5. **04 Ergebnisse**: Öffnen Sie die Berichte. **Zwei Läufe vergleichen** zeigt, was sich seit einem früheren Lauf geändert hat.

Befehle für andere Computer, zum Beispiel um einen Windows-Computer für Prüfungen mit Anmeldung vorzubereiten, erstellt die App mit Ihren Werten ausgefüllt und zum Kopieren bereit.

## Erweitert: 0. Ihren Computer prüfen <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
Zeigt Ihre PowerShell-Version, die Paketmanager, welche Werkzeuge installiert sind und ob die
Python-Pakete, die die Berichts-Engine braucht (jinja2, jsonschema, cryptography), importiert werden
können. Installieren Sie einen Paketmanager (scoop oder chocolatey), falls Sie keinen haben, und
installieren Sie die Python-Pakete einmalig (eine virtuelle Umgebung ist optional, aber empfohlen):

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **„running scripts is disabled on this system“?** Windows blockiert standardmäßig nicht
> signierte lokale Skripts. Erlauben Sie sie entweder nur für Ihren Benutzer:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, oder führen Sie ein einzelnes Skript
> aus, ohne die Richtlinie zu ändern: `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1`.
> Wenn die Dateien aus einem heruntergeladenen ZIP stammen, führen Sie außerdem einmal
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` in diesem Ordner aus.

## Erweitert: 1. Die benötigten Werkzeuge installieren <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
Fügen Sie Kategorien hinzu, wenn Ihr Geltungsbereich sie braucht (`recon`, `cloud`, `identity`, …).
Nur freie/Open-Source-Werkzeuge werden automatisch installiert. *(Linux/macOS: `tools/install.sh --list`.)*

## Erweitert: 2. Autorisierung einholen und den Auftrag anlegen <!-- advanced -->

Vergewissern Sie sich, dass Sie eine unterschriebene Autorisierung haben (siehe den Skill
`scope-and-authorization`), dann:

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
Dies legt `engagement/` mit `scope.json`, `scope.md`, `state.md`, Ordnern und einer leeren
Befundvorlage an. **Bearbeiten Sie jetzt `engagement\scope.json`** — ersetzen Sie jeden
Beispielwert durch Ihre echten, autorisierten Bereiche innerhalb und außerhalb des
Geltungsbereichs, das Zeitfenster, die Ratenbegrenzung und die Offenlegungsrichtlinie.

> `engagement/` wird von git absichtlich ignoriert — seine Daten dürfen niemals committet werden.
> Füllen Sie auch den Block „Data handling, retention & AI processing“ in `scope.md` aus.

## Erweitert: 3. Den Geltungsbereich validieren (die Sicherheitsschranke) <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
Beheben Sie jedes **FAIL**, bevor Sie weitermachen (ungültige CIDRs, ein Zeitfenster in der
Vergangenheit oder ein Offenlegungsmodus `values`/`full` ohne namentlich genannten Genehmiger).
Warnungen sind nur Hinweise.

**Öffentliche Ziele brauchen einen Eigentumsnachweis** (private Bereiche und Heimnetze nie):

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
Der Nachweis wird 30 Tage lang zwischengespeichert. Für Out-of-Band-Prüfungen von nuclei betreiben
Sie Ihren eigenen interactsh-Server (`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>`
gibt den Plan aus) und fügen `"oast": {"server": "https://oast.example.org"}` zu `scope.json` hinzu;
ohne diesen Eintrag fügt der Wächter `-ni` hinzu, sodass nie ein Callback-Server eines Dritten
verwendet wird.

## Erweitert: 4. Planen, dann die schreibgeschützte Erkundung ausführen <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
Jeder Befehl läuft durch den Geltungsbereichswächter, der Ziele außerhalb des Geltungsbereichs,
destruktive Optionen, ein abgelaufenes Zeitfenster oder eine `STOP`-Datei ablehnt. Die Ergebnisse
landen in `engagement\assets\`; jede Aktion wird in `engagement\activity-log.md` protokolliert.

> **Notbremse:** Legen Sie eine Datei namens `STOP` in `engagement\` ab (oder drücken Sie
> **Notaus** in der GUI), um alles anzuhalten. Das Flag bleibt bestehen, bis ein Mensch es
> entfernt; solange es existiert, werden neue Läufe abgelehnt. Vergewissern Sie sich, dass nichts
> mehr läuft, und löschen Sie es dann (oder verwenden Sie **STOP-Flag löschen** in der GUI).

### Abkürzung: der geführte Starter (`tools\easy-run.ps1`)

`easy-run.ps1` fasst die Schritte 2–7 zusammen. Es erstellt nur dann einen *vorgeschlagenen*
`scope.json` aus der Umgebungserkennung, wenn noch keiner existiert (Ihren überschreibt es nie).
Immer wenn es `scope.json` erstellt oder ersetzt (durch die Erkennung oder `-ScopeTemplate`), hält es
an, bevor irgendetwas ausgeführt wird, damit Sie die Datei prüfen und `authorizedBy` ausfüllen
können; führen Sie es dann erneut ohne `-ScopeTemplate` aus. Wenn bereits ein `scope.json` existiert,
schreibt die Erkennung ihren Vorschlag stattdessen nach `scope.proposed.json`; vergleichen Sie und
übernehmen Sie von Hand, was Sie möchten. Die KI-Synthese ist **standardmäßig ausgeschaltet**
(`-AiProvider none`; `auto` = nur lokales Ollama; ein Cloud-Anbieter braucht außerdem die
Einwilligung `scope.reporting.aiProcessing` und `-IAcknowledgeThirdPartyTransfer`).

Ein Doppelklick auf `easy-run.bat` (oder `./easy-run.sh`) ohne Argumente öffnet die Axoltek-App, nicht diesen Konsolen-Starter: Genehmigungen, Ziele, die Nie-anfassen-Liste, das Testfenster und die Bestätigungen für Stufe 3 werden dort eingegeben, und die Liste **Bereit zum Start?** zeigt, was noch fehlt, mit einer Schaltfläche **Beheben**. Um den hier beschriebenen Konsolen-Starter zu verwenden, übergeben Sie `--console` (zum Beispiel `easy-run.bat --console -Tier 1`) oder einen beliebigen Starter-Parameter wie `-Tier 2` (`tools\easy-run.bat` verhält sich gleich und bleibt für ältere Verknüpfungen erhalten). Endet ein Konsolenlauf mit einem Problem, bleibt das Fenster offen, damit Sie die Meldung lesen können; jede Ablehnung gibt außerdem eine Zeile `AXOLTEK-BLOCK: <rule-id>` aus, dieselbe Kennung, die die Liste der App verwendet.

Was der Exit-Code des Starters (und der GUI-Status) bedeutet:

| Exit-Code | GUI-Status | Bedeutung / nächster Schritt |
|---|---|---|
| `0` | `COMPLETED` | Lauf beendet. Lesen Sie die Zusammenfassung: Abgelehnte Aufgaben und nicht getestete Bereiche werden aufgeführt, nicht versteckt. |
| `2` | `FAILED` | Durch eine Richtlinie abgelehnt, bevor etwas ausgeführt wurde, zum Beispiel weil der Auftrag sein Löschdatum aus `retention.json` überschritten hat. Schließen Sie ihn mit `tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>` ab; nur ein Mensch darf `destroyBy` verschieben, und nur wenn der Vertrag es erlaubt. |
| `3` | `STOPPED` | Ein `STOP`-Flag hat den Lauf angehalten; KI-Synthese und Berichterstellung wurden übersprungen. Löschen Sie das Flag erst, nachdem Sie sich vergewissert haben, dass nichts mehr läuft. |
| `4` | `NEEDS_REVIEW` (*PRÜFUNG DES GELTUNGSBEREICHS NÖTIG*) | `scope.json` wurde erstellt oder ersetzt (durch Erkennung oder Vorlage). Prüfen Sie Ziele, Ausschlüsse und Zeitfenster, setzen Sie `authorizedBy` und starten Sie erneut. |
| `5` | `FAILED` | Der Auftragsordner liegt in einem cloud-synchronisierten Ordner (DOM-15). Verwenden Sie einen lokalen Auftragsordner (GUI: **Lokalen Ordner verwenden**; Befehlszeile: `-EngagementDir` unterhalb des benutzerspezifischen Ordners aus `docs/DATA-HANDLING.md`) oder übergeben Sie `-AllowCloudSync "<reason, 10+ characters>"`, wenn der Vertrag diese Cloud erlaubt. Ein synchronisiertes Repository allein blockiert nicht. |
| anderer Wert ungleich null | `FAILED` | Eine Schranke oder ein Schritt ist fehlgeschlagen; die Meldung sagt, welche(r) (zum Beispiel ein Platzhalter als Genehmiger oder fehlende Stufe-3-Flags). |

Innerhalb eines Laufs wird eine Aufgabe, die der Geltungsbereichswächter ablehnt, als `DENIED`
aufgeführt (Exit-Code des Wächters `2`); ein Werkzeug, das selbst mit 2 beendet wurde, wird als
`FAILED (tool exit 2)` aufgeführt (Exit-Code des Wächters `10`), sodass ein Bedienungsfehler nie als
Ablehnung durch eine Richtlinie gemeldet wird.

Stufe 2 und 3 genehmigen **nur namentlich genannte Aufgaben**. Planen Sie zuerst und übergeben Sie
dann die vom Genehmiger bestätigten Aufgaben-IDs als eine kommagetrennte Zeichenkette (`ALL` wird
abgelehnt; eine unbekannte ID stoppt den Lauf; der interaktive Modus listet die bekannten IDs auf und
fragt nach):

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

Ohne Aufgaben-IDs wird nichts Neues genehmigt, und es laufen nur Aufgaben, die bereits genehmigt
und in `approvals.json` noch nicht abgelaufen sind (Stufe 2: 24 h, Stufe 3: 4 h).

Stufe 3 hat keine Standardwerte. Übergeben Sie jede Genehmigung ausdrücklich — Administrator und
CISO müssen verschiedene Personen sein — und nennen Sie die Aufgaben der Stufe 3:

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
Vorher muss ein Mensch `engagement\scope.json` bearbeiten und
`tier3Governance.enabled`, `socNotified` und `isolatedOrHardenedTargetConfirmed` auf
`true` setzen — der Starter prüft sie nur und schlägt andernfalls sicher fehl. Der druckbare
Nachweis, den er schreibt, ist ein *vom Betreiber erklärter* Genehmigungsnachweis, keine geprüfte
Signatur und kein Compliance-Zertifikat, und er wird erst geschrieben, nachdem der Runner die
Genehmigung für Stufe 3 angenommen hat (eine abgelehnte Genehmigung hinterlässt keinen Nachweis).

### Optional: Schwachstellendaten herunterladen (am besten vor einem Lauf; danach funktioniert es offline)

Um Ihnen mit Sicherheit zu sagen, ob einem Computer eine Korrektur fehlt, verwendet Axoltek
Herstellerdaten von Microsoft (MSRC), OSV.dev (Linux-Distributionen) und endoflife.date. Diese Daten
werden nicht mit Axoltek ausgeliefert; Sie laden sie herunter, wann Sie möchten. Drücken Sie in der
GUI die Schaltfläche zum Herunterladen der Schwachstellendaten (die Statuszeile zeigt, wie alt jede
Quelle ist). In der Befehlszeile:

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
Die Dateien werden in `data\intel-cache\msrc\`, `osv\` und `eol\` auf diesem Computer gespeichert und nie committet oder exportiert. Es werden
nur Gesamtdateien heruntergeladen, sodass keine Liste Ihrer Computer oder Ihrer Software gesendet
wird. Danach läuft der Abgleich **offline**. Um einen früheren Scan ohne Kontakt zu einem Computer
mit neueren Daten erneut zu prüfen, verwenden Sie die erneute Prüfung in der GUI oder
`tools\runner\run-engagement.ps1 ... -RematchOnly`.

### Optional: in Ihre Computer hineinschauen (Prüfungen mit Anmeldung, Stufe 2+)

Ein Scan von außen kann nur anhand von Versionsangaben raten. Mit einem Konto, das Sie
bereitstellen, kann sich Axoltek anmelden und installierte Software, Updates und
Sicherheitseinstellungen **lesen**. Es ändert nichts, und jeder Befehl wird im Nachweisprotokoll
aufgeführt. Folgen Sie in der GUI den Schritten der Prüfungen mit Anmeldung (Erlaubnis, Konto,
Server-Identität, optional sudo, Überprüfung). Sie benötigen:

1. **Schriftliche Erlaubnis**, festgehalten als Erlaubnisnachweis des Auftrags (wer autorisiert
   hat, Referenz und SHA-256 des unterschriebenen Dokuments, Gültigkeitszeitraum, welche Computer).
   Vorlage:
   [`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md).
   Ohne gültigen Nachweis wird nichts kontaktiert.
2. **Windows-Computer:** WinRM eingeschaltet, idealerweise über **HTTPS** oder per Name mit
   **Kerberos**, und ein **eigenes Scan-Konto** mit lokalen Administratorrechten nur auf diesen
   Computern (kein Domain Admin). Axoltek ändert niemals TrustedHosts oder WinRM-Einstellungen.
3. **Linux-Server:** der **OpenSSH-Client** auf diesem Computer (Windows: *Einstellungen > System >
   Optionale Features > OpenSSH-Client*) und ein **Schlüssel** (Ihr SSH-Agent, eine Schlüsseldatei
   oder ein Scan-Schlüssel, den die GUI für Sie erstellt). Passwörter werden nicht verwendet.
   Genehmigen Sie den Identitäts-Fingerabdruck jedes Servers einmal; ändert er sich später, wird
   dieser Server blockiert, bis Sie ihn bewusst ersetzen.
   **sudo ist standardmäßig ausgeschaltet**; wenn Sie es einschalten, werden nur fünf feste
   reine Lesebefehle verwendet.

Passwörter und Schlüssel werden nie gespeichert. Details: ausführliches Handbuch, Abschnitt
[Credentialed checks, vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence).

## 5. Tiefer gehen (Skills)

Bitten Sie Claude, die passenden Skills für die tiefer gehende, auf Urteilsvermögen beruhende Arbeit
zu laden — z. B. *„use the security playbook to review our Active Directory“* — für Identität,
Cloud, Anwendungssicherheit, WLAN, Erkennung usw. Alles Eingreifende (Ausnutzung, Tests von
Zugangsdaten, WLAN-Funk) wartet auf Ihre Genehmigung (Stufe 2).

## 6. Befunde festhalten

Kopieren Sie `engagement\findings\_TEMPLATE.md` für jeden Befund in eine neue Datei (z. B.
`F-0001-...md`) und füllen Sie sie aus. Bewerten Sie jeden Befund mit dem Skill `risk-scoring`.

## Erweitert: 7. Den Bericht erstellen <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
Erzeugt `engagement\report\posture-report.md` mit ausgefüllten Schweregrad-Zählungen und
priorisiertem Risikoregister. Fügen Sie `-Variant board,itadmin` (oder `regulator`, `insurer`,
`all`) hinzu, um Versionen für Zielgruppen aus denselben Daten zu erstellen (`report\variant-*.html`). Vervollständigen Sie die erzählenden Abschnitte (Management-Zusammenfassung,
Angriffspfade, Reifegrad-Benchmark, Roadmap) mit den Skills `posture-report-generator` und
`maturity-benchmark`.

**Bestätigt oder potenziell?** Jeder Schwachstellenbefund trägt eine Kennzeichnung. *Confirmed
(credentialed)* bedeutet, dass Axoltek die installierte Software gelesen hat und die Herstellerdaten
eine fehlende Korrektur zeigen. *Potential (version banner)* ist nur eine Vermutung von außen. Wenn
eine Prüfung mit Anmeldung belegt, dass die Korrektur installiert ist, wandert der potenzielle
Befund in den Anhang **„Durch Prüfung mit Anmeldung ausgeschlossen“**, statt zu verschwinden.

**Rahmenwerke und das Nachweispaket für Prüfer.** Wählen Sie Rahmenwerke (zum Beispiel ISO 27001,
SOC 2, PCI DSS, NZ Privacy Act) in der GUI oder in `scope.json` `reporting.frameworks`. Der Bericht
zeigt dann eine Lückenansicht pro Rahmenwerk, und Sie können ein ZIP-Paket für Ihren Prüfer
erstellen:

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
Dies ist ein Nachweis der Ausrichtung, **keine** Zertifizierung, kein Prüfungsurteil und keine
Erklärung zur Anwendbarkeit (Statement of Applicability).

Organisationsprofile (`data/org-profiles.json`: home, small-office, smb, msp, enterprise,
regulated) schlagen Scan-Tiefe und Berichtsversionen vor; wählen Sie eines in der GUI aus oder führen
Sie `python -m axoltek.profiles recommend --help` aus. (Führen Sie die Python-Module vom
Stammverzeichnis des Repositorys aus, nachdem Sie `$env:PYTHONPATH='tools'` (PowerShell) oder
`PYTHONPATH=tools` (bash) gesetzt haben.) Das Plugin **ai-adversary-defense** fügt eine
Bereitschaftsprüfung gegen KI-gestützte Angreifer, ein Admin-Paket (`docs\templates\ADMIN-PACK.md`)
und Härtung für Ihre eigenen KI-Werkzeuge hinzu.

## Erweitert: 8. Benchmark und Abschluss <!-- advanced -->

Verwenden Sie `maturity-benchmark`, um die Bereiche anhand von NZISM / NZ PSR / CIS v8 / Essential
Eight / NIST CSF zu bewerten, und geben Sie ehrlich an, was getestet wurde und was nicht. Behalten
Sie die Einstufung des Berichts bei; wenn die Offenlegungsstufe über `masked` liegt, ist er
vertraulich — beschränken Sie den Zugriff und committen Sie ihn nie.

### Optional: Warnungen auf Ihrem Telefon

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
Der Warndienst bleibt auf diesem Computer, sofern Sie nicht ausdrücklich eine LAN-Adresse wählen.
Eindämmung braucht immer die Genehmigung **zweier verschiedener Personen** über deren eigene
Telefonlinks, und sie ist ein Probelauf, bis `alerting.json` `execution.live: true` setzt. Die
einzige automatische Aktion ist die **optionale** (Opt-in-)Reaktion auf Köder: Wenn ein
registrierter Köder verwendet wird, wird dieser Köder deaktiviert und die externe Quell-IP für
1 Stunde blockiert. Echte Konten, Hosts und interne Adressen werden nie automatisch angetastet.
Details stehen im ausführlichen Handbuch: [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals).

### Optional: der Krisenraum (gemeinsam entscheiden, wenn etwas nicht stimmt)

Öffnen Sie in der App den Reiter **Abwehrkonsole**:

1. **Warnprüfungen**: Lassen Sie die neun Prüfungen eingeschaltet und drücken Sie nach dem Import von Protokollen
   auf **Jetzt prüfen**. Ein Befund öffnet einen Vorfall in der Karte **Krisenraum**.
2. **Krisenraum**: Wählen Sie den Vorfall, lesen Sie die Karte (was passiert, der Vergleich aus dem Alltag, was
   die Zustimmung bewirken würde, die Risiken) und geben Sie Ihren vollständigen Namen ein. Um die zweite
   freigebende Person dazuzuholen, wählen Sie sie unter **Krisenraum-Link an ein Telefon senden** aus; der Link geht nur an deren
   eigenen Warnkanal und funktioniert nur auf deren registriertem Telefon.
3. Jede Person drückt auf ihrem eigenen Gerät **Zustimmen** oder **Ablehnen**. Nichts läuft, bevor zwei
   verschiedene Personen auf zwei verschiedenen Geräten zugestimmt haben.
4. **Eigener Sicherheitscheck von Axoltek**: Drücken Sie **Erneut prüfen** und beheben Sie alles, was als Problem markiert ist oder
   geprüft werden sollte.
5. **KI-Helfer** (optional): Setzen Sie das Häkchen bei **Den KI-Helfer im Krisenraum verwenden**, wenn ein lokales Modell
   installiert ist. Er erklärt und beantwortet Fragen; er gibt nie etwas frei und führt nie etwas aus.

Die Anleitung in einfacher Sprache steht in [`docs/user/en/user-guide.md`](user-guide.md) („Krisenraum“).

### Optional: Axoltek-Handgerät

LAN Tripwire, New-Device Watch, Netzwerkdiagnose, WireGuard, Reiserouter, Offline-Sprachsteuerung,
Sub-GHz-Spektrum, Infrarot-Fernbedienungen und USB-Modi werden Schritt für Schritt in 10 Sprachen im
Geräte-Tutorial erklärt: [`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md). Alles, was den
Zustand des Geräts ändert, funktioniert nur über das USB-Kabel. Das Gerät und seine Firmware sind
proprietär und nicht Teil dieses Repositorys; die Firmware ist unveröffentlicht und fällt nicht
unter die Apache License 2.0.

Jede GUI-Karte hat eine **?**-Schaltfläche mit leicht verständlicher Hilfe, und die Beschriftungen,
Hilfetexte und Meldungen der GUI sind in alle 10 unterstützten Sprachen übersetzt. Manche Texte
erscheinen noch auf Englisch: Werkzeugnamen und ihre Ausgaben, KI-Chat-Prompts, Bildschirmfotos der
Anleitung und der Fließtext von Berichten in Sprachen, die das lokale Modell nicht übersetzt.

---

### Der gesamte Ablauf auf einen Blick

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

Unter [`examples/sample-engagement/`](../../../examples/sample-engagement/) finden Sie ein
abgeschlossenes (fiktives) Beispiel dafür, wie der Endzustand aussieht. Es ist schreibgeschützt: Die
GUI öffnet nur seinen Bericht, und seine beispielhaften Datensätze werden von den Werkzeugen nur mit
einem ausdrücklichen `-DemoMode` akzeptiert. Richten Sie niemals einen echten Lauf auf `examples/`.

## 9. Abschließen

Wenn der Bericht übergeben ist, folgen Sie dem Abschlussverfahren in
[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md): Bündeln Sie den Auftragsordner und berechnen
Sie seinen Hash, übergeben Sie ihn, vernichten Sie die Arbeitskopie (zuerst das Material mit
Zugangsdaten) und bewahren Sie einen kurzen Vernichtungsnachweis auf.
